use crate::actions::{Action, Policy, Skip};
use crate::balancer::Balancer;
use crate::config::{ApiScope, Limits, UpstreamDefaults};
use crate::hostmap::strip_port;
use crate::inject::{self, Csp, Injector};
use crate::h2_capture::Admitted;
use crate::tls::{Closer, Connection};
use crate::site::BLOCK_LIST;
use crate::uploads::{Refused, Upload, Uploads};
use crate::waap::{BeyondLimit, BodyStream, Exceeded, Mode as WaapMode, Read, Selection, Verdict as WaapVerdict, Waap};
use waf_waap::content_encoding::{self, Encoding};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use log::info;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::compression::ResponseCompression;
use pingora::protocols::ALPN;
use pingora::protocols::http::ServerSession;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType, Result};
use pingora_cache::key::{CacheHashKey, HashBinary};
use pingora_cache::lock::CacheKeyLockImpl;
use pingora_cache::{CacheKey, CacheMeta, CachePhase, RespCacheable};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};
use waf_ratelimit::{Decision, RateLimiter};
use waf_rules::{Facts, Flow, IpFacts, Stage};
use waf_security::behaviour::{self, Behaviour, Kind};
use waf_security::bot::{self, Verdict};
use waf_security::challenge::{GateRequest, Mode};
use waf_security::ipintel::{flag, IpInfo, IpIntel};
use waf_security::packed::Packed;
use waf_security::sensor::{Assessment, Sensor, ServerView, COOKIE_NAME, MAX_REPORT_BYTES};
use waf_security::tls_fingerprint::ClientInfo;
use waf_security::verified_bots::{Bot as NamedBot, Verification, VerifiedBots};
use waf_shield::{Decision as ShieldDecision, Reason, Request as ShieldRequest, Shield};
use waf_stats::Stats;

pub struct Site {
    /// Its name: its first host unless it has one.
    pub name: String,
    pub lb: Arc<Balancer>,
    pub upstream_tls: bool,
    pub upstream_sni: String,
    pub force_https: bool,
    pub api: ApiScope,
    /// Content inspection mode for this site, if it differs from the global one.
    pub waap: Option<WaapMode>,
    /// Protection paused: no rules, bot checks or content inspection.
    pub paused: bool,
    /// The browser sensor goes into its pages.
    pub sensor: bool,
    /// Its origins' timeouts and checks.
    pub upstream: UpstreamDefaults,
    pub cache: waf_cache::SiteCache,
    pub compression: waf_cache::Compression,
    /// The dashboard's own site, and who may reach it which way.
    pub dashboard: Option<DashboardAccess>,
}

/// Who may reach the dashboard on the public listeners, and on
/// `dashboard_listen`; `None`: not that way. An empty list lets anyone.
pub struct DashboardAccess {
    pub public: Option<waf_shield::AllowList>,
    pub private: Option<waf_shield::AllowList>,
}

pub struct WafProxy {
    /// The sites, swapped as a whole when they change.
    pub routes: crate::routes::Live,
    pub limits: Limits,
    pub upstream: UpstreamDefaults,
    pub access_log: bool,
    pub ip_intel: Option<Arc<IpIntel>>,
    /// Swapped as a whole when the rules file changes.
    pub policy: Arc<ArcSwap<Policy>>,
    pub sensor: Option<Arc<Sensor>>,
    /// The first line: floods are turned away here, before anything costly runs.
    pub shield: Option<Arc<Shield>>,
    /// Remembers what each client does across its requests.
    pub behaviour: Option<Arc<Behaviour>>,
    pub verified_bots: Option<&'static VerifiedBots>,
    pub waap: Option<&'static Waap>,
    pub limiter: Arc<RateLimiter>,
    pub cache: Option<Cache>,
    pub stats: Option<Arc<Stats>>,
    pub events: Option<Arc<waf_events::Events>>,
    /// Request bodies on their way in: how many, and how much is held.
    pub uploads: Arc<Uploads>,
    /// This server's `dashboard_listen`, where the dashboard alone is served.
    pub private_listen: Option<std::net::SocketAddr>,
    /// The folders ACME challenge answers are read from (`Config::acme_dirs`).
    pub acme_dirs: Vec<std::path::PathBuf>,
    /// Requests the dashboard's agent is answering.
    pub agent: AgentSlots,
}

/// Requests waiting on the dashboard's agent at once, per server. Past them a
/// flood is answered 503 here, instead of queueing at the agent until
/// everyone's requests time out.
const AGENT_AT_ONCE: usize = 256;

#[derive(Default)]
pub struct AgentSlots(Arc<AtomicUsize>);

/// One of them, given back when its request ends.
pub struct AgentSlot(Arc<AtomicUsize>);

impl AgentSlots {
    fn take(&self) -> Option<AgentSlot> {
        if self.0.fetch_add(1, Ordering::Relaxed) >= AGENT_AT_ONCE {
            self.0.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(AgentSlot(self.0.clone()))
    }
}

impl Drop for AgentSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The response cache, as the proxy uses it.
/// 32 shards of uncacheable addresses, each kept as a 16-byte hash.
pub type Predictor = pingora_cache::predictor::Predictor<32>;

/// Whether the sensor's script went into the copy cached at an address.
pub type TaggedPages = quick_cache::sync::Cache<u128, bool>;

/// On a page from the origin with the script put in, so that a copy served
/// from the cache is known to have it. Never sent to visitors.
const TAGGED: &str = "x-waf-tagged";

fn tagged_key(session: &Session) -> u128 {
    u128::from_be_bytes(session.cache.cache_key().primary_bin())
}

pub struct Cache {
    pub store: &'static waf_cache::Store,
    /// Lets one request fetch a missing object while others for it wait.
    pub lock: &'static CacheKeyLockImpl,
    /// Addresses whose last response could not be kept: their next request
    /// goes past the cache, and past the lock, until one can be.
    pub predictor: &'static Predictor,
    /// Which cached pages have the script in them: a page without a `</head>`
    /// does not, and one not known to is not counted as having been tagged.
    pub tagged: &'static TaggedPages,
    /// Larger responses are not kept.
    pub max_object: usize,
    /// Sites whose requests go past the cache for now.
    pub development: &'static waf_cache::DevelopmentMode,
}

#[derive(Default)]
pub struct Ctx {
    /// Set once the request may go on to its site.
    site: Option<Arc<Site>>,
    /// The site its host names, from the start: whose rules it meets.
    routed: Option<Arc<Site>>,
    /// The rules leave the request alone: it is for the dashboard, or for a
    /// site whose protection is paused.
    unruled: bool,
    /// The dashboard's request came in on `dashboard_listen`, else on the
    /// public listeners; `None` for every other request.
    dashboard_way: Option<&'static str>,
    /// Held while the dashboard's agent answers this request.
    agent_slot: Option<AgentSlot>,
    /// What the exceptions among the rules spare it.
    skip: Skip,
    /// What a `cache` rule said about this request.
    cache_rule: Option<Arc<waf_cache::Override>>,
    /// Why the cache was not used for this request, when it was not.
    cache_bypass: Option<&'static str>,
    /// The client has proven itself to the shield: by its challenge pass or,
    /// during an attack, by what the sensor saw of it.
    verified: bool,
    /// The client carries a challenge pass.
    has_pass: bool,
    bot: Option<Verdict>,
    /// The bot the User-Agent names, and whether its address was checked to be its own.
    named_bot: Option<(&'static NamedBot, Verification)>,
    /// This request as the client's behaviour record took it.
    behaviour: Option<behaviour::Observed>,
    /// The two layers behind `bot`, e.g. "tls-mismatch,datacenter".
    signals: String,
    ip: Option<IpInfo>,
    /// Ids of the rules this request matched, comma-separated.
    matched_rules: String,
    /// What the rules did to this request, for the access log.
    action: Option<&'static str>,
    /// The id printed on a challenge page, to find its request in the log.
    challenge_id: Option<String>,
    connect_tries: u8,
    body_bytes: u64,
    /// Visitor id from the sensor cookie, or the one about to be set.
    sid: Option<String>,
    /// Cookie value for a visitor seen for the first time.
    new_cookie: Option<String>,
    /// What the browser sensor has established about this visitor.
    sensor: Option<Assessment>,
    /// The response may turn out to be an HTML page that should carry the sensor.
    may_inject: bool,
    injector: Option<Injector>,
    /// Compresses the response from the origin, before it is cached.
    encoder: Option<waf_cache::compress::Encoder>,
    /// The worst thing content inspection found in this request.
    waf: Option<WaapVerdict>,
    /// Refuse the request if its body turns out to be an attack.
    waf_prevent: bool,
    /// The request body, held back until it has been inspected. `None` once it
    /// was let through, or when bodies are not inspected.
    waf_body: Option<Vec<u8>>,
    /// Past the size limit: the inspection that reads the rest of the body as
    /// it arrives.
    waf_stream: Option<BodyStream>,
    is_api: bool,
    /// Why the shield stopped or challenged the request, for the log.
    shield: Option<&'static str>,
    /// Whether content inspection looked at this request, and if not, why.
    waf_selection: Option<Selection>,
    /// Site name and client address, as content inspection's learning knows them.
    waf_site: String,
    waf_source: String,
    /// Who the sender is for learning, and the proxy the request came through.
    waf_sender: String,
    waf_proxy_ip: Option<String>,
    /// Time content inspection has spent on this request's body so far, and
    /// how much of the body it has been given.
    waf_spent: Duration,
    waf_bytes: usize,
    /// The request's body is still arriving: its place among the uploads under
    /// way, and what is held of it.
    upload: Option<Upload>,
    /// When the body began to be waited for, and when some of it last arrived.
    body_started: Option<Instant>,
    body_last: Option<Instant>,
    /// When the request started, and when it went to the origin.
    started: Option<Instant>,
    origin_started: Option<Instant>,
    /// Until the origin's response headers came.
    origin_took: Option<Duration>,
}

/// What the server saw of the client, copied out of the request so it stays usable
/// while the request body is being read.
struct ClientView {
    user_agent: String,
    accept_language: String,
    ch_ua: String,
    ch_platform: String,
    ch_mobile: String,
    ja4: String,
    ssl: bool,
    ip: Option<IpInfo>,
    addr: Option<std::net::IpAddr>,
}

impl ClientView {
    fn of(session: &Session, ip: Option<IpInfo>) -> Self {
        let req = session.req_header();
        let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        Self {
            user_agent: header("user-agent"),
            accept_language: header("accept-language"),
            ch_ua: header("sec-ch-ua"),
            ch_platform: header("sec-ch-ua-platform"),
            ch_mobile: header("sec-ch-ua-mobile"),
            ja4: client_info(session).map(|i| i.ja4.clone()).unwrap_or_default(),
            ssl: is_tls(session),
            ip,
            addr: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()),
        }
    }

    fn as_view(&self) -> ServerView<'_> {
        ServerView {
            user_agent: &self.user_agent,
            accept_language: &self.accept_language,
            ch_ua: &self.ch_ua,
            ch_platform: &self.ch_platform,
            ch_mobile: &self.ch_mobile,
            ja4: &self.ja4,
            ssl: self.ssl,
            ip: self.ip.as_ref(),
            addr: self.addr,
        }
    }
}

/// How long a client may take to read what the proxy answers by itself:
/// refusals, challenges, the sensor's script. A flood's slow readers would
/// otherwise hold each for the full client write timeout.
const OWN_ANSWER_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Answers the request ourselves, without involving a backend.
async fn respond(session: &mut Session, status: u16, headers: &[(http::HeaderName, String)], body: Bytes) -> Result<()> {
    let limit = session.get_write_timeout().map_or(OWN_ANSWER_WRITE_TIMEOUT, |t| t.min(OWN_ANSWER_WRITE_TIMEOUT));
    session.set_write_timeout(Some(limit));
    let mut resp = ResponseHeader::build(status, Some(headers.len() + 1))?;
    for (name, value) in headers {
        resp.append_header(name, value)?;
    }
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await
}

/// What a request that failed is answered with; 0 when nobody is left to answer.
fn failure_status(e: &Error) -> u16 {
    use pingora::ErrorSource::{Downstream, Internal, Unset, Upstream};
    match (e.etype(), e.esource()) {
        (ErrorType::HTTPStatus(code), _) => *code,
        (_, Upstream) => 502,
        (ErrorType::WriteError | ErrorType::ReadError | ErrorType::ConnectionClosed, Downstream) => 0,
        (_, Downstream) => 400,
        (_, Internal | Unset) => 500,
    }
}

fn sensor_cookie(value: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("{COOKIE_NAME}={value}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax{secure}")
}

fn accepts_gzip(session: &Session) -> bool {
    session
        .req_header()
        .headers
        .get(http::header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.contains("gzip"))
}

/// The challenge page with its fixed text compressed once.
static CHALLENGE_PAGE: LazyLock<Packed> = LazyLock::new(|| Packed::new(waf_security::challenge::Page::fixed()));

impl WafProxy {
    /// Serves the sensor script, or takes in one of its reports.
    async fn sensor_endpoint(
        &self,
        session: &mut Session,
        ctx: &mut Ctx,
        sensor: &Sensor,
        view: ClientView,
        is_report: bool,
    ) -> Result<()> {
        ctx.action = Some("sensor");
        let no_store = (http::header::CACHE_CONTROL, "no-store".to_string());
        let method = session.req_header().method.clone();

        if is_report {
            if method != http::Method::POST {
                self.sensor_misused(session, ctx);
                return respond(session, 405, &[], Bytes::new()).await;
            }
            let mut body = Vec::new();
            // a report is small and comes at once; HTTP/2 has no read timeout of its own
            let patience = Duration::from_secs(self.limits.client_read_timeout_secs.max(1));
            loop {
                let Ok(chunk) = tokio::time::timeout(patience, session.read_request_body()).await else {
                    close_connection(session);
                    return respond(session, 408, &[], Bytes::new()).await;
                };
                let Some(chunk) = chunk? else { break };
                if body.len() + chunk.len() > MAX_REPORT_BYTES {
                    return respond(session, 413, &[], Bytes::new()).await;
                }
                body.extend_from_slice(&chunk);
            }
            let reply = std::str::from_utf8(&body).ok().and_then(|report| {
                sensor
                    .receive(report, &view.as_view())
                    .inspect_err(|reason| log::debug!("sensor report turned away: {reason:?} ({} bytes)", report.len()))
                    .ok()
            });
            return match reply {
                Some(reply) => {
                    let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
                    sensor.reported_from(client_ip, &view.ja4);
                    let mut headers = vec![(http::header::CONTENT_TYPE, "application/json".to_string()), no_store];
                    if reply.passed {
                        ctx.action = Some("challenge-passed");
                        let host = strip_port(request_host(session.req_header()).unwrap_or(""));
                        let pass = sensor.challenge().pass_cookie(host, client_ip, &view.ja4, &view.user_agent, view.ssl);
                        headers.push((http::header::SET_COOKIE, pass));
                    }
                    respond(session, 200, &headers, reply.body.into()).await
                }
                // No reason given: whoever sent a bad report learns nothing from it
                None => respond(session, 400, &[no_store], Bytes::new()).await,
            };
        }

        if method != http::Method::GET {
            self.sensor_misused(session, ctx);
            return respond(session, 405, &[], Bytes::new()).await;
        }
        let (sid, cookie) = match ctx.sid.take() {
            Some(sid) => (sid, None),
            None => {
                let (sid, cookie) = sensor.new_visitor();
                (sid, Some(cookie))
            }
        };
        let script = sensor.script_for(&sid, &view.as_view());
        let mut headers = vec![(http::header::CONTENT_TYPE, "text/javascript; charset=utf-8".to_string()), no_store];
        if let Some(cookie) = cookie {
            headers.push((http::header::SET_COOKIE, sensor_cookie(&cookie, view.ssl)));
        }
        let body = if accepts_gzip(session) {
            headers.push((http::header::CONTENT_ENCODING, "gzip".to_string()));
            script.gzip()
        } else {
            script.text().into_bytes()
        };
        respond(session, 200, &headers, body.into()).await
    }

    /// The script of a check, for the page that was given its link: to the
    /// client it was given to, a few at a time.
    async fn check_script(&self, session: &mut Session, ctx: &mut Ctx, sensor: &Sensor, view: ClientView) -> Result<()> {
        ctx.action = Some("sensor");
        let req = session.req_header();
        let link = req.uri.query().unwrap_or("").split('&').find_map(|p| p.strip_prefix("g="));
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let checks = sensor.challenge();
        let client = checks.client_key(client_ip, &view.ja4);
        // the link works for the client it was made for, so it cannot be handed round
        let Some((sid, gate)) = link.and_then(|link| checks.open_script_link(link)).filter(|(_, gate)| gate.client == client) else {
            ctx.action = Some("challenge-refused");
            count_refusal(session);
            return respond(session, 403, &[], Bytes::new()).await;
        };
        if req.method != http::Method::GET {
            self.sensor_misused(session, ctx);
            return respond(session, 405, &[], Bytes::new()).await;
        }
        if !checks.may_fetch_script(client) {
            ctx.action = Some("challenge-throttled");
            count_refusal(session);
            return respond(session, 429, &[(http::header::RETRY_AFTER, "10".to_string())], Bytes::new()).await;
        }
        let script = sensor.challenge_script(&sid, &view.as_view(), gate);
        let mut headers = vec![
            (http::header::CONTENT_TYPE, "text/javascript; charset=utf-8".to_string()),
            (http::header::CACHE_CONTROL, "no-store".to_string()),
        ];
        let body = if accepts_gzip(session) {
            headers.push((http::header::CONTENT_ENCODING, "gzip".to_string()));
            script.gzip()
        } else {
            script.text().into_bytes()
        };
        respond(session, 200, &headers, body.into()).await
    }

    /// Answers a challenged request: with the check page if a browser is asking for
    /// a page, otherwise with a plain refusal, since nothing else could run it.
    async fn challenge(&self, session: &mut Session, ctx: &mut Ctx, mode: Mode, is_api: bool, score: u8) -> Result<()> {
        let req = session.req_header();
        let wants_page = is_page(req) && !is_api;
        let Some(sensor) = self.sensor.as_ref().filter(|_| wants_page) else {
            ctx.action = Some("challenge-refused");
            count_refusal(session);
            let headers = [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string())];
            return respond(session, 403, &headers, Bytes::from_static(b"Challenge required\n")).await;
        };

        let host = strip_port(request_host(req).unwrap_or("")).to_string();
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let view = ClientView::of(session, ctx.ip);
        let checks = sensor.challenge();
        let client = checks.client_key(client_ip, &view.ja4);
        let mut headers = vec![
            (http::header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (http::header::CACHE_CONTROL, "no-store".to_string()),
        ];
        // Who is asking: the visitor the cookie names, or a new one
        let sid = match ctx.sid.take() {
            Some(sid) => sid,
            None => {
                let (sid, cookie) = sensor.new_visitor();
                headers.push((http::header::SET_COOKIE, sensor_cookie(&cookie, view.ssl)));
                sid
            }
        };
        let visitor = checks.visitor_key(client, &sid);
        let page = if checks.locked(visitor) {
            ctx.action = Some("challenge-denied");
            checks.page(&host, client_ip, None)
        } else {
            ctx.action = Some("challenge");
            let link = format!("{}?g={}", inject::CHECK_PATH, checks.script_link(&sid, GateRequest { client, visitor, score, mode }));
            checks.page(&host, client_ip, Some(&link))
        };
        let body = if accepts_gzip(session) {
            headers.push((http::header::CONTENT_ENCODING, "gzip".to_string()));
            CHALLENGE_PAGE.gzip(&page.values.iter().map(String::as_str).collect::<Vec<_>>())
        } else {
            page.html().into_bytes()
        };
        ctx.challenge_id = Some(page.id);
        // 403, so a script does not mistake this page for the one it asked for
        respond(session, 403, &headers, body.into()).await
    }
}

impl WafProxy {
    /// Content inspection's part in a piece of the request body.
    async fn inspect_body_piece(&self, session: &mut Session, body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Ctx) -> Result<()> {
        // The body is held back until it has been inspected: a backend that has
        // already read an attack cannot be protected from it any more.
        let Some(waap) = &self.waap else {
            return Ok(());
        };
        if let Some(mut held) = ctx.waf_body.take() {
            if let Some(chunk) = body.take() {
                // what is kept in memory for one address, and for all, has a limit
                if let Some(Err(refused)) = ctx.upload.as_mut().map(|upload| upload.hold(chunk.len())) {
                    ctx.action = Some("upload-limit");
                    let status = self.upload_refused(session, ctx, refused);
                    return Error::e_explain(ErrorType::HTTPStatus(status), "too much request body held for inspection");
                }
                held.extend_from_slice(&chunk);
            }
            let site = waap.of(&ctx.waf_site);
            let full = held.len() >= site.max_body_bytes;
            if !end_of_stream && !full {
                ctx.waf_body = Some(held);
                // an empty piece means "nothing yet"; no piece at all would end the body
                *body = Some(Bytes::new());
                return Ok(());
            }
            // read now, and on its way out
            if let Some(upload) = &mut ctx.upload {
                upload.release_held();
            }
            if held.is_empty() {
                return Ok(());
            }
            if full && !end_of_stream && site.beyond_limit == BeyondLimit::Block {
                ctx.action = Some("waf-too-large");
                return Error::e_explain(ErrorType::HTTPStatus(413), "request body larger than content inspection allows");
            }
            let req = session.req_header();
            let content_type = req.headers.get(http::header::CONTENT_TYPE).map(|v| v.as_bytes());
            let encoding = Encoding::of(req.headers.get_all(http::header::CONTENT_ENCODING).iter().map(|v| v.as_bytes()));
            if full && !end_of_stream && site.beyond_limit == BeyondLimit::Scan {
                // what unpacking keeps in memory meanwhile counts as held
                if let (Encoding::Packed(codings), Some(upload)) = (&encoding, &mut ctx.upload) {
                    if let Err(refused) = upload.hold(content_encoding::memory(codings, &held)) {
                        ctx.action = Some("upload-limit");
                        // no strike: a few honest uploads at once can come to this
                        let status = if refused == Refused::Everyone { 503 } else { 429 };
                        return Error::e_explain(ErrorType::HTTPStatus(status), "too much memory held for unpacking request bodies");
                    }
                }
                // Too large to hold back whole: read as a stream from here on,
                // each piece forwarded once it has been read
                let mut stream = waap.body_stream(&ctx.waf_site, req.uri.path(), content_type, &encoding, &held);
                let (found, read) = timed_inspection(ctx, waap, Waap::weight(&encoding, held.len()), |_, deadline| {
                    let read = stream.push(&held, deadline);
                    (stream.worst(), read)
                });
                self.judge_stream(session, ctx, waap, found)?;
                if read != Read::All {
                    self.not_read(ctx, waap, read)?;
                } else {
                    ctx.waf_stream = Some(stream);
                }
                *body = Some(Bytes::from(held));
                return Ok(());
            }
            let (found, read) = timed_inspection(ctx, waap, Waap::weight(&encoding, held.len()), |ctx, deadline| {
                let cookies = cookies(req);
                let origin = waf_waap::engine::Origin { deadline: Some(deadline), ..waf_origin(req, ctx, &cookies) };
                waap.inspect_body(&origin, content_type, &encoding, &held, end_of_stream)
            });
            self.judge_body(session, ctx, waap, found)?;
            if read != Read::All {
                self.not_read(ctx, waap, read)?;
                *body = Some(Bytes::from(held));
                return Ok(());
            }
            *body = Some(Bytes::from(held));
        } else if let Some(mut stream) = ctx.waf_stream.take() {
            let chunk = body.as_ref().filter(|chunk| !chunk.is_empty());
            let encoding = Encoding::of(session.req_header().headers.get_all(http::header::CONTENT_ENCODING).iter().map(|v| v.as_bytes()));
            let len = Waap::weight(&encoding, chunk.map_or(0, |chunk| chunk.len()));
            let (found, read) = timed_inspection(ctx, waap, len, |_, deadline| {
                let mut read = chunk.map_or(Read::All, |chunk| stream.push(chunk, deadline));
                if end_of_stream && read == Read::All {
                    read = stream.finish(deadline);
                }
                (stream.worst(), read)
            });
            self.judge_stream(session, ctx, waap, found)?;
            if read != Read::All {
                return self.not_read(ctx, waap, read);
            }
            if !end_of_stream {
                ctx.waf_stream = Some(stream);
            }
        }
        Ok(())
    }

    /// A strike for the client whose request body came too slowly or stopped.
    fn slow_body(&self, session: &Session, ctx: &mut Ctx) {
        self.strike(session, ctx, Reason::SlowBody);
    }

    /// A strike for a client that asks for one of the sensor's paths with a
    /// method its script never uses. Not for a verified crawler, which tries
    /// the addresses it finds in scripts, nor for a HEAD, as link checkers send.
    fn sensor_misused(&self, session: &mut Session, ctx: &mut Ctx) {
        let crawler = ctx.named_bot.as_ref().is_some_and(|(_, checked)| *checked == Verification::Verified);
        if crawler || session.req_header().method == http::Method::HEAD {
            return;
        }
        self.strike(session, ctx, Reason::SensorMisuse);
        count_refusal(session);
    }

    fn strike(&self, session: &Session, ctx: &mut Ctx, reason: Reason) {
        ctx.shield = Some(reason.as_str());
        if ctx.skip.shield {
            return;
        }
        if let (Some(shield), Some(ip)) = (&self.shield, session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip())) {
            shield.strike(ip, reason, Instant::now());
        }
    }

    /// The status for an upload, or more of its body, not taken on. An address
    /// over its own cap gets a strike; one whose network or everyone is over
    /// theirs may be a bystander, and does not.
    fn upload_refused(&self, session: &Session, ctx: &mut Ctx, refused: Refused) -> u16 {
        match refused {
            Refused::Address => {
                self.strike(session, ctx, Reason::Uploads);
                429
            }
            Refused::Network => 429,
            Refused::Everyone => 503,
        }
    }

    /// Takes on a request whose body is still to come: its address, and all
    /// addresses together, may have only so many under way. True if it may go on.
    async fn admit_upload(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        if ctx.upload.is_some() || session.is_body_empty() {
            return Ok(true);
        }
        let Some(ip) = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()) else {
            return Ok(true);
        };
        match self.uploads.begin(ip) {
            Ok(upload) => {
                ctx.upload = Some(upload);
                ctx.body_started = Some(Instant::now());
                Ok(true)
            }
            Err(refused) => {
                ctx.action = Some("upload-limit");
                count_refusal(session);
                let status = self.upload_refused(session, ctx, refused);
                respond(session, status, &[(http::header::RETRY_AFTER, "5".to_string())], Bytes::from_static(b"Too many uploads under way\n")).await?;
                Ok(false)
            }
        }
    }

    /// Adds the request, as it ended, to the traffic counters.
    fn count(&self, session: &Session, ctx: &Ctx, stats: &Stats) {
        let req = session.req_header();
        let host = request_host(req).unwrap_or("");
        let site = ctx.routed.as_ref();
        let info = client_info(session);
        let tls = is_tls(session);
        let behaviour = ctx
            .behaviour
            .as_ref()
            .filter(|o| !o.findings.is_empty())
            .map(|o| o.findings.names().collect::<Vec<_>>().join("+"));
        stats.record(&waf_stats::Request {
            site: site.map_or("", |s| s.name.as_str()),
            host: strip_port(host),
            method: req.method.as_str(),
            path: req.uri.path(),
            status: session.response_written().map_or(0, |r| r.status.as_u16()),
            protocol: match (tls, session.is_http2()) {
                (true, true) => "https/2",
                (true, false) => "https/1.1",
                (false, true) => "http/2",
                (false, false) => "http/1.1",
            },
            bytes: session.body_bytes_sent() as u64,
            page: is_page(req),
            ip: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_canonical()),
            country: ctx.ip.as_ref().and_then(|i| i.country()).unwrap_or(""),
            asn: ctx.ip.as_ref().map_or(0, |i| i.asn),
            ja4: info.map_or("", |i| i.ja4.as_str()),
            client: match info {
                Some(i) => i.known.map_or("unknown", |k| &k.name),
                None => "",
            },
            user_agent: req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or(""),
            visitor: visitor(ctx),
            bot: ctx.bot.map_or("", |b| b.class),
            bot_name: ctx.named_bot.map_or("", |(named, _)| named.name.as_str()),
            bot_category: ctx.named_bot.map_or("", |(named, _)| named.category),
            action: ctx.action.unwrap_or("passed"),
            shield: ctx.shield.unwrap_or(""),
            rules: &ctx.matched_rules,
            attacks: ctx.waf.as_ref().map_or(&[][..], |w| &w.attack_types[..]),
            behaviour: behaviour.as_deref().unwrap_or(""),
            sensor: ctx.sensor.as_ref().map_or("", |a| a.outcome.name()),
            cache: if self.cache.is_some() { cache_status(session, ctx) } else { "" },
            took: ctx.started.map(|at| at.elapsed()),
            origin: ctx.origin_took,
            inspection: inspection(ctx),
            found_in: ctx.waf.as_ref().map_or("", |w| w.location.as_str()),
            bot_score: ctx.bot.map(|b| b.score),
        });
    }

    /// Puts the request, as it ended, into the event log.
    fn record(&self, session: &Session, e: Option<&Error>, ctx: &Ctx, events: &waf_events::Events) {
        let req = session.req_header();
        let host = request_host(req).unwrap_or("");
        let site = ctx.routed.as_ref();
        let info = client_info(session);
        let header = |name: http::HeaderName| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
        // put together only for the few requests that have them
        let behaviour = ctx
            .behaviour
            .as_ref()
            .filter(|o| !o.findings.is_empty())
            .map(|o| o.findings.names().collect::<Vec<_>>().join("+"));
        let sensor_findings = ctx.sensor.as_ref().filter(|a| !a.findings.is_empty()).map(|a| a.finding_names().collect::<Vec<_>>().join("+"));
        let error = e.map(|e| e.to_string());
        let fetch = |name: &'static str| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
        let names = HeaderNames(&req.headers);
        events.record(&waf_events::Event {
            site: site.map_or("", |s| s.name.as_str()),
            host: strip_port(host),
            method: req.method.as_str(),
            path: req.uri.path(),
            status: session.response_written().map_or(0, |r| r.status.as_u16()),
            tls: is_tls(session),
            http2: session.is_http2(),
            page: is_page(req),
            received: ctx.body_bytes,
            sent: session.body_bytes_sent() as u64,
            ip: session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_canonical()),
            country: ctx.ip.as_ref().and_then(|i| i.country()).unwrap_or(""),
            asn: ctx.ip.as_ref().map_or(0, |i| i.asn),
            threat: ctx.ip.as_ref().map_or(0, |i| i.threat),
            ja3: info.map_or("", |i| i.ja3.as_str()),
            ja4: info.map_or("", |i| i.ja4.as_str()),
            h2: info.and_then(|i| i.h2.get()).map_or("", String::as_str),
            client: match info {
                Some(i) => i.known.map_or("unknown", |k| &k.name),
                None => "",
            },
            user_agent: header(http::header::USER_AGENT),
            referer: header(http::header::REFERER),
            visitor: visitor(ctx),
            bot_score: ctx.bot.map(|b| b.score),
            bot: ctx.bot.map_or("", |b| b.class),
            bot_name: ctx.named_bot.map_or("", |(named, _)| named.name.as_str()),
            bot_category: ctx.named_bot.map_or("", |(named, _)| named.category),
            signals: &ctx.signals,
            action: ctx.action.unwrap_or("passed"),
            shield: ctx.shield.unwrap_or(""),
            rules: &ctx.matched_rules,
            attacks: ctx.waf.as_ref().map_or(&[][..], |w| &w.attack_types[..]),
            waf_score: ctx.waf.as_ref().map_or(0, |w| w.score),
            waf_location: ctx.waf.as_ref().map_or("", |w| &w.location),
            waf_param: ctx.waf.as_ref().map_or("", |w| &w.param),
            behaviour: behaviour.as_deref().unwrap_or(""),
            sensor: ctx.sensor.as_ref().map_or("", |a| a.outcome.name()),
            sensor_findings: sensor_findings.as_deref().unwrap_or(""),
            cache: if self.cache.is_some() { cache_status(session, ctx) } else { "" },
            challenge: ctx.challenge_id.as_deref().unwrap_or(""),
            error: error.as_deref().unwrap_or(""),
            took: ctx.started.map(|at| at.elapsed()),
            origin: ctx.origin_took,
            query: req.uri.query().unwrap_or(""),
            content_type: header(http::header::CONTENT_TYPE),
            accept: header(http::header::ACCEPT),
            accept_language: header(http::header::ACCEPT_LANGUAGE),
            accept_encoding: header(http::header::ACCEPT_ENCODING),
            fetch: [fetch("sec-fetch-site"), fetch("sec-fetch-mode"), fetch("sec-fetch-dest")],
            headers: Some(&names),
            cookie: header(http::header::COOKIE),
            waf_keywords: ctx.waf.as_ref().map_or(&[][..], |w| &w.keywords[..]),
            waf_value: ctx.waf.as_ref().map_or("", |w| &w.sample),
            response_type: session
                .response_written()
                .and_then(|r| r.headers.get(http::header::CONTENT_TYPE))
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        });
    }

    /// Acts on what was found in a piece of the request body: the rules get a
    /// second look, now that `waf.*` describes the body, and then the inspection
    /// itself decides.
    fn judge_body(&self, session: &Session, ctx: &mut Ctx, waap: &Waap, found: Option<WaapVerdict>) -> Result<()> {
        let Some(found) = found else {
            return Ok(());
        };
        let refuse = ctx.waf_prevent && waap.of(&ctx.waf_site).refuses(found.threat);
        if ctx.waf.as_ref().is_none_or(|known| found.score > known.score) {
            ctx.waf = Some(found);
        }
        match self.run_rules(session, ctx, Phase::Body) {
            Some(Outcome::Refuse(..)) => {
                ctx.action = Some("blocked");
                return Error::e_explain(ErrorType::HTTPStatus(403), "request body refused by a rule");
            }
            Some(Outcome::Allow) => {
                ctx.action = Some("allowed");
                ctx.waf_prevent = false;
                ctx.waf_stream = None;
                return Ok(());
            }
            _ => {}
        }
        if refuse {
            ctx.action = Some("waf-blocked");
            return Error::e_explain(ErrorType::HTTPStatus(403), "request body refused by content inspection");
        }
        Ok(())
    }

    /// Judges what a body stream found, when it is worse than anything known:
    /// a stream reports its worst so far after every piece.
    fn judge_stream(&self, session: &Session, ctx: &mut Ctx, waap: &Waap, found: Option<WaapVerdict>) -> Result<()> {
        let new = found.filter(|found| ctx.waf.as_ref().is_none_or(|known| found.score > known.score));
        self.judge_body(session, ctx, waap, new)
    }

    /// The body was not read through. In a compression that cannot be undone
    /// here it may hold anything, and is refused; when the time for inspection
    /// ran out, it is refused or the rest let through unread, as configured.
    fn not_read(&self, ctx: &mut Ctx, waap: &Waap, read: Read) -> Result<()> {
        ctx.waf_stream = None;
        if ctx.waf_prevent && read == Read::Unreadable {
            ctx.action = Some("waf-unreadable");
            return Error::e_explain(ErrorType::HTTPStatus(415), "request body in an encoding that cannot be inspected");
        }
        if ctx.waf_prevent && read == Read::OutOfTime && waap.time.when_exceeded == Exceeded::Refuse {
            ctx.action = Some("waf-over-time");
            return Error::e_explain(ErrorType::HTTPStatus(413), "request body takes too long to inspect");
        }
        if ctx.action.is_none() {
            ctx.action = Some("waf-partly-read");
        }
        Ok(())
    }

    /// The dashboard's way in. Signing in costs the agent a password hash, so
    /// a write through its API that carries neither a session nor a key must
    /// come from a browser the sensor ran in (the sign-in page runs it), or one
    /// that passed the check. Returns whether the request was answered here.
    async fn dashboard_gate(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        let req = session.req_header();
        let write = !matches!(req.method, http::Method::GET | http::Method::HEAD | http::Method::OPTIONS);
        let signed_in = req.headers.contains_key(http::header::AUTHORIZATION)
            || cookies(req).split(';').any(|c| c.trim().strip_prefix(crate::config::DASHBOARD_SESSION).is_some_and(|rest| rest.starts_with('=')));
        if let (Some(sensor), true, true, false) = (&self.sensor, ctx.is_api, write, signed_in) {
            let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
            let ja4 = client_info(session).map_or("", |info| info.ja4.as_str());
            let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
            let ran = ctx.sid.as_deref().is_some_and(|sid| sensor.runs_in(sid, client_ip, ja4, user_agent));
            if !(ctx.verified || ran) {
                ctx.action = Some("dashboard-unproven");
                let body = Bytes::from_static(b"{\"error\":\"This browser has not been checked yet: reload the page and try again.\"}");
                respond(session, 403, &[(http::header::CONTENT_TYPE, "application/json".into())], body).await?;
                return Ok(true);
            }
        }
        match self.agent.take() {
            Some(slot) => ctx.agent_slot = Some(slot),
            None => {
                ctx.action = Some("dashboard-busy");
                let body = Bytes::from_static(b"{\"error\":\"The dashboard is busy: try again in a few seconds.\"}");
                respond(session, 503, &[(http::header::CONTENT_TYPE, "application/json".into()), (http::header::RETRY_AFTER, "5".into())], body).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Puts the request on its client's behaviour record. Verified crawlers and API
    /// callers are programs by right: their behaviour is not recorded.
    fn observe(&self, session: &Session, ctx: &mut Ctx, site: Option<&Site>, paused: bool) {
        let req = session.req_header();
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        if let (Some(behaviour), Some(site), Some(ip), false, false, false) = (&self.behaviour, site, client_ip, ctx.is_api, good_bot(ctx), paused) {
            let header = |name| req.headers.get(name).and_then(|v: &http::HeaderValue| v.to_str().ok());
            let path = req.uri.path();
            let request = behaviour::Request {
                site: &site.name,
                ip,
                tls_stack: client_info(session).and_then(|info| info.ja4.split('_').nth(1)).unwrap_or(""),
                path,
                kind: Kind::of(req.method.as_str(), header("sec-fetch-dest"), header("accept").unwrap_or(""), path),
                linked: behaviour::linked(header("sec-fetch-site"), header("referer").unwrap_or(""), strip_port(request_host(req).unwrap_or(""))),
                has_cookie: req.headers.contains_key(http::header::COOKIE),
            };
            ctx.behaviour = Some(behaviour.observe(&request, Instant::now()));
        }
    }

    /// Who the client is: its stack, its address, what its browser reported, how it
    /// behaved so far.
    fn judge(&self, session: &Session, ctx: &mut Ctx, mut verdict: Verdict, claims_browser: bool) {
        let req = session.req_header();
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let (is_api, good_bot) = (ctx.is_api, good_bot(ctx));
        ctx.signals.push_str(verdict.class);
        if let Some((named, _)) = ctx.named_bot {
            ctx.signals.push(',');
            ctx.signals.push_str(&named.name);
        }
        if let Some(ip) = &ctx.ip {
            ctx.signals.push(',');
            ctx.signals.push_str(bot::IpKind::of(ip).name());
            verdict = bot::combine(verdict, ip);
        } else {
            verdict = bot::without_ip(verdict);
        }
        // The view from inside the browser, for pages people visit
        if let (Some(sensor), Some(sid), false) = (&self.sensor, &ctx.sid, is_api) {
            let ja4 = client_info(session).map_or("", |info| info.ja4.as_str());
            let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
            if let Some(assessment) = sensor.assess(sid, client_ip, ja4, user_agent) {
                verdict = bot::apply_sensor(verdict, &assessment);
                ctx.signals.push_str(",sensor-");
                ctx.signals.push_str(assessment.outcome.name());
                // a person on a real browser: the TLS stack in front of it is people's
                if let (waf_security::sensor::Outcome::Clean, true, Some(info), Some(ip)) = (assessment.outcome, assessment.human_input, client_info(session), client_ip) {
                    waf_security::ja4db::db().seen_with_people(&info.ja4, ip);
                }
                ctx.sensor = Some(assessment);
            }
        }
        // Nothing known of this visitor: then what is known of its client, the
        // address and TLS stack, which stay the same when the cookie is dropped.
        // It was served the script on pages; did anything come back? Crawlers
        // and other declared programs are not expected to run it.
        if let (Some(sensor), None, Some(ip), true, false, false) = (&self.sensor, &ctx.sensor, client_ip, claims_browser, is_api, good_bot) {
            use waf_security::sensor::{Outcome, Silence};
            match sensor.silence(ip, client_info(session).map_or("", |info| info.ja4.as_str())) {
                Some(Silence::Missing) => {
                    let missing = Assessment { outcome: Outcome::Missing, findings: Vec::new(), human_input: false };
                    verdict = bot::apply_sensor(verdict, &missing);
                    ctx.signals.push_str(",sensor-missing");
                    ctx.sensor = Some(missing);
                }
                Some(Silence::Unproven) => {
                    verdict = bot::cap_unproven(verdict);
                    ctx.signals.push_str(",sensor-unanswered");
                }
                None => {}
            }
        }
        if let Some(found) = ctx.behaviour.map(|o| o.findings).filter(|f| !f.is_empty()) {
            for name in found.names() {
                ctx.signals.push_str(",behaviour-");
                ctx.signals.push_str(name);
            }
            // a person caught out clicks through the challenge once, and is believed
            if !ctx.verified {
                verdict = bot::apply_behaviour(verdict, found);
            }
        }
        ctx.bot = Some(verdict);
    }

    /// Decides the exceptions among the rules, before anything can stop the request.
    fn except(&self, session: &Session, ctx: &mut Ctx) {
        if ctx.unruled {
            return;
        }
        let policy = self.policy.load();
        let exceptions = &policy.of(ctx.routed.as_ref().map(|s| s.name.as_str())).exceptions;
        if exceptions.is_empty() {
            return;
        }
        let mut matched = std::mem::take(&mut ctx.matched_rules);
        ctx.skip = with_facts(session, ctx, |facts| exceptions.of(facts, |id| note(&mut matched, id)));
        ctx.matched_rules = matched;
        if ctx.skip.rules {
            ctx.action = Some("allowed");
        }
        if ctx.skip.inspection {
            ctx.waf_selection = Some(Selection::Skip("allowed"));
        }
    }

    /// Whether they ask how the client was judged.
    fn exceptions_need_verdict(&self, ctx: &Ctx) -> bool {
        !ctx.unruled && self.policy.load().of(ctx.routed.as_ref().map(|s| s.name.as_str())).exceptions.need_verdict()
    }

    /// Runs the rules of one phase and returns what the first deciding rule
    /// decided. Rules that only count or log let the next rule run.
    fn run_rules(&self, session: &Session, ctx: &mut Ctx, phase: Phase) -> Option<Outcome> {
        if ctx.unruled {
            return None;
        }
        let policy = self.policy.load();
        let policy = policy.of(ctx.routed.as_ref().map(|s| s.name.as_str()));
        let wanted = |needs: Stage| (needs == Stage::Inspection) != (phase == Phase::Before);
        if !policy.rules.rules().iter().any(|rule| wanted(rule.needs)) {
            return None;
        }
        let (skip, has_pass) = (ctx.skip, ctx.has_pass);
        let mut matched = std::mem::take(&mut ctx.matched_rules);
        let mut outcome = None;
        let mut cache_rule = None;
        with_facts(session, ctx, |facts| policy.rules.evaluate(facts, |index, rule| {
            if !wanted(rule.needs) {
                return Flow::Continue;
            }
            let action = &policy.actions[index];
            if skip.rules && rule.id != BLOCK_LIST && matches!(action, Action::Block(_) | Action::Challenge(_) | Action::RateLimit(_)) {
                return Flow::Continue;
            }
            // past the head, only what can still act on a request in flight
            if phase == Phase::Body && !matches!(action, Action::Block(_) | Action::Allow | Action::Log) {
                return Flow::Continue;
            }
            note(&mut matched, &rule.id);
            match action {
                Action::Block(block) => {
                    outcome = Some(Outcome::Refuse("blocked", block.status, block.body.clone(), None));
                    Flow::Stop
                }
                Action::Allow => {
                    outcome = Some(Outcome::Allow);
                    Flow::Stop
                }
                Action::Log => {
                    info!(
                        "rule {} matched: {} \"{} {}{}\" bot={}/{} waf={}/{}",
                        rule.id, facts.ip, facts.method, facts.host, facts.uri, facts.bot_score, facts.bot_class, facts.waf_score, facts.waf_threat
                    );
                    Flow::Continue
                }
                Action::Challenge(mode) => {
                    if has_pass {
                        Flow::Continue
                    } else {
                        outcome = Some(Outcome::Challenge(*mode));
                        Flow::Stop
                    }
                }
                Action::Cache(rule) => {
                    cache_rule.get_or_insert_with(|| rule.clone());
                    Flow::Continue
                }
                Action::RateLimit(rl) => {
                    let key = rl.key(&self.limiter, &policy.counters[index], facts);
                    match self.limiter.check(key, &rl.limit) {
                        Decision::Allow => Flow::Continue,
                        Decision::Limited { .. } if rl.log_only => {
                            info!("rule {} would refuse: {} \"{} {}{}\" (log only)", rule.id, facts.ip, facts.method, facts.host, facts.uri);
                            Flow::Continue
                        }
                        Decision::Limited { retry_after } => {
                            outcome = Some(Outcome::Refuse("rate-limited", rl.status, String::new(), Some(retry_after)));
                            Flow::Stop
                        }
                    }
                }
            }
        }));
        ctx.matched_rules = matched;
        if ctx.cache_rule.is_none() {
            ctx.cache_rule = cache_rule;
        }
        outcome
    }

    /// Answers a request the rules decided on. True if a response was sent.
    async fn act_on(&self, session: &mut Session, ctx: &mut Ctx, outcome: Option<Outcome>) -> Result<bool> {
        match outcome {
            Some(Outcome::Refuse(label, status, body, retry_after)) => {
                ctx.action = Some(label);
                let mut headers = vec![(http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string())];
                if let Some(retry_after) = retry_after {
                    headers.push((http::header::RETRY_AFTER, retry_seconds(retry_after)));
                }
                respond(session, status, &headers, Bytes::from(body)).await?;
                Ok(true)
            }
            Some(Outcome::Challenge(mode)) => {
                let (is_api, score) = (ctx.is_api, ctx.bot.map_or(0, |b| b.score));
                self.challenge(session, ctx, mode, is_api, score).await?;
                Ok(true)
            }
            Some(Outcome::Allow) => {
                ctx.action = Some("allowed");
                // an allow rule also lets the content through unjudged
                ctx.waf_prevent = false;
                ctx.waf_body = None;
                ctx.waf_stream = None;
                ctx.waf_selection = Some(Selection::Skip("allowed"));
                Ok(false)
            }
            None => Ok(false),
        }
    }

    /// The shield's verdict on a request. True if a response was sent.
    async fn shield(&self, session: &mut Session, ctx: &mut Ctx, shield: &Shield, site: &str) -> Result<bool> {
        let req = session.req_header();
        let path = req.uri.path();
        let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok());
        let ja4 = client_info(session).map(|info| info.ja4.as_str());
        let verified = ctx.verified;
        // where the challenge could be shown: see `act_on_shield`
        let page = self.sensor.is_some() && is_page(req) && !ctx.is_api;
        let Some(ip) = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()) else {
            return Ok(false);
        };
        let decision = shield.check(
            &ShieldRequest { ip, site, method: req.method.as_str(), path, ja4, user_agent, verified, page, api: ctx.is_api, excepted: ctx.skip.shield },
            std::time::Instant::now(),
        );
        let path = path.to_string();
        self.act_on_shield(session, ctx, decision, &path).await
    }

    /// Answers a request as the shield decided. True if a response was sent.
    async fn act_on_shield(&self, session: &mut Session, ctx: &mut Ctx, decision: ShieldDecision, path: &str) -> Result<bool> {
        ctx.shield = (!decision.is_allow()).then(|| decision.reason().map_or("", |r| r.as_str()));
        // The challenge's own script and reports must get through what is aimed at
        // the flood as a whole, or nobody can pass it.
        let own = path == inject::SCRIPT_PATH || path == inject::REPORT_PATH || path == inject::CHECK_PATH;
        let shared = |reason| matches!(reason, Reason::AttackPath | Reason::AttackJa4 | Reason::AttackUserAgent);
        match decision {
            ShieldDecision::Allow => Ok(false),
            ShieldDecision::Throttle { reason, .. } if own && shared(reason) && self.sensor.is_some() => Ok(false),
            ShieldDecision::Challenge { reason } => {
                if own {
                    return Ok(false);
                }
                if self.sensor.is_none() {
                    // No way to ask a client to prove itself. An attack is then
                    // left to the rate limits; a banned network stays refused.
                    if reason != Reason::NetworkBanned {
                        return Ok(false);
                    }
                    ctx.action = Some("shield-throttled");
                    count_refusal(session);
                    respond(session, 429, &[(http::header::RETRY_AFTER, "60".to_string())], Bytes::from_static(b"Too many requests\n")).await?;
                    return Ok(true);
                }
                let score = ctx.bot.map_or(0, |b| b.score);
                let is_api = ctx.is_api;
                self.challenge(session, ctx, Mode::Managed, is_api, score).await?;
                Ok(true)
            }
            // A value the flood shares with people (a path, a browser's TLS stack or
            // User-Agent): a person asking for a page gets the challenge instead, and
            // once through is not throttled again. What one address does alone stays a 429.
            ShieldDecision::Throttle { reason, .. } if shared(reason) && self.sensor.is_some() && is_page(session.req_header()) && !ctx.is_api => {
                let score = ctx.bot.map_or(0, |b| b.score);
                let is_api = ctx.is_api;
                self.challenge(session, ctx, Mode::Managed, is_api, score).await?;
                Ok(true)
            }
            ShieldDecision::Throttle { retry_after, .. } => {
                ctx.action = Some("shield-throttled");
                count_refusal(session);
                let headers = [(http::header::RETRY_AFTER, retry_seconds(retry_after))];
                respond(session, 429, &headers, Bytes::from_static(b"Too many requests\n")).await?;
                Ok(true)
            }
            ShieldDecision::Drop { .. } => {
                ctx.action = Some("shield-dropped");
                // as little as possible, and the connection is not kept, nor on
                // HTTP/2 any other request the client has open on it
                close_connection(session);
                respond(session, 403, &[(http::header::CONNECTION, "close".to_string())], Bytes::new()).await?;
                Ok(true)
            }
        }
    }

    /// The answer to an ACME challenge, when this server has it. The token is
    /// a plain name, so nothing outside the folders is read; one it does not
    /// have goes on to the site, whose origin may be getting its own.
    fn acme_answer(&self, req: &RequestHeader) -> Option<Vec<u8>> {
        let token = req.uri.path().strip_prefix("/.well-known/acme-challenge/")?;
        let plain = !token.is_empty() && token.len() <= 128 && token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !plain {
            return None;
        }
        self.acme_dirs.iter().find_map(|dir| std::fs::read(dir.join(token)).ok())
    }

    /// Puts the sensor's script into a page from the origin, when the page lets
    /// it run, before the page is compressed and cached: a copy served from the
    /// cache has it already.
    fn tag_page(resp: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        let content_type = resp.headers.get(http::header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
        let is_html = content_type.trim_start().to_ascii_lowercase().starts_with("text/html");
        if resp.status != 200 || !is_html || resp.headers.contains_key(http::header::CONTENT_ENCODING) {
            return Ok(());
        }
        // Every policy on the page has to let the script run
        let mut nonce = None;
        for policy in resp.headers.get_all(http::header::CONTENT_SECURITY_POLICY) {
            match inject::csp(policy.to_str().unwrap_or("")) {
                Csp::Blocked => return Ok(()),
                Csp::Nonce(n) => nonce = Some(n),
                Csp::Allowed => {}
            }
        }
        ctx.injector = Some(Injector::new(inject::script_tag(nonce.as_deref())));
        // The page grows, so its length is no longer what the backend said
        resp.remove_header(&http::header::CONTENT_LENGTH);
        // HTTP/1.0 has no chunking; there the body simply ends when the connection does
        if resp.version != http::Version::HTTP_10 {
            resp.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
        }
        resp.insert_header(TAGGED, "1")?;
        Ok(())
    }

    /// The visitor was given a page with the script in it: from the origin
    /// now, or from the cache when that copy is known to have had it put in.
    fn page_tagged(&self, session: &Session, ctx: &Ctx) {
        if let (Some(sensor), Some(sid)) = (&self.sensor, &ctx.sid) {
            let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
            sensor.page_tagged(sid, client_ip, client_info(session).map_or("", |info| info.ja4.as_str()), fetched_ahead(session.req_header()));
        }
    }
}

/// A page the browser fetched ahead of a navigation that may not come, and
/// does not run until then. Prerendered pages do run, and are not among them.
fn fetched_ahead(req: &RequestHeader) -> bool {
    ["sec-purpose", "purpose", "x-moz"].iter().any(|name| {
        req.headers.get(*name).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("prefetch") && !v.contains("prerender"))
    })
}

/// Whole seconds, rounded up so the client does not retry a moment too early.
fn retry_seconds(after: Duration) -> String {
    after.as_millis().div_ceil(1000).max(1).to_string()
}

/// Where a request comes from, for content inspection's learning.
/// Runs one inspection of the body with what is left of the request's time,
/// and counts what it took.
fn timed_inspection<T>(ctx: &mut Ctx, waap: &Waap, bytes: usize, inspect: impl FnOnce(&Ctx, Instant) -> (T, Read)) -> (T, Read) {
    let started = Instant::now();
    ctx.waf_bytes += bytes;
    let left = waap.time_allowed(ctx.waf_bytes).saturating_sub(ctx.waf_spent);
    let (found, read) = inspect(ctx, started + left);
    ctx.waf_spent += started.elapsed();
    (found, if read == Read::All && left.is_zero() { Read::OutOfTime } else { read })
}

fn waf_origin<'a>(req: &'a RequestHeader, ctx: &'a Ctx, cookies: &'a str) -> waf_waap::engine::Origin<'a> {
    let header = |name: &str| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    waf_waap::engine::Origin {
        site: &ctx.waf_site,
        source: &ctx.waf_source,
        sender: &ctx.waf_sender,
        proxy_ip: ctx.waf_proxy_ip.as_deref(),
        sm_user: header("sm_user"),
        user_agent: header("user-agent"),
        uri: req.uri.path_and_query().map_or("/", |p| p.as_str()),
        host: strip_port(request_host(req).unwrap_or("")),
        referer: header("referer"),
        // what the client claims, not what the proxy sets: learning may use it
        // to tell users behind one address apart
        x_forwarded_for: header("x-forwarded-for"),
        cookie: cookies,
        deadline: None,
    }
}

/// What a `cache` rule said about the request, or nothing.
fn cache_rule(ctx: &Ctx) -> &waf_cache::Override {
    ctx.cache_rule.as_deref().unwrap_or(&waf_cache::policy::NO_RULE)
}

/// How the cache served a request, for the response header and the log.
fn cache_status(session: &Session, ctx: &Ctx) -> &'static str {
    match session.cache.phase() {
        CachePhase::Hit => "hit",
        CachePhase::Miss => "miss",
        CachePhase::Stale | CachePhase::StaleUpdating => "stale",
        CachePhase::Expired => "expired",
        CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_) => "revalidated",
        CachePhase::Bypass => "bypass",
        CachePhase::Disabled(_) | CachePhase::Uninit | CachePhase::CacheKey => match ctx.cache_bypass {
            Some(_) => "bypass",
            None => "dynamic",
        },
    }
}

/// What became of content inspection: "inspected", or why not, or not fully.
fn inspection(ctx: &Ctx) -> &'static str {
    match ctx.action {
        Some("waf-over-time") => return "over-time",
        Some("waf-too-large") => return "too-large",
        Some("waf-unreadable") => return "unreadable",
        Some("waf-partly-read") => return "partly-read",
        _ => {}
    }
    match ctx.waf_selection {
        Some(Selection::Skip("budget")) => "busy",
        Some(Selection::Refuse) => "busy-refused",
        Some(selection) => selection.name(),
        None => "",
    }
}

/// Person or program, as far as the request showed: the sensor's word for a
/// person at the keyboard, otherwise the bot score.
fn visitor(ctx: &Ctx) -> &'static str {
    use waf_security::sensor::Outcome;
    if ctx.sensor.as_ref().is_some_and(|a| a.human_input && a.outcome == Outcome::Clean) {
        return "human";
    }
    match ctx.bot {
        Some(b) if b.class == bot::VERIFIED_BOT.class => "verified-bot",
        Some(b) if b.score <= 1 => "automated",
        Some(b) if b.score < 30 => "likely-automated",
        Some(_) => "likely-human",
        // turned away before it was looked at
        None => "unscored",
    }
}

/// The headers the proxy itself sets for the origin, lowercase.
const OWN_HEADERS: [&str; 15] = [
    "x-dazy-way",
    "x-forwarded-for",
    "x-real-ip",
    "x-forwarded-proto",
    "x-bot-sensor",
    "x-waf-rules",
    "x-ip-country",
    "x-ip-asn",
    "x-ip-threat",
    "x-bot-score",
    "x-bot-class",
    "x-bot-signals",
    "x-ja3",
    "x-ja4",
    "x-h2-fingerprint",
];

/// Whether a header name (lowercase, as HTTP libraries keep them) is one of
/// the proxy's own written with `_` for some of its `-`.
fn spelled_like_ours(name: &str) -> bool {
    name.contains('_') && OWN_HEADERS.iter().any(|own| own.len() == name.len() && own.bytes().zip(name.bytes()).all(|(o, n)| o == n || (o == b'-' && n == b'_')))
}

/// A page someone navigates to, as opposed to what a page loads.
/// The names of a request's headers, for the event log.
struct HeaderNames<'a>(&'a http::HeaderMap);

impl waf_events::Names for HeaderNames<'_> {
    fn each(&self, take: &mut dyn FnMut(&str)) {
        self.0.keys().for_each(|name| take(name.as_str()));
    }
}

fn is_page(req: &RequestHeader) -> bool {
    let accept = req.headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    req.method == http::Method::GET && accept.contains("text/html")
}

/// A WebSocket handshake, whole: the method, version and headers one cannot
/// be made without (RFC 6455, 4.1). `Upgrade: websocket` alone is a header
/// anyone can add to a request for a page.
fn is_websocket_handshake(req: &RequestHeader) -> bool {
    let header = |name: &str| req.headers.get(name).map(|v| v.as_bytes().trim_ascii());
    req.method == http::Method::GET
        && req.version == http::Version::HTTP_11
        && header("upgrade").is_some_and(|v| v.eq_ignore_ascii_case(b"websocket"))
        && req.headers.get_all(http::header::CONNECTION).iter().any(|v| v.as_bytes().split(|c| *c == b',').any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade")))
        && header("sec-websocket-version") == Some(b"13")
        // sixteen random bytes in base64
        && header("sec-websocket-key").is_some_and(|key| key.len() == 24 && key.ends_with(b"=="))
        // a page is not what the client asks for
        && !req.headers.get(http::header::ACCEPT).is_some_and(|v| v.as_bytes().windows(9).any(|w| w.eq_ignore_ascii_case(b"text/html")))
}

fn request_host(req: &RequestHeader) -> Option<&str> {
    // HTTP/2 carries the host in :authority (the URI), HTTP/1 in the Host header
    req.uri
        .host()
        .or_else(|| req.headers.get(http::header::HOST)?.to_str().ok())
}

/// All cookies of a request. HTTP/2 clients send them as several header fields.
fn cookies(req: &RequestHeader) -> String {
    let mut all = String::new();
    for value in req.headers.get_all(http::header::COOKIE).iter().filter_map(|v| v.to_str().ok()) {
        if !all.is_empty() {
            all.push_str("; ");
        }
        all.push_str(value);
    }
    all
}

fn is_tls(session: &Session) -> bool {
    session
        .digest()
        .is_some_and(|d| d.ssl_digest.is_some())
}

/// How rule evaluation ended, when a rule decided the request's fate.
enum Outcome {
    Allow,
    /// Label for the log, status, body, and when to retry.
    Refuse(&'static str, u16, String, Option<Duration>),
    Challenge(Mode),
}

/// When the rules are run. Rules that ask about content inspection (`waf.*`)
/// wait until the request has been inspected; all others run before, so a
/// request they refuse is never inspected at all.
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    /// Rules that do not need inspection.
    Before,
    /// Rules that do, once the URL, headers and cookies were inspected.
    Head,
    /// The same rules once more, if the body turned out suspicious. The request
    /// is on its way to the backend by then: only block, allow and log act.
    Body,
}

/// A crawler checked to be the one it names, or whose address is known for one.
fn good_bot(ctx: &Ctx) -> bool {
    ctx.ip.is_some_and(|ip| ip.has(flag::GOOD_BOT)) || ctx.named_bot.is_some_and(|(_, v)| v == Verification::Verified)
}

/// Has a request judged by what the rules can ask about it.
fn with_facts<T>(session: &Session, ctx: &Ctx, judge: impl FnOnce(&Facts<'_>) -> T) -> T {
    let req = session.req_header();
    let header = |name| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
    let cookies = cookies(req);
    let tls = client_info(session);
    let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
    let sensor_findings: Vec<&str> = ctx.sensor.iter().flat_map(Assessment::finding_names).collect();
    let behaviour_findings: Vec<&str> = ctx.behaviour.iter().flat_map(|o| o.findings.names()).collect();
    let waf = ctx.waf.as_ref();
    let waf_attack_types: Vec<&str> = waf.iter().flat_map(|w| w.attack_types.iter().map(String::as_str)).collect();
    // rules read the path and the host in their normal form: `//login` and
    // `/%6cogin` are `/login` to the origin, and must be to a rule about it
    let raw_uri = req.uri.path_and_query().map_or("/", |p| p.as_str());
    let path = waf_rules::normal::path(req.uri.path());
    let uri = match (&path, req.uri.query()) {
        (std::borrow::Cow::Borrowed(_), _) => std::borrow::Cow::Borrowed(raw_uri),
        (std::borrow::Cow::Owned(path), Some(query)) => format!("{path}?{query}").into(),
        (std::borrow::Cow::Owned(path), None) => path.as_str().into(),
    };
    let host = waf_rules::normal::host(strip_port(request_host(req).unwrap_or("")));
    let facts = Facts {
        host: &host,
        method: req.method.as_str(),
        uri: &uri,
        path: &path,
        raw_uri,
        raw_path: req.uri.path(),
        query: req.uri.query().unwrap_or(""),
        version: match req.version {
            http::Version::HTTP_2 => "HTTP/2",
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_3 => "HTTP/3",
            _ => "HTTP/1.1",
        },
        user_agent: header(http::header::USER_AGENT),
        referer: header(http::header::REFERER),
        cookie: &cookies,
        headers: &req.headers,
        ssl: is_tls(session),
        is_api: ctx.is_api,
        ip: client_ip.map_or(std::net::Ipv4Addr::UNSPECIFIED.into(), |ip| ip.to_canonical()),
        ip_info: ctx.ip.as_ref().map(ip_facts),
        bot_score: ctx.bot.map_or(0, |b| b.score),
        bot_class: ctx.bot.map_or("", |b| b.class),
        bot_name: ctx.named_bot.map_or("", |(named, _)| named.name.as_str()),
        bot_category: ctx.named_bot.map_or("", |(named, _)| named.category),
        // by our own check, or by the provider's word for the address
        bot_verified: ctx.bot == Some(bot::VERIFIED_BOT),
        ja3: tls.map_or("", |t| &t.ja3),
        ja4: tls.map_or("", |t| &t.ja4),
        tls_client_kind: tls.and_then(|t| t.known).map_or("unknown", |k| k.kind.name()),
        tls_client_name: tls.and_then(|t| t.known).map_or("", |k| &k.name),
        h2_fingerprint: tls.and_then(|t| t.h2.get()).map_or("", |s| s),
        sensor_status: match (&ctx.sensor, &ctx.sid) {
            (Some(assessment), _) => assessment.outcome.name(),
            (None, Some(_)) => "pending",
            (None, None) => "none",
        },
        sensor_findings: &sensor_findings,
        behaviour_findings: &behaviour_findings,
        waf_score: waf.map_or(0, |w| w.score),
        waf_threat: waf.map_or("none", |w| w.threat.name()),
        waf_attack_types: &waf_attack_types,
        waf_location: waf.map_or("", |w| w.location.as_str()),
    };
    judge(&facts)
}

/// Adds a rule's id to the ones a request matched.
fn note(matched: &mut String, id: &str) {
    if !matched.is_empty() {
        matched.push(',');
    }
    matched.push_str(id);
}

fn ip_facts(ip: &IpInfo) -> IpFacts<'_> {
    IpFacts {
        country: ip.country().unwrap_or(""),
        asn: ip.asn,
        threat_score: ip.threat,
        is_tor: ip.has(flag::TOR),
        is_proxy: ip.has(flag::PROXY | flag::RESIDENTIAL_PROXY),
        is_vpn: ip.has(flag::VPN),
        is_relay: ip.has(flag::RELAY),
        is_datacenter: ip.has(flag::DATACENTER),
        is_attacker: ip.has(flag::ATTACKER),
        is_bot: ip.has(flag::BOT),
        is_verified_bot: ip.has(flag::GOOD_BOT),
    }
}

fn client_info(session: &Session) -> Option<&ClientInfo> {
    connection(session).map(|c| &c.client)
}

fn connection(session: &Session) -> Option<&Connection> {
    session.digest()?.ssl_digest.as_ref()?.extension.get()
}

/// The client's connection, with or without TLS.
fn closer(session: &Session) -> Option<&Closer> {
    let digest = session.digest()?;
    match &digest.ssl_digest {
        Some(ssl) => ssl.extension.get::<Connection>().map(Connection::closer),
        None => digest.proxy_digest.as_ref()?.user_data.as_ref()?.downcast_ref::<Admitted>().map(|admitted| &admitted.0),
    }
}

/// Ends the client's connection once this response is out, with every other
/// request on it if it is HTTP/2.
fn close_connection(session: &mut Session) {
    session.set_keepalive(None);
    if let Some(closer) = closer(session) {
        closer.close();
    }
}

/// Counts a refusal against the client's connection, and ends the connection
/// once it has seen enough of them.
fn count_refusal(session: &mut Session) {
    if closer(session).is_some_and(Closer::refused) {
        close_connection(session);
    }
}

#[async_trait]
impl ProxyHttp for WafProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx { started: Some(Instant::now()), ..Ctx::default() }
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        let limits = &self.limits;
        session.set_read_timeout(Some(Duration::from_secs(limits.client_read_timeout_secs)));
        session.set_write_timeout(Some(Duration::from_secs(limits.client_write_timeout_secs)));
        // An idle connection costs memory and a file descriptor. With room to
        // spare it is kept; as the proxy fills up it is kept for less, and
        // near the limit closed once answered: whoever holds connections open
        // to use them up then has to keep making new ones, under the rate limits.
        let pressure = self.shield.as_ref().map_or(0.0, |shield| shield.connection_pressure());
        session.set_keepalive(match pressure {
            p if p >= 0.9 => None,
            p if p >= 0.75 => Some(limits.keepalive_under_pressure_secs.min(limits.keepalive_timeout_secs)),
            _ => Some(limits.keepalive_timeout_secs),
        });
        if let Some(closer) = closer(session) {
            closer.request_began();
        }

        let req = session.req_header();
        let host = request_host(req).map(str::to_string);
        // Unknown hosts are refused further down, after the rules have seen them
        let routes = self.routes.load();
        let site = host.as_deref().and_then(|h| routes.sites.get(h)).or(routes.default_site.as_ref()).cloned();
        drop(routes);
        ctx.routed = site.clone();
        // `dashboard_listen` serves the dashboard and nothing else, and the
        // public listeners serve it only while it is public
        let local = session.server_addr().and_then(|a| a.as_inet()).copied();
        let private = self.private_listen.is_some_and(|listen| local.is_some_and(|l| l.port() == listen.port() && (listen.ip().is_unspecified() || l.ip() == listen.ip())));
        let access = site.as_ref().and_then(|s| s.dashboard.as_ref()).map(|d| if private { &d.private } else { &d.public });
        match access {
            None if private => {
                session.respond_error(421).await?;
                return Ok(true);
            }
            None => {}
            Some(None) => {
                session.respond_error(421).await?;
                return Ok(true);
            }
            Some(Some(allow)) => {
                let ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
                // the certificate authority checks from addresses of its own
                if !allow.is_empty() && !ip.is_some_and(|ip| allow.has(ip)) && self.acme_answer(session.req_header()).is_none() {
                    session.respond_error(403).await?;
                    return Ok(true);
                }
                ctx.unruled = true;
                ctx.dashboard_way = Some(if private { "private" } else { "public" });
            }
        }
        let paused = site.as_ref().is_some_and(|s| s.paused);
        ctx.unruled |= paused;
        let req = session.req_header();
        let is_api = site.as_ref().is_some_and(|s| s.api.covers(&waf_rules::normal::path(req.uri.path())));

        ctx.is_api = is_api;
        let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok());
        let mut verdict = if is_api {
            bot::classify_api(user_agent, client_info(session))
        } else {
            bot::classify(user_agent, client_info(session))
        };
        // A browser claim, against the headers browsers add by themselves
        let has = |name: &str| req.headers.contains_key(name);
        let shape = bot::RequestShape {
            tls: is_tls(session),
            fetch_metadata: has("sec-fetch-site") || has("sec-fetch-mode") || has("sec-fetch-dest"),
            websocket: is_websocket_handshake(req),
        };
        verdict = bot::check_headers(verdict, user_agent, client_info(session), shape, is_api);
        let claims_browser = bot::claims_browser(verdict);
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        // Memory read only; an unknown IP is queued and scored from its next request on
        ctx.ip = self.ip_intel.as_ref().zip(client_ip).and_then(|(intel, ip)| intel.lookup(ip));

        // A client has proven itself by passing the challenge or, while there is
        // an attack to be spared from, by being a person the sensor has seen
        // using this very browser.
        if let Some(sensor) = &self.sensor {
            let cookies = cookies(req);
            let ja4 = client_info(session).map_or("", |info| info.ja4.as_str());
            let user_agent = user_agent.unwrap_or("");
            // The visitor id is only believed if we signed it
            ctx.sid = cookies
                .split(';')
                .find_map(|c| c.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
                .and_then(|value| sensor.visitor(value))
                .map(str::to_string);
            let site_name = site.as_ref().map(|s| s.name.as_str());
            let attack = self.shield.as_ref().is_some_and(|shield| shield.under_attack(site_name) || shield.under_attack(None));
            // A page's own calls (fetch, XHR) cannot answer a challenge: during
            // an attack they go through if they come from a browser the script
            // ran in, such as a tab opened before it.
            let page = is_page(req);
            // The pass spares its holder the rules' challenge. What it spares it of
            // the shield's measures against a flood is counted, once per request:
            // a pass used faster than one browser would is a pass handed round.
            let (checks, host) = (sensor.challenge(), strip_port(request_host(req).unwrap_or("")));
            ctx.has_pass = checks.has_pass(&cookies, host, client_ip, ja4, user_agent);
            ctx.verified = (ctx.has_pass && checks.use_pass(&cookies, host, client_ip, ja4, user_agent))
                || (attack
                    && ctx.sid.as_deref().is_some_and(|sid| sensor.vouches_for(sid, client_ip, ja4, user_agent) || (!page && sensor.runs_in(sid, client_ip, ja4, user_agent))));
        }

        // A bot that names itself is checked to be the one it names. A verified
        // one is spared what the shield does to unproven clients in an attack.
        if let (Some(bots), Some(ip)) = (self.verified_bots, client_ip) {
            if let Some(named) = user_agent.and_then(|ua| bots.identify(ua)) {
                // a banned client is about to be dropped: no lookup is spent on it
                let now = Instant::now();
                let banned = self.shield.as_ref().is_some_and(|shield| shield.client_status(ip, now).banned_for.is_some());
                let verification = bots.verify(named, ip, now, !banned).await;
                verdict = bot::known_bot(verdict, verification);
                ctx.verified |= verification == Verification::Verified;
                ctx.named_bot = Some((named, verification));
            }
        }

        // The exceptions come before all that could stop the request. The sensor's
        // own requests are never judged.
        let judged = self.exceptions_need_verdict(ctx) && ![inject::CHECK_PATH, inject::REPORT_PATH, inject::SCRIPT_PATH].contains(&req.uri.path());
        if judged {
            self.observe(session, ctx, site.as_deref(), paused);
            self.judge(session, ctx, verdict, claims_browser);
        }
        self.except(session, ctx);

        // 1. The shield: floods and abusive clients are turned away before
        //    anything else is spent on them.
        if let Some(shield) = &self.shield {
            let site_name = site.as_ref().map_or("", |s| s.name.as_str());
            if self.shield(session, ctx, shield, site_name).await? {
                return Ok(true);
            }
        }
        if let Some(answer) = self.acme_answer(session.req_header()) {
            ctx.action = Some("acme-challenge");
            respond(session, 200, &[(http::header::CONTENT_TYPE, "text/plain".to_string())], answer.into()).await?;
            return Ok(true);
        }

        // 2. Who the client is, unless an exception had to know already.
        if !judged {
            self.observe(session, ctx, site.as_deref(), paused);
        }
        let req = session.req_header();
        let cookies = cookies(req);
        if let Some(sensor) = &self.sensor {
            let path = req.uri.path();
            let is_report = path == inject::REPORT_PATH;
            if path == inject::CHECK_PATH {
                let view = ClientView::of(session, ctx.ip);
                self.check_script(session, ctx, sensor, view).await?;
                return Ok(true);
            }
            if is_report || path == inject::SCRIPT_PATH {
                let view = ClientView::of(session, ctx.ip);
                self.sensor_endpoint(session, ctx, sensor, view, is_report).await?;
                return Ok(true);
            }
        }

        if !judged {
            self.judge(session, ctx, verdict, claims_browser);
        }

        // Plain HTTP on a site that is HTTPS only goes there first, as Cloudflare's
        // "Always Use HTTPS" does: the rules judge the request where it will be served.
        let req = session.req_header();
        if site.as_ref().is_some_and(|s| s.force_https) && !is_tls(session) {
            // force_https sites are matched by name, so `host` is present unless this is the default site
            let Some(host) = host.as_deref() else {
                session.respond_error(400).await?;
                return Ok(true);
            };
            let host = host.rsplit_once(':').map_or(host, |(h, _)| h);
            let path = req.uri.path_and_query().map_or("/", |p| p.as_str());
            let location = format!("https://{host}{path}");
            let mut resp = ResponseHeader::build(308, Some(2))?;
            resp.insert_header(http::header::LOCATION, location)?;
            resp.insert_header(http::header::CONTENT_LENGTH, "0")?;
            session.write_response_header(Box::new(resp), true).await?;
            return Ok(true);
        }

        if ctx.dashboard_way.is_some() && self.dashboard_gate(session, ctx).await? {
            return Ok(true);
        }

        // 3. The rules that do not need content inspection: rate limits,
        //    bot and verification rules, blocks and allows.
        let outcome = self.run_rules(session, ctx, Phase::Before);
        if self.act_on(session, ctx, outcome).await? {
            return Ok(true);
        }
        let req = session.req_header();

        // 4. Cheap checks on the request itself.
        let Some(site) = site else {
            session.respond_error(421).await?;
            return Ok(true);
        };
        if limits.max_request_body_bytes > 0 {
            let declared = req
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()?.parse::<u64>().ok());
            if declared.is_some_and(|len| len > limits.max_request_body_bytes) {
                session.respond_error(413).await?;
                return Ok(true);
            }
        }

        // 5. Content inspection, for what got this far and is worth it.
        let mode = self.waap.as_ref().filter(|_| !site.paused).map(|w| site.waap.unwrap_or(w.mode)).unwrap_or(WaapMode::Off);
        if let (Some(waap), true, None) = (&self.waap, mode != WaapMode::Off, ctx.waf_selection) {
            let under_attack = self.shield.as_ref().is_some_and(|s| s.under_attack(Some(&site.name)));
            let selection = waap.select(req, ctx.bot.map_or(0, |b| b.score), ctx.sensor.as_ref().is_some_and(|a| a.human_input), under_attack);
            ctx.waf_selection = Some(selection);
            match selection {
                Selection::Inspect => {
                    let headers: Vec<(&[u8], &[u8])> = req.headers.iter().map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())).collect();
                    ctx.waf_site = site.name.clone();
                    ctx.waf_source = client_ip.map(|ip| ip.to_canonical().to_string()).unwrap_or_default();
                    ctx.waf_sender = waap.source_identifiers.identify(&ctx.waf_source, req.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())));
                    ctx.waf_proxy_ip = waap.source_identifiers.proxy_address(&ctx.waf_source, req.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()));
                    let (found, complete) = waap.inspect_head(&waf_origin(req, ctx, &cookies), headers.iter().copied());
                    ctx.waf = found;
                    ctx.waf_prevent = mode == WaapMode::Prevent;
                    if !complete {
                        if ctx.waf_prevent && waap.time.when_exceeded == Exceeded::Refuse {
                            ctx.action = Some("waf-over-time");
                            count_refusal(session);
                            respond(session, 431, &[], Bytes::from_static(b"Request headers take too long to inspect\n")).await?;
                            return Ok(true);
                        }
                        ctx.action = Some("waf-partly-read");
                    }
                    ctx.waf_body = Some(Vec::new());
                }
                Selection::Refuse => {
                    ctx.action = Some("waf-busy");
                    let headers = [(http::header::RETRY_AFTER, "5".to_string())];
                    respond(session, 503, &headers, Bytes::from_static(b"Service busy\n")).await?;
                    return Ok(true);
                }
                Selection::Skip(_) => {}
            }

            // 6. The rules that ask what inspection found, then inspection's own verdict.
            if selection == Selection::Inspect {
                let outcome = self.run_rules(session, ctx, Phase::Head);
                if self.act_on(session, ctx, outcome).await? {
                    return Ok(true);
                }
                if let (Some(found), true) = (&ctx.waf, ctx.waf_prevent) {
                    if waap.of(&ctx.waf_site).refuses(found.threat) {
                        ctx.action = Some("waf-blocked");
                        let headers = [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string())];
                        respond(session, 403, &headers, Bytes::from_static(b"Request blocked\n")).await?;
                        return Ok(true);
                    }
                }
            }
        }
        let req = session.req_header();

        if let Some(sensor) = self.sensor.as_ref().filter(|_| !is_api && site.sensor && !site.paused) {
            let accept = req.headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
            if req.method == http::Method::GET && accept.contains("text/html") {
                if ctx.sid.is_none() {
                    let (sid, cookie) = sensor.new_visitor();
                    ctx.sid = Some(sid);
                    ctx.new_cookie = Some(cookie);
                }
                ctx.may_inject = true;
            }
        }
        // A copy kept in an encoding this visitor does not take (an origin
        // that ignored what it was asked for) is unpacked on the way out.
        // Pages the sensor goes into are asked for uncompressed, and the
        // script put in before they are compressed and cached (`tag_page`).
        let Session { downstream_session, downstream_modules_ctx, .. } = session;
        if let Some(compression) = downstream_modules_ctx.get_mut::<ResponseCompression>() {
            compression.adjust_decompression(true);
            compression.request_filter(downstream_session.req_header());
        }

        ctx.site = Some(site);
        Ok(false)
    }

    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<()> {
        let (Some(cache), Some(site)) = (&self.cache, &ctx.site) else {
            return Ok(());
        };
        let settings = waf_cache::CacheSettings { site: &site.cache, rule: cache_rule(ctx) };
        if let Some(reason) = waf_cache::policy::request_bypass(session.req_header(), &settings) {
            ctx.cache_bypass = Some(reason);
            return Ok(());
        }
        if cache.development.active(&site.name, Instant::now()) {
            ctx.cache_bypass = Some("development");
            return Ok(());
        }
        session.cache.enable(cache.store, None, Some(cache.predictor), Some(cache.lock), None);
        session.cache.set_max_file_size_bytes(cache.max_object);
        Ok(())
    }

    fn cache_key_callback(&self, session: &Session, ctx: &mut Ctx) -> Result<CacheKey> {
        let req = session.req_header();
        let default_site = waf_cache::SiteCache::default();
        let site = ctx.site.as_ref().map_or(&default_site, |site| &site.cache);
        let settings = waf_cache::CacheSettings { site, rule: cache_rule(ctx) };
        let scheme = if is_tls(session) { "https" } else { "http" };
        let host = strip_port(request_host(req).unwrap_or(""));
        let url = waf_cache::policy::key_url(scheme, host, req.uri.path(), req.uri.query(), &settings);
        Ok(CacheKey::new(url, ""))
    }

    fn response_cache_filter(&self, session: &Session, resp: &ResponseHeader, ctx: &mut Ctx) -> Result<RespCacheable> {
        let Some(site) = &ctx.site else {
            return Ok(RespCacheable::Uncacheable(pingora_cache::NoCacheReason::NeverEnabled));
        };
        let settings = waf_cache::CacheSettings { site: &site.cache, rule: cache_rule(ctx) };
        Ok(waf_cache::policy::response_cacheable(resp, session.req_header().uri.path(), false, &settings))
    }

    /// After a cache miss, before the origin: a miss on something the cache
    /// should have answered counts towards the client's miss limit and the
    /// path's busting guard. Pingora calls this only once the cache has missed.
    async fn proxy_upstream_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        if !self.admit_upload(session, ctx).await? {
            return Ok(false);
        }
        let (Some(shield), Some(site), false) = (&self.shield, &ctx.site, ctx.skip.shield) else {
            return Ok(true);
        };
        if !session.cache.enabled() || !matches!(session.cache.phase(), CachePhase::Miss | CachePhase::Expired) {
            return Ok(true);
        }
        let req = session.req_header();
        let path = req.uri.path().to_string();
        // what was meant to be answered from the cache: a static file, or what a rule caches
        let expected = waf_cache::policy::is_static_path(&path) || cache_rule(ctx).ttl.is_some() || !cache_rule(ctx).ttl_by_status.is_empty();
        let Some(ip) = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip()) else {
            return Ok(true);
        };
        if !expected {
            return Ok(true);
        }
        let miss = waf_shield::Miss { ip, site: &site.name, path: &path, has_query: req.uri.query().is_some_and(|q| !q.is_empty()), verified: ctx.verified };
        let decision = shield.check_miss(&miss, Instant::now());
        if decision.is_allow() {
            return Ok(true);
        }
        // nothing will be fetched for the cache now
        session.cache.disable(pingora_cache::NoCacheReason::DeclinedToUpstream);
        Ok(!self.act_on_shield(session, ctx, decision, &path).await?)
    }

    /// Within the time the site allows (Pingora checks it before asking):
    /// while a fresh copy is fetched in the background, and when the origin
    /// cannot answer properly, which includes every backend being down.
    fn should_serve_stale(&self, _session: &mut Session, _ctx: &mut Ctx, error: Option<&Error>) -> bool {
        error.is_none_or(|e| matches!(e.etype(), ErrorType::HTTPStatus(code) if *code >= 500) || e.esource() == &pingora::ErrorSource::Upstream)
    }

    /// Pingora's own answer to a failed request, without its name in it.
    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, _ctx: &mut Ctx) -> FailToProxy
    where
        Ctx: Send + Sync,
    {
        let error_code = failure_status(e);
        if error_code > 0 {
            let mut resp = ServerSession::generate_error(error_code);
            resp.remove_header(&http::header::SERVER);
            if let Err(e) = session.write_error_response(resp, Bytes::new()).await {
                log::debug!("an error response was not sent: {e}");
            }
        }
        FailToProxy { error_code, can_reuse_downstream: false }
    }

    fn cache_vary_filter(&self, meta: &CacheMeta, ctx: &mut Ctx, req: &RequestHeader) -> Option<HashBinary> {
        waf_cache::policy::variance(meta, req, ctx.may_inject, &cache_rule(ctx).key)
    }

    /// Puts the sensor's script into pages and compresses what the origin
    /// sent uncompressed, before it is cached.
    async fn upstream_response_filter(&self, session: &mut Session, resp: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        ctx.origin_took = ctx.origin_started.map(|at| at.elapsed());
        let Some(compressible) = ctx.site.as_ref().map(|site| waf_cache::compress::compressible(resp, &site.compression)) else {
            return Ok(());
        };
        if ctx.may_inject && session.req_header().method != http::Method::HEAD {
            Self::tag_page(resp, ctx)?;
        }
        let Some(site) = ctx.site.as_ref().filter(|_| compressible) else {
            return Ok(());
        };
        // the copy for one encoding is not the copy for another
        waf_cache::compress::vary_on_encoding(resp)?;
        let req = session.req_header();
        if req.method == http::Method::HEAD {
            return Ok(());
        }
        // what will be kept is compressed harder: once for many visitors
        let settings = waf_cache::CacheSettings { site: &site.cache, rule: cache_rule(ctx) };
        let cached = session.cache.enabled() && matches!(waf_cache::policy::response_cacheable(resp, req.uri.path(), false, &settings), RespCacheable::Cacheable(_));
        ctx.encoder = waf_cache::compress::Encoder::start(resp, waf_cache::policy::encoding(req), &site.compression, cached)?;
        Ok(())
    }

    fn upstream_response_body_filter(&self, session: &mut Session, body: &mut Option<Bytes>, end_of_stream: bool, ctx: &mut Ctx) -> Result<Option<Duration>> {
        if let Some(injector) = &mut ctx.injector {
            let already = injector.injected();
            injector.feed(body, end_of_stream);
            let (injected, settled) = (injector.injected(), injector.injected() || end_of_stream);
            if injected && !already && session.subrequest_ctx.is_none() {
                self.page_tagged(session, ctx);
            }
            if let (Some(cache), true, true) = (&self.cache, settled, session.cache.enabled()) {
                cache.tagged.insert(tagged_key(session), injected);
            }
            if settled {
                ctx.injector = None;
            }
        }
        if let Some(encoder) = &mut ctx.encoder {
            encoder.feed(body, end_of_stream)?;
        }
        Ok(None)
    }

    async fn response_filter(&self, session: &mut Session, resp: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        // for the cache to purge by, not for visitors
        resp.remove_header("cache-tag");
        if self.cache.is_some() {
            resp.insert_header("X-Cache-Status", cache_status(session, ctx))?;
            // never for a request kept out of the cache (signed in, credentials):
            // its page is that visitor's alone
            let browser = waf_cache::policy::browser_cache_control(resp, cache_rule(ctx)).filter(|_| ctx.cache_bypass.is_none());
            if let Some(browser) = browser {
                resp.insert_header(http::header::CACHE_CONTROL, browser)?;
            }
        }
        let tagged = resp.remove_header(TAGGED).is_some();
        if !ctx.may_inject || !tagged {
            return Ok(());
        }
        if let Some(cookie) = ctx.new_cookie.take() {
            resp.append_header(http::header::SET_COOKIE, sensor_cookie(&cookie, is_tls(session)))?;
        }
        // from the origin, the page is counted once the script is in it
        let cached = matches!(session.cache.phase(), CachePhase::Hit | CachePhase::Stale | CachePhase::StaleUpdating | CachePhase::Revalidated | CachePhase::RevalidatedNoCache(_));
        if cached && self.cache.as_ref().is_some_and(|cache| cache.tagged.get(&tagged_key(session)) == Some(true)) {
            self.page_tagged(session, ctx);
        }
        Ok(())
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        let arrived = body.as_ref().map_or(0, |b| b.len());
        ctx.body_bytes += arrived as u64;
        if arrived > 0 {
            ctx.body_last = Some(Instant::now());
            if let Some(upload) = &ctx.upload {
                upload.arrived();
            }
        }
        // Enforces the limit for chunked / HTTP/2 bodies that declare no length
        let max = self.limits.max_request_body_bytes;
        if max > 0 && ctx.body_bytes > max {
            ctx.upload = None;
            return Error::e_explain(ErrorType::HTTPStatus(413), "request body too large");
        }
        // A body that trickles in holds its place, and the origin's connection,
        // for as long as it likes: it gets a time to get going, and from then
        // on has to keep up a minimum rate
        let rate = self.limits.body_min_rate;
        if let (Some(started), true, false) = (ctx.body_started, rate > 0, end_of_stream) {
            let allowed = Duration::from_secs(self.limits.body_grace_secs) + Duration::from_secs_f64(ctx.body_bytes as f64 / rate as f64);
            if started.elapsed() > allowed {
                ctx.action = Some("body-too-slow");
                self.slow_body(session, ctx);
                // on HTTP/2, with every other request the client has open
                close_connection(session);
                return Error::e_explain(ErrorType::HTTPStatus(408), "request body too slow");
            }
        }
        let result = self.inspect_body_piece(session, body, end_of_stream, ctx).await;
        match &mut ctx.upload {
            _ if end_of_stream || result.is_err() => ctx.upload = None,
            // Past the part that is held: from here the origin sets the pace
            // as much as the client, so the body is no longer watched
            Some(upload) if arrived > 0 && ctx.waf_body.is_none() => upload.unwatch(),
            _ => {}
        }
        result
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let site = ctx.site.as_ref().expect("site is set by request_filter");
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let Some(backend) = site.lb.select(client_ip) else {
            return Error::e_explain(ErrorType::HTTPStatus(502), "no healthy upstream");
        };

        let mut peer = HttpPeer::new(backend, site.upstream_tls, site.upstream_sni.clone());
        let up = &site.upstream;
        let opts = &mut peer.options;
        opts.connection_timeout = Some(Duration::from_millis(up.connect_timeout_ms));
        opts.total_connection_timeout = Some(Duration::from_millis(up.connect_timeout_ms * 2));
        opts.read_timeout = Some(Duration::from_secs(up.read_timeout_secs));
        opts.write_timeout = Some(Duration::from_secs(up.write_timeout_secs));
        opts.idle_timeout = Some(Duration::from_secs(up.idle_timeout_secs));
        if site.upstream_tls {
            opts.alpn = ALPN::H2H1;
        }
        Ok(Box::new(peer))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        _peer: &HttpPeer,
        ctx: &mut Ctx,
        mut e: Box<Error>,
    ) -> Box<Error> {
        if ctx.connect_tries < ctx.site.as_ref().map_or(self.upstream.connect_retries, |s| s.upstream.connect_retries) {
            ctx.connect_tries += 1;
            e.set_retry(true);
        }
        e
    }

    fn suppress_error_log(&self, _session: &Session, _ctx: &Ctx, error: &Error) -> bool {
        // Our own body-limit rejections; an attacker must not be able to flood the error log
        matches!(error.etype(), ErrorType::HTTPStatus(413 | 403 | 408 | 415 | 429 | 503))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        ctx.origin_started = Some(Instant::now());
        // The proxy now reads the body. HTTP/1 gives each read a timeout; on
        // HTTP/2 Pingora has none, so until the first of the body is here, and
        // for as long as it is held for inspection, the upload is watched and
        // its connection ended if the body stops arriving. (Later, the origin
        // sets the pace too, and its read timeout ends a body that stalls.)
        if session.is_http2() {
            if let (Some(upload), Some(closer)) = (&mut ctx.upload, closer(session)) {
                upload.watch(closer.clone());
            }
        }
        if ctx.may_inject {
            upstream_request.remove_header(&http::header::ACCEPT_ENCODING);
        } else if session.cache.enabled() || ctx.site.as_ref().is_some_and(|site| site.compression.enabled) {
            // the one encoding this visitor gets, or plain: what comes back is
            // what is cached for that encoding, or what is compressed into it
            let encoding = waf_cache::compress::upstream_encoding(waf_cache::policy::encoding(session.req_header()));
            upstream_request.insert_header(http::header::ACCEPT_ENCODING, encoding)?;
        }
        for name in waf_cache::policy::REWRITING_HEADERS {
            upstream_request.remove_header(*name);
        }
        // what would change the answer without being part of its key; an API
        // client may need it on what is not cached
        if session.cache.enabled() {
            for name in waf_cache::policy::UNKEYED_HEADERS {
                upstream_request.remove_header(*name);
            }
        }
        // What the proxy tells the origin under these names is overwritten or
        // removed below. Their spellings with `_` are not, and CGI, WSGI and Rack
        // read `X_Bot_Score` as the same variable as `X-Bot-Score`: those go.
        let disguised: Vec<http::HeaderName> = upstream_request.headers.keys().filter(|name| spelled_like_ours(name.as_str())).cloned().collect();
        for name in &disguised {
            upstream_request.remove_header(name);
        }
        // We are the edge: client-supplied forwarding headers are untrusted and get overwritten.
        if let Some(ip) = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_canonical()) {
            let ip = ip.to_string();
            upstream_request.insert_header("X-Forwarded-For", &ip)?;
            upstream_request.insert_header("X-Real-IP", &ip)?;
        }
        let proto = if is_tls(session) { "https" } else { "http" };
        upstream_request.insert_header("X-Forwarded-Proto", proto)?;
        // which way in the dashboard was reached: confirming a new way needs it
        upstream_request.remove_header("x-dazy-way");
        if let Some(way) = ctx.dashboard_way {
            upstream_request.insert_header("X-Dazy-Way", way)?;
        }

        // Never let a client claim its own fingerprint or score
        let forward = ctx.site.as_ref().map_or(self.upstream.forward_fingerprints, |s| s.upstream.forward_fingerprints);
        let info = client_info(session).filter(|_| forward);
        let bot = ctx.bot.filter(|_| forward);
        let score = bot.map(|b| b.score.to_string());
        let ip = ctx.ip.filter(|_| forward);
        let asn = ip.filter(|i| i.asn != 0).map(|i| i.asn.to_string());
        let threat = ip.map(|i| i.threat.to_string());
        let rules = Some(ctx.matched_rules.as_str()).filter(|r| forward && !r.is_empty());
        let sensor_findings = ctx.sensor.as_ref().filter(|_| forward).map(|a| a.finding_names().collect::<Vec<_>>().join(","));
        let fingerprints = [
            ("X-Bot-Sensor", sensor_findings.as_deref().filter(|f| !f.is_empty())),
            ("X-WAF-Rules", rules),
            ("X-IP-Country", ip.as_ref().and_then(|i| i.country())),
            ("X-IP-ASN", asn.as_deref()),
            ("X-IP-Threat", threat.as_deref()),
            ("X-Bot-Score", score.as_deref()),
            ("X-Bot-Class", bot.map(|b| b.class)),
            ("X-Bot-Signals", bot.map(|_| ctx.signals.as_str())),
            ("X-JA3", info.map(|i| i.ja3.as_str())),
            ("X-JA4", info.map(|i| i.ja4.as_str())),
            ("X-H2-Fingerprint", info.and_then(|i| i.h2.get()).map(String::as_str)),
        ];
        for (name, value) in fingerprints {
            match value {
                Some(v) => upstream_request.insert_header(name, v)?,
                None => drop(upstream_request.remove_header(name)),
            }
        }
        Ok(())
    }

    async fn logging(&self, session: &mut Session, e: Option<&Error>, ctx: &mut Ctx) {
        if let (Some(behaviour), Some(observed)) = (&self.behaviour, &ctx.behaviour) {
            let tls = is_tls(session);
            let (status, sets_cookie) = session.response_written().map_or((0, false), |resp| {
                let set_cookies = resp.headers.get_all(http::header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok());
                (resp.status.as_u16(), behaviour::sets_cookie(set_cookies, tls))
            });
            behaviour.answered(observed, status, sets_cookie);
        }
        if let Some(closer) = closer(session) {
            closer.request_ended();
        }
        // A request that ended with its body still on the way: was it the
        // client that stopped sending? Either the watch ended its connection, or
        // the origin gave up waiting while nothing had come from the client.
        if let Some(upload) = ctx.upload.take() {
            let quiet = Duration::from_secs(self.limits.client_read_timeout_secs);
            let origin_gave_up = e.is_some_and(|e| e.etype() == &ErrorType::ReadTimedout && e.esource() == &pingora::ErrorSource::Upstream)
                && ctx.body_last.or(ctx.body_started).is_some_and(|at| at.elapsed() >= quiet);
            if upload.stalled() {
                ctx.action = Some("body-stalled");
                ctx.shield = Some(Reason::SlowBody.as_str());
            } else if origin_gave_up {
                ctx.action = Some("body-stalled");
                self.slow_body(session, ctx);
            }
        }
        if let Some(stats) = &self.stats {
            self.count(session, ctx, stats);
        }
        if let Some(events) = &self.events {
            self.record(session, e, ctx, events);
        }
        if !self.access_log {
            return;
        }
        let req = session.req_header();
        let status = session.response_written().map_or(0, |r| r.status.as_u16());
        let client = session
            .client_addr()
            .map(|a| a.to_string())
            .unwrap_or_default();
        if let (Some("waf-blocked"), Some(found)) = (ctx.action, &ctx.waf) {
            // what exactly gave the request away, for tuning exceptions
            info!("waf blocked {client}: {} in {}:{} indicators={:?}", found.attack_types.join(", "), found.location, found.param, found.keywords);
        }
        let info = client_info(session);
        info!(
            "{client} \"{} {} {}\" {status} bot={}/{} signals={} sensor={} shield={} waf={} rules={} action={}{} cache={} ip={} ja3={} ja4={} h2={} {}",
            req.method,
            request_host(req).unwrap_or("-"),
            req.uri.path(),
            ctx.bot.map_or(0, |b| b.score),
            ctx.bot.map_or("-", |b| b.class),
            ctx.signals,
            match &ctx.sensor {
                Some(a) if !a.findings.is_empty() => a.finding_names().collect::<Vec<_>>().join("+"),
                Some(_) => "none".to_string(),
                None => "-".to_string(),
            },
            ctx.shield.unwrap_or("-"),
            match (&ctx.waf, ctx.waf_selection) {
                (Some(w), _) => format!("{}/{}/{}:{}/{}", w.score, w.threat.name(), w.location, w.param, w.attack_types.join("+").replace(' ', "_")),
                (None, Some(selection)) => selection.name().to_string(),
                (None, None) => "-".to_string(),
            },
            if ctx.matched_rules.is_empty() { "-" } else { &ctx.matched_rules },
            ctx.action.unwrap_or("-"),
            ctx.challenge_id.as_ref().map(|id| format!(":{id}")).unwrap_or_default(),
            if self.cache.is_some() { cache_status(session, ctx) } else { "-" },
            ctx.ip.map_or("-".to_string(), |i| format!("{}/AS{}/{}", i.country().unwrap_or("-"), i.asn, i.threat)),
            info.map_or("-", |i| &i.ja3),
            info.map_or("-", |i| &i.ja4),
            info.and_then(|i| i.h2.get()).map_or("-", |s| s),
            e.map(|e| e.to_string()).unwrap_or_default(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_websocket_handshake_is_more_than_its_upgrade_header() {
        let request = |headers: &[(&'static str, &str)]| {
            let mut req = RequestHeader::build("GET", b"/chat", None).unwrap();
            for (name, value) in headers {
                req.append_header(*name, *value).unwrap();
            }
            req
        };
        let whole = [("Upgrade", "websocket"), ("Connection", "keep-alive, Upgrade"), ("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")];
        assert!(is_websocket_handshake(&request(&whole)));
        // the header a client adds to pass for one
        assert!(!is_websocket_handshake(&request(&[("Upgrade", "websocket")])));
        for missing in 0..whole.len() {
            let rest: Vec<_> = whole.iter().copied().enumerate().filter(|(i, _)| *i != missing).map(|(_, h)| h).collect();
            assert!(!is_websocket_handshake(&request(&rest)), "without {}", whole[missing].0);
        }
        // nor one that asks for a page
        let mut page = whole.to_vec();
        page.push(("Accept", "text/html,application/xhtml+xml"));
        assert!(!is_websocket_handshake(&request(&page)));
        let mut post = request(&whole);
        post.set_method(http::Method::POST);
        assert!(!is_websocket_handshake(&post));
    }

    #[test]
    fn underscore_spellings_of_our_headers_are_recognised() {
        for name in ["x_bot_score", "x-bot_score", "x_forwarded_for", "x_real-ip", "x_ja4", "x_h2_fingerprint"] {
            assert!(spelled_like_ours(name), "{name}");
        }
        // ours as we write them are overwritten or removed where they are set;
        // anyone else's headers are theirs, underscores or not
        for name in ["x-bot-score", "x-forwarded-for", "x_api_key", "sm_user", "x_bot_scores", "xxbot_score", "x_forwarded_host", ""] {
            assert!(!spelled_like_ours(name), "{name}");
        }
    }

    #[test]
    fn the_agent_is_given_only_so_many_requests_at_once() {
        let slots = AgentSlots::default();
        let held: Vec<_> = (0..AGENT_AT_ONCE).map(|_| slots.take().expect("a free slot")).collect();
        assert!(slots.take().is_none());
        drop(held);
        assert!(slots.take().is_some());
    }
}
