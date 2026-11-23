use crate::actions::{Action, Policy};
use crate::balancer::Balancer;
use crate::config::{ApiScope, Limits, UpstreamDefaults};
use crate::hostmap::{strip_port, HostMap};
use crate::inject::{self, Csp, Injector};
use crate::waap::{BeyondLimit, Mode as WaapMode, Verdict as WaapVerdict, Waap, TAIL_OVERLAP};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use log::info;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::compression::ResponseCompression;
use pingora::protocols::ALPN;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType, Result};
use std::sync::Arc;
use std::time::Duration;
use waf_ratelimit::{Decision, RateLimiter};
use waf_rules::{Facts, Flow, IpFacts};
use waf_security::bot::{self, Verdict};
use waf_security::challenge::{GateRequest, Mode};
use waf_security::ipintel::{flag, IpInfo, IpIntel};
use waf_security::sensor::{Assessment, Sensor, ServerView, COOKIE_NAME, MAX_REPORT_BYTES};
use waf_security::tls_fingerprint::ClientInfo;

pub struct Site {
    /// Its first host name.
    pub name: String,
    pub lb: Balancer,
    pub upstream_tls: bool,
    pub upstream_sni: String,
    pub force_https: bool,
    pub api: ApiScope,
    /// Content inspection mode for this site, if it differs from the global one.
    pub waap: Option<WaapMode>,
}

pub struct WafProxy {
    pub sites: HostMap<Arc<Site>>,
    pub default_site: Option<Arc<Site>>,
    pub limits: Limits,
    pub upstream: UpstreamDefaults,
    pub access_log: bool,
    pub ip_intel: Option<Arc<IpIntel>>,
    /// Swapped as a whole when the rules file changes.
    pub policy: Option<Arc<ArcSwap<Policy>>>,
    pub sensor: Option<Arc<Sensor>>,
    pub waap: Option<Arc<Waap>>,
    pub limiter: Arc<RateLimiter>,
}

#[derive(Default)]
pub struct Ctx {
    site: Option<Arc<Site>>,
    bot: Option<Verdict>,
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
    /// The worst thing content inspection found in this request.
    waf: Option<WaapVerdict>,
    /// Refuse the request if its body turns out to be an attack.
    waf_prevent: bool,
    /// The request body, held back until it has been inspected. `None` once it
    /// was let through, or when bodies are not inspected.
    waf_body: Option<Vec<u8>>,
    /// Past the size limit: the end of what was last forwarded, to be scanned
    /// again together with the next piece.
    waf_tail: Option<Vec<u8>>,
    is_api: bool,
    /// Site name and client address, as content inspection's learning knows them.
    waf_site: String,
    waf_source: String,
    /// Who the sender is for learning, and the proxy the request came through.
    waf_sender: String,
    waf_proxy_ip: Option<String>,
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
        }
    }
}

/// Answers the request ourselves, without involving a backend.
async fn respond(session: &mut Session, status: u16, headers: &[(http::HeaderName, String)], body: Bytes) -> Result<()> {
    let mut resp = ResponseHeader::build(status, Some(headers.len() + 1))?;
    for (name, value) in headers {
        resp.append_header(name, value)?;
    }
    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
    session.write_response_header(Box::new(resp), false).await?;
    session.write_response_body(Some(body), true).await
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

fn gzip(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut encoder = flate2::write::GzEncoder::new(Vec::with_capacity(data.len() / 2), flate2::Compression::new(3));
    encoder.write_all(data).expect("writing to memory");
    encoder.finish().expect("writing to memory")
}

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
                return respond(session, 405, &[], Bytes::new()).await;
            }
            let mut body = Vec::new();
            while let Some(chunk) = session.read_request_body().await? {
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
                    let mut headers = vec![(http::header::CONTENT_TYPE, "application/json".to_string()), no_store];
                    if reply.passed {
                        ctx.action = Some("challenge-passed");
                        let host = strip_port(request_host(session.req_header()).unwrap_or(""));
                        let pass = sensor.challenge().pass_cookie(host, &view.ja4, &view.user_agent, view.ssl);
                        headers.push((http::header::SET_COOKIE, pass));
                    }
                    respond(session, 200, &headers, reply.body.into()).await
                }
                // No reason given: whoever sent a bad report learns nothing from it
                None => respond(session, 400, &[no_store], Bytes::new()).await,
            };
        }

        if method != http::Method::GET {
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
            gzip(script.as_bytes())
        } else {
            script.into_bytes()
        };
        respond(session, 200, &headers, body.into()).await
    }

    /// Answers a challenged request: with the check page if a browser is asking for
    /// a page, otherwise with a plain refusal, since nothing else could run it.
    async fn challenge(&self, session: &mut Session, ctx: &mut Ctx, mode: Mode, is_api: bool, score: u8) -> Result<()> {
        let req = session.req_header();
        let accept = req.headers.get(http::header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
        let wants_page = req.method == http::Method::GET && accept.contains("text/html") && !is_api;
        let Some(sensor) = self.sensor.as_ref().filter(|_| wants_page) else {
            ctx.action = Some("challenge-refused");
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
        let (page, id) = if checks.locked(client) {
            ctx.action = Some("challenge-denied");
            checks.page(&host, client_ip, None)
        } else {
            ctx.action = Some("challenge");
            let sid = match ctx.sid.take() {
                Some(sid) => sid,
                None => {
                    let (sid, cookie) = sensor.new_visitor();
                    headers.push((http::header::SET_COOKIE, sensor_cookie(&cookie, view.ssl)));
                    sid
                }
            };
            let script = sensor.challenge_script(&sid, &view.as_view(), GateRequest { client, score, mode });
            checks.page(&host, client_ip, Some(&script))
        };
        ctx.challenge_id = Some(id);
        let body = if accepts_gzip(session) {
            headers.push((http::header::CONTENT_ENCODING, "gzip".to_string()));
            gzip(page.as_bytes())
        } else {
            page.into_bytes()
        };
        // 403, so a script does not mistake this page for the one it asked for
        respond(session, 403, &headers, body.into()).await
    }
}

impl WafProxy {
    /// Acts on what was found in a piece of the request body: the rules get a
    /// second look, now that `waf.*` describes the body, and then the inspection
    /// itself decides.
    fn judge_body(&self, session: &Session, ctx: &mut Ctx, waap: &Waap, found: Option<WaapVerdict>) -> Result<()> {
        let Some(found) = found else {
            return Ok(());
        };
        let refuse = ctx.waf_prevent && waap.refuses(found.threat);
        if ctx.waf.as_ref().is_none_or(|known| found.score > known.score) {
            ctx.waf = Some(found);
        }
        match self.rules_after_body(session, ctx) {
            Some(Flow::Stop) => {
                ctx.action = Some("blocked");
                return Error::e_explain(ErrorType::HTTPStatus(403), "request body refused by a rule");
            }
            // an allow rule
            Some(Flow::Continue) => {
                ctx.action = Some("allowed");
                ctx.waf_prevent = false;
                ctx.waf_tail = None;
                return Ok(());
            }
            None => {}
        }
        if refuse {
            ctx.action = Some("waf-blocked");
            return Error::e_explain(ErrorType::HTTPStatus(403), "request body refused by content inspection");
        }
        Ok(())
    }

    /// Runs the rules again for a request whose body turned out suspicious. By
    /// now the request is on its way to the backend, so only `block`, `allow`
    /// and `log` can still act: `Stop` for a block, `Continue` for an allow.
    /// A block answers with 403 whatever status the rule names.
    fn rules_after_body(&self, session: &Session, ctx: &mut Ctx) -> Option<Flow> {
        let policy = self.policy.as_ref()?.load();
        let req = session.req_header();
        let header = |name| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
        let cookies = cookies(req);
        let tls = client_info(session);
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let sensor_findings: Vec<&str> = ctx.sensor.iter().flat_map(Assessment::finding_names).collect();
        let waf = ctx.waf.clone();
        let waf_attack_types: Vec<&str> = waf.iter().flat_map(|w| w.attack_types.iter().map(String::as_str)).collect();
        let facts = Facts {
            host: strip_port(request_host(req).unwrap_or("")),
            method: req.method.as_str(),
            uri: req.uri.path_and_query().map_or("/", |p| p.as_str()),
            path: req.uri.path(),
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
            ja3: tls.map_or("", |t| &t.ja3),
            ja4: tls.map_or("", |t| &t.ja4),
            h2_fingerprint: tls.and_then(|t| t.h2.get()).map_or("", |s| s),
            sensor_status: match (&ctx.sensor, &ctx.sid) {
                (Some(assessment), _) => assessment.outcome.name(),
                (None, Some(_)) => "pending",
                (None, None) => "none",
            },
            sensor_findings: &sensor_findings,
            waf_score: waf.as_ref().map_or(0, |w| w.score),
            waf_threat: waf.as_ref().map_or("none", |w| w.threat.name()),
            waf_attack_types: &waf_attack_types,
            waf_location: waf.as_ref().map_or("", |w| w.location.as_str()),
        };
        let matched = &mut ctx.matched_rules;
        let mut decision = None;
        policy.rules.evaluate(&facts, |index, rule| {
            let action = &policy.actions[index];
            // a rule that already matched on the headers alone has had its say
            let again = matched.split(',').any(|id| id == rule.id);
            if !again && matches!(action, Action::Block(_) | Action::Allow | Action::Log) {
                if !matched.is_empty() {
                    matched.push(',');
                }
                matched.push_str(&rule.id);
            }
            match action {
                Action::Block(_) if !again => {
                    decision = Some(Flow::Stop);
                    Flow::Stop
                }
                Action::Allow => {
                    decision = Some(Flow::Continue);
                    Flow::Stop
                }
                Action::Log if !again => {
                    info!("rule {} matched on the body: {} \"{} {}{}\" waf={}/{}", rule.id, facts.ip, facts.method, facts.host, facts.uri, facts.waf_score, facts.waf_threat);
                    Flow::Continue
                }
                _ => Flow::Continue,
            }
        });
        decision
    }
}

/// Where a request comes from, for content inspection's learning.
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
    }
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
enum Outcome<'a> {
    Allow,
    /// Label for the log, status, body, and when to retry.
    Refuse(&'static str, u16, &'a str, Option<Duration>),
    Challenge(Mode),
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
    session.digest()?.ssl_digest.as_ref()?.extension.get()
}

#[async_trait]
impl ProxyHttp for WafProxy {
    type CTX = Ctx;

    fn new_ctx(&self) -> Ctx {
        Ctx::default()
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Ctx) -> Result<bool> {
        let limits = &self.limits;
        session.set_read_timeout(Some(Duration::from_secs(limits.client_read_timeout_secs)));
        session.set_write_timeout(Some(Duration::from_secs(limits.client_write_timeout_secs)));
        session.set_keepalive(Some(limits.keepalive_timeout_secs));

        let req = session.req_header();
        let host = request_host(req);
        // Unknown hosts are refused further down, after the rules have seen them
        let site = host
            .and_then(|h| self.sites.get(h))
            .or(self.default_site.as_ref())
            .cloned();
        let is_api = site.as_ref().is_some_and(|s| s.api.covers(req.uri.path()));

        ctx.is_api = is_api;
        let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok());
        let mut verdict = if is_api {
            bot::classify_api(user_agent, client_info(session))
        } else {
            bot::classify(user_agent, client_info(session))
        };
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        // Memory read only; an unknown IP is queued and scored from its next request on
        ctx.ip = self.ip_intel.as_ref().zip(client_ip).and_then(|(intel, ip)| intel.lookup(ip));

        let cookies = cookies(req);
        if let Some(sensor) = &self.sensor {
            // The visitor id is only believed if we signed it
            ctx.sid = cookies
                .split(';')
                .find_map(|c| c.trim().strip_prefix(COOKIE_NAME)?.strip_prefix('='))
                .and_then(|value| sensor.visitor(value))
                .map(str::to_string);

            let path = req.uri.path();
            let is_report = path == inject::REPORT_PATH;
            if is_report || path == inject::SCRIPT_PATH {
                let view = ClientView::of(session, ctx.ip);
                self.sensor_endpoint(session, ctx, sensor, view, is_report).await?;
                return Ok(true);
            }
        }

        // What the request carries, before the rules ask about it
        let waap = self.waap.as_ref().map(|w| (w, site.as_ref().and_then(|s| s.waap).unwrap_or(w.mode))).filter(|(_, mode)| *mode != WaapMode::Off);
        if let Some((waap, mode)) = &waap {
            let headers: Vec<(&[u8], &[u8])> = req.headers.iter().map(|(name, value)| (name.as_str().as_bytes(), value.as_bytes())).collect();
            ctx.waf_site = site.as_ref().map(|s| s.name.clone()).unwrap_or_default();
            ctx.waf_source = client_ip.map(|ip| ip.to_canonical().to_string()).unwrap_or_default();
            ctx.waf_sender = waap.source_identifiers.identify(&ctx.waf_source, req.headers.iter().map(|(n, v)| (n.as_str(), v.as_bytes())));
            ctx.waf_proxy_ip = req
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(waf_waap::source_id::proxy_address);
            ctx.waf = waap.inspect_head(&waf_origin(req, ctx, &cookies), headers.iter().copied());
            ctx.waf_prevent = *mode == WaapMode::Prevent;
            ctx.waf_body = Some(Vec::new());
        }

        ctx.signals.push_str(verdict.class);
        if let Some(ip) = &ctx.ip {
            ctx.signals.push(',');
            ctx.signals.push_str(bot::IpKind::of(ip).name());
            verdict = bot::combine(verdict, ip);
        }
        // The view from inside the browser, for pages people visit
        if let (Some(sensor), Some(sid), false) = (&self.sensor, &ctx.sid, is_api) {
            if let Some(assessment) = sensor.assess(sid) {
                verdict = bot::apply_sensor(verdict, &assessment);
                ctx.signals.push_str(",sensor-");
                ctx.signals.push_str(assessment.outcome.name());
                ctx.sensor = Some(assessment);
            }
        }
        ctx.bot = Some(verdict);

        if let Some(policy) = &self.policy {
            let policy = policy.load();
            let header = |name| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
            let tls = client_info(session);
            let sensor_findings: Vec<&str> = ctx.sensor.iter().flat_map(Assessment::finding_names).collect();
            let waf_attack_types: Vec<&str> = ctx.waf.iter().flat_map(|w| w.attack_types.iter().map(String::as_str)).collect();
            let facts = Facts {
                host: strip_port(host.unwrap_or("")),
                method: req.method.as_str(),
                uri: req.uri.path_and_query().map_or("/", |p| p.as_str()),
                path: req.uri.path(),
                query: req.uri.query().unwrap_or(""),
                version: match req.version {
                    http::Version::HTTP_2 => "HTTP/2",
                    http::Version::HTTP_10 => "HTTP/1.0",
                    http::Version::HTTP_3 => "HTTP/3",
                    _ => "HTTP/1.1",
                },
                user_agent: user_agent.unwrap_or(""),
                referer: header(http::header::REFERER),
                cookie: &cookies,
                headers: &req.headers,
                ssl: is_tls(session),
                is_api,
                ip: client_ip.map_or(std::net::Ipv4Addr::UNSPECIFIED.into(), |ip| ip.to_canonical()),
                ip_info: ctx.ip.as_ref().map(ip_facts),
                bot_score: verdict.score,
                bot_class: verdict.class,
                ja3: tls.map_or("", |t| &t.ja3),
                ja4: tls.map_or("", |t| &t.ja4),
                h2_fingerprint: tls.and_then(|t| t.h2.get()).map_or("", |s| s),
                sensor_status: match (&ctx.sensor, &ctx.sid) {
                    (Some(assessment), _) => assessment.outcome.name(),
                    (None, Some(_)) => "pending",
                    (None, None) => "none",
                },
                sensor_findings: &sensor_findings,
                waf_score: ctx.waf.as_ref().map_or(0, |w| w.score),
                waf_threat: ctx.waf.as_ref().map_or("none", |w| w.threat.name()),
                waf_attack_types: &waf_attack_types,
                waf_location: ctx.waf.as_ref().map_or("", |w| w.location.as_str()),
            };
            let matched = &mut ctx.matched_rules;
            let mut outcome = None;
            policy.rules.evaluate(&facts, |index, rule| {
                if !matched.is_empty() {
                    matched.push(',');
                }
                matched.push_str(&rule.id);
                match &policy.actions[index] {
                    Action::Block(block) => {
                        outcome = Some(Outcome::Refuse("blocked", block.status, &block.body, None));
                        Flow::Stop
                    }
                    Action::Allow => {
                        outcome = Some(Outcome::Allow);
                        Flow::Stop
                    }
                    Action::Log => {
                        info!(
                            "rule {} matched: {} \"{} {}{}\" bot={}/{}",
                            rule.id, facts.ip, facts.method, facts.host, facts.uri, facts.bot_score, facts.bot_class
                        );
                        Flow::Continue
                    }
                    Action::Challenge(mode) => {
                        let passed = self
                            .sensor
                            .as_ref()
                            .is_some_and(|s| s.challenge().has_pass(facts.cookie, facts.host, facts.ja4, facts.user_agent));
                        if passed {
                            Flow::Continue
                        } else {
                            outcome = Some(Outcome::Challenge(*mode));
                            Flow::Stop
                        }
                    }
                    Action::RateLimit(rl) => {
                        let key = rl.key(&self.limiter, &rule.id, &facts);
                        match self.limiter.check(key, &rl.limit) {
                            Decision::Allow => Flow::Continue,
                            Decision::Limited { retry_after } => {
                                outcome = Some(Outcome::Refuse("rate-limited", rl.status, "", Some(retry_after)));
                                Flow::Stop
                            }
                        }
                    }
                }
            });

            match outcome {
                Some(Outcome::Refuse(label, status, body, retry_after)) => {
                    ctx.action = Some(label);
                    let mut headers = vec![(http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string())];
                    if let Some(retry_after) = retry_after {
                        // whole seconds, rounded up so the client does not retry a moment too early
                        let secs = retry_after.as_millis().div_ceil(1000).max(1);
                        headers.push((http::header::RETRY_AFTER, secs.to_string()));
                    }
                    respond(session, status, &headers, Bytes::copy_from_slice(body.as_bytes())).await?;
                    return Ok(true);
                }
                Some(Outcome::Challenge(mode)) => {
                    self.challenge(session, ctx, mode, is_api, verdict.score).await?;
                    return Ok(true);
                }
                Some(Outcome::Allow) => {
                    ctx.action = Some("allowed");
                    // an allow rule also lets the content through unjudged
                    ctx.waf_prevent = false;
                    ctx.waf_body = None;
                    ctx.waf_tail = None;
                }
                None => {}
            }
        }

        if let (Some((waap, _)), Some(found), true) = (&waap, &ctx.waf, ctx.waf_prevent) {
            if waap.refuses(found.threat) {
                ctx.action = Some("waf-blocked");
                let headers = [(http::header::CONTENT_TYPE, "text/plain; charset=utf-8".to_string())];
                respond(session, 403, &headers, Bytes::from_static(b"Request blocked\n")).await?;
                return Ok(true);
            }
        }

        let Some(site) = site else {
            session.respond_error(421).await?;
            return Ok(true);
        };

        if site.force_https && !is_tls(session) {
            // force_https sites are matched by name, so `host` is present unless this is the default site
            let Some(host) = host else {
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

        if let Some(sensor) = self.sensor.as_ref().filter(|_| !is_api) {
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
        if ctx.may_inject {
            // We ask the backend for an uncompressed page so the tag can be inserted,
            // and compress it ourselves on the way out.
            let Session { downstream_session, downstream_modules_ctx, .. } = session;
            if let Some(compression) = downstream_modules_ctx.get_mut::<ResponseCompression>() {
                compression.adjust_level(3);
                compression.request_filter(downstream_session.req_header());
            }
        }

        ctx.site = Some(site);
        Ok(false)
    }

    async fn response_filter(&self, session: &mut Session, resp: &mut ResponseHeader, ctx: &mut Ctx) -> Result<()> {
        if !ctx.may_inject {
            return Ok(());
        }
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
        if let Some(cookie) = ctx.new_cookie.take() {
            resp.append_header(http::header::SET_COOKIE, sensor_cookie(&cookie, is_tls(session)))?;
        }
        Ok(())
    }

    fn response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<Option<Duration>> {
        if let Some(injector) = &mut ctx.injector {
            let already = injector.injected();
            injector.feed(body, end_of_stream);
            if !already && injector.injected() {
                if let (Some(sensor), Some(sid)) = (&self.sensor, &ctx.sid) {
                    sensor.page_tagged(sid);
                }
            }
        }
        Ok(None)
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Ctx,
    ) -> Result<()> {
        // Enforces the limit for chunked / HTTP/2 bodies that declare no length
        let max = self.limits.max_request_body_bytes;
        if max > 0 {
            ctx.body_bytes += body.as_ref().map_or(0, |b| b.len() as u64);
            if ctx.body_bytes > max {
                return Error::e_explain(ErrorType::HTTPStatus(413), "request body too large");
            }
        }

        // The body is held back until it has been inspected: a backend that has
        // already read an attack cannot be protected from it any more.
        let Some(waap) = &self.waap else {
            return Ok(());
        };
        if let Some(mut held) = ctx.waf_body.take() {
            if let Some(chunk) = body.take() {
                held.extend_from_slice(&chunk);
            }
            let full = held.len() >= waap.max_body_bytes;
            if !end_of_stream && !full {
                ctx.waf_body = Some(held);
                // an empty piece means "nothing yet"; no piece at all would end the body
                *body = Some(Bytes::new());
                return Ok(());
            }
            if held.is_empty() {
                return Ok(());
            }
            if full && !end_of_stream && waap.beyond_limit == BeyondLimit::Block {
                ctx.action = Some("waf-too-large");
                return Error::e_explain(ErrorType::HTTPStatus(413), "request body larger than content inspection allows");
            }
            let req = session.req_header();
            let content_type = req.headers.get(http::header::CONTENT_TYPE).map(|v| v.as_bytes());
            let found = waap.inspect_body(&waf_origin(req, ctx, &cookies(req)), content_type, &held);
            self.judge_body(session, ctx, waap, found)?;
            if full && !end_of_stream && waap.beyond_limit == BeyondLimit::Scan {
                ctx.waf_tail = Some(held[held.len().saturating_sub(TAIL_OVERLAP)..].to_vec());
            }
            *body = Some(Bytes::from(held));
        } else if let Some(mut window) = ctx.waf_tail.take() {
            // Past the limit nothing is held back any more: each piece is scanned
            // as it comes, together with the end of the one before it.
            if let Some(chunk) = body.as_ref().filter(|chunk| !chunk.is_empty()) {
                window.extend_from_slice(chunk);
                let req = session.req_header();
                let found = waap.inspect_body(&waf_origin(req, ctx, &cookies(req)), None, &window);
                self.judge_body(session, ctx, waap, found)?;
                window.drain(..window.len().saturating_sub(TAIL_OVERLAP));
            }
            if !end_of_stream {
                ctx.waf_tail = Some(window);
            }
        }
        Ok(())
    }

    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Ctx) -> Result<Box<HttpPeer>> {
        let site = ctx.site.as_ref().expect("site is set by request_filter");
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        let Some(backend) = site.lb.select(client_ip) else {
            return Error::e_explain(ErrorType::HTTPStatus(502), "no healthy upstream");
        };

        let mut peer = HttpPeer::new(backend, site.upstream_tls, site.upstream_sni.clone());
        let up = &self.upstream;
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
        if ctx.connect_tries < self.upstream.connect_retries {
            ctx.connect_tries += 1;
            e.set_retry(true);
        }
        e
    }

    fn suppress_error_log(&self, _session: &Session, _ctx: &Ctx, error: &Error) -> bool {
        // Our own body-limit rejections; an attacker must not be able to flood the error log
        matches!(error.etype(), ErrorType::HTTPStatus(413 | 403))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
        if ctx.may_inject {
            upstream_request.remove_header(&http::header::ACCEPT_ENCODING);
        }
        // We are the edge: client-supplied forwarding headers are untrusted and get overwritten.
        if let Some(ip) = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_canonical()) {
            let ip = ip.to_string();
            upstream_request.insert_header("X-Forwarded-For", &ip)?;
            upstream_request.insert_header("X-Real-IP", &ip)?;
        }
        let proto = if is_tls(session) { "https" } else { "http" };
        upstream_request.insert_header("X-Forwarded-Proto", proto)?;

        // Never let a client claim its own fingerprint or score
        let forward = self.upstream.forward_fingerprints;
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
            "{client} \"{} {} {}\" {status} bot={}/{} signals={} sensor={} waf={} rules={} action={}{} ip={} ja3={} ja4={} h2={} {}",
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
            match &ctx.waf {
                Some(w) => format!("{}/{}/{}:{}/{}", w.score, w.threat.name(), w.location, w.param, w.attack_types.join("+").replace(' ', "_")),
                None => "-".to_string(),
            },
            if ctx.matched_rules.is_empty() { "-" } else { &ctx.matched_rules },
            ctx.action.unwrap_or("-"),
            ctx.challenge_id.as_ref().map(|id| format!(":{id}")).unwrap_or_default(),
            ctx.ip.map_or("-".to_string(), |i| format!("{}/AS{}/{}", i.country().unwrap_or("-"), i.asn, i.threat)),
            info.map_or("-", |i| &i.ja3),
            info.map_or("-", |i| &i.ja4),
            info.and_then(|i| i.h2.get()).map_or("-", |s| s),
            e.map(|e| e.to_string()).unwrap_or_default(),
        );
    }
}
