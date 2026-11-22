use crate::actions::{Action, Policy};
use crate::balancer::Balancer;
use crate::config::{ApiScope, Limits, UpstreamDefaults};
use crate::hostmap::{strip_port, HostMap};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use bytes::Bytes;
use log::info;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::protocols::ALPN;
use pingora::proxy::{ProxyHttp, Session};
use pingora::upstreams::peer::HttpPeer;
use pingora::{Error, ErrorType, Result};
use std::sync::Arc;
use std::time::Duration;
use waf_ratelimit::{Decision, RateLimiter};
use waf_rules::{Facts, Flow, IpFacts};
use waf_security::bot::{self, Verdict};
use waf_security::ipintel::{flag, IpInfo, IpIntel};
use waf_security::tls_fingerprint::ClientInfo;

pub struct Site {
    pub lb: Balancer,
    pub upstream_tls: bool,
    pub upstream_sni: String,
    pub force_https: bool,
    pub api: ApiScope,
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
    connect_tries: u8,
    body_bytes: u64,
}

fn request_host(req: &RequestHeader) -> Option<&str> {
    // HTTP/2 carries the host in :authority (the URI), HTTP/1 in the Host header
    req.uri
        .host()
        .or_else(|| req.headers.get(http::header::HOST)?.to_str().ok())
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

        let user_agent = req.headers.get(http::header::USER_AGENT).and_then(|v| v.to_str().ok());
        let mut verdict = if is_api {
            bot::classify_api(user_agent, client_info(session))
        } else {
            bot::classify(user_agent, client_info(session))
        };
        let client_ip = session.client_addr().and_then(|a| a.as_inet()).map(|a| a.ip());
        // Memory read only; an unknown IP is queued and scored from its next request on
        ctx.ip = self.ip_intel.as_ref().zip(client_ip).and_then(|(intel, ip)| intel.lookup(ip));
        ctx.signals.push_str(verdict.class);
        if let Some(ip) = &ctx.ip {
            ctx.signals.push(',');
            ctx.signals.push_str(bot::IpKind::of(ip).name());
            verdict = bot::combine(verdict, ip);
        }
        ctx.bot = Some(verdict);

        if let Some(policy) = &self.policy {
            let policy = policy.load();
            let header = |name| req.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("");
            let tls = client_info(session);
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
                cookie: header(http::header::COOKIE),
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
                    let mut resp = ResponseHeader::build(status, Some(3))?;
                    if let Some(retry_after) = retry_after {
                        // whole seconds, rounded up so the client does not retry a moment too early
                        let secs = retry_after.as_millis().div_ceil(1000).max(1);
                        resp.insert_header(http::header::RETRY_AFTER, secs.to_string())?;
                    }
                    resp.insert_header(http::header::CONTENT_TYPE, "text/plain; charset=utf-8")?;
                    resp.insert_header(http::header::CONTENT_LENGTH, body.len().to_string())?;
                    let body = Bytes::copy_from_slice(body.as_bytes());
                    session.write_response_header(Box::new(resp), false).await?;
                    session.write_response_body(Some(body), true).await?;
                    return Ok(true);
                }
                Some(Outcome::Allow) => ctx.action = Some("allowed"),
                None => {}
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

        ctx.site = Some(site);
        Ok(false)
    }

    async fn request_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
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
        matches!(error.etype(), ErrorType::HTTPStatus(413))
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Ctx,
    ) -> Result<()> {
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
        let fingerprints = [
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
        let info = client_info(session);
        info!(
            "{client} \"{} {} {}\" {status} bot={}/{} signals={} rules={} action={} ip={} ja3={} ja4={} h2={} {}",
            req.method,
            request_host(req).unwrap_or("-"),
            req.uri.path(),
            ctx.bot.map_or(0, |b| b.score),
            ctx.bot.map_or("-", |b| b.class),
            ctx.signals,
            if ctx.matched_rules.is_empty() { "-" } else { &ctx.matched_rules },
            ctx.action.unwrap_or("-"),
            ctx.ip.map_or("-".to_string(), |i| format!("{}/AS{}/{}", i.country().unwrap_or("-"), i.asn, i.threat)),
            info.map_or("-", |i| &i.ja3),
            info.map_or("-", |i| &i.ja4),
            info.and_then(|i| i.h2.get()).map_or("-", |s| s),
            e.map(|e| e.to_string()).unwrap_or_default(),
        );
    }
}
