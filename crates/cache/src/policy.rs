//! What may be cached, under which key, and for how long.
//!
//! By default a response is kept when its origin says it may be (Cache-Control
//! or Expires), and a static file (style sheets, scripts, images, fonts, media)
//! also when the origin says nothing. Pages are kept only when the origin or a
//! rule says so. Whatever the origin says, nothing that sets a cookie, is
//! private or `no-store`, or answers a request with credentials is kept.

use http::{header, StatusCode};
use pingora_cache::cache_control::{CacheControl, Cacheable, InterpretCacheControl};
use pingora_cache::filters::resp_cacheable;
use pingora_cache::{CacheMeta, CacheMetaDefaults, NoCacheReason, RespCacheable};
use pingora_http::{RequestHeader, ResponseHeader};
use serde::Deserialize;
use std::time::{Duration, SystemTime};

/// How the query string takes part in the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum QueryMode {
    /// As sent: `?a=1&b=2` and `?b=2&a=1` are two objects.
    #[default]
    Full,
    /// Parameters sorted, so their order does not matter.
    Sorted,
    /// Left out: every query gets the same object.
    Ignore,
}

/// A site's caching, as configured.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SiteCache {
    /// Cache this site's responses.
    pub enabled: bool,
    /// Requests carrying one of these cookies are neither looked up nor
    /// stored: those of signed-in users, whose pages are their own. A name
    /// ending in `*` stands for every name it starts.
    pub bypass_cookies: Vec<String>,
    /// Query parameters left out of the key (still sent to the origin):
    /// tracking parameters that change nothing in the page, and would
    /// otherwise make every shared link its own object.
    pub ignore_query_params: Vec<String>,
    /// How long a static file is kept when its origin says nothing, seconds.
    pub static_ttl_secs: u64,
    /// How the query string takes part in the key.
    pub query: QueryMode,
    /// How long an expired object may still be served while it is fetched
    /// again in the background, seconds.
    pub stale_while_revalidate_secs: u32,
    /// How long an expired object may still be served when the origin fails,
    /// seconds.
    pub stale_if_error_secs: u32,
}

impl Default for SiteCache {
    fn default() -> Self {
        Self {
            enabled: true,
            bypass_cookies: Vec::new(),
            ignore_query_params: TRACKING_PARAMS.iter().map(|p| p.to_string()).collect(),
            static_ttl_secs: 2 * 3600,
            query: QueryMode::Full,
            stale_while_revalidate_secs: 60,
            stale_if_error_secs: 24 * 3600,
        }
    }
}

/// Parameters advertising and analytics add to links.
const TRACKING_PARAMS: &[&str] = &["utm_*", "fbclid", "gclid", "gbraid", "wbraid", "msclkid", "dclid", "yclid", "mc_cid", "mc_eid", "_ga", "_gl", "igshid", "ttclid", "twclid", "li_fat_id"];

/// What a rule decided about caching one request.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Override {
    /// Keep the response this long, whatever the origin says about freshness
    /// (but not about cookies, `private` or `no-store`).
    pub ttl: Option<Duration>,
    /// Times by status, which win over `ttl`; a time of zero means never
    /// keep a response of that status.
    pub ttl_by_status: Vec<StatusTtl>,
    /// What browsers are told: `Cache-Control: max-age` of this many seconds.
    pub browser_ttl: Option<Duration>,
    /// Neither look up nor store.
    pub bypass: bool,
    /// As `SiteCache::bypass_cookies`, for the requests the rule matches.
    pub bypass_cookies: Vec<String>,
    pub key: KeyOptions,
}

/// A time for a range of statuses: `404`, `4xx` or `200-299`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct StatusTtl {
    pub from: u16,
    pub to: u16,
    pub ttl: Duration,
}

impl StatusTtl {
    pub fn parse(range: &str, ttl: Duration) -> Result<Self, String> {
        let range = range.trim();
        let code = |text: &str| text.trim().parse::<u16>().ok().filter(|c| (100..=599).contains(c));
        let (from, to) = if let Some(class) = range.strip_suffix("xx").and_then(|d| d.parse::<u16>().ok()).filter(|d| (1..=5).contains(d)) {
            (class * 100, class * 100 + 99)
        } else if let Some((a, b)) = range.split_once('-') {
            (code(a).ok_or(format!("status range {range}"))?, code(b).ok_or(format!("status range {range}"))?)
        } else {
            let c = code(range).ok_or(format!("status {range}"))?;
            (c, c)
        };
        if from > to {
            return Err(format!("status range {range} runs backwards"));
        }
        Ok(Self { from, to, ttl })
    }
}

/// What besides the address goes into the key.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KeyOptions {
    pub query: QueryFilter,
    /// Request headers whose values each get their own object.
    pub headers: Vec<String>,
    /// Cookies whose values each get their own object.
    pub cookies: Vec<String>,
    /// Phones, tablets and the rest each get their own object.
    pub device: bool,
}

/// Which query parameters go into the key. Names ending in `*` match every
/// name they start.
#[derive(Debug, Clone, Default, PartialEq)]
pub enum QueryFilter {
    #[default]
    All,
    Only(Vec<String>),
    Except(Vec<String>),
}

/// Everything that decides about one request.
#[derive(Debug, Clone, Copy)]
pub struct CacheSettings<'a> {
    pub site: &'a SiteCache,
    pub rule: &'a Override,
}

/// No rule.
pub static NO_RULE: std::sync::LazyLock<Override> = std::sync::LazyLock::new(Override::default);

/// Whether `name` matches one of `patterns` (exact, or by prefix for `x*`).
pub fn name_matches(patterns: &[String], name: &str) -> bool {
    patterns.iter().any(|p| match p.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == p,
    })
}

/// The cookies of a request, as names and values.
fn cookies(req: &RequestHeader) -> impl Iterator<Item = (&str, &str)> {
    req.headers
        .get_all(header::COOKIE)
        .into_iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
}

/// `mobile`, `tablet` or `desktop`, from the User-Agent.
pub fn device(user_agent: &str) -> &'static str {
    let ua = user_agent.to_ascii_lowercase();
    if ua.contains("ipad") || ua.contains("tablet") || (ua.contains("android") && !ua.contains("mobile")) {
        "tablet"
    } else if ua.contains("mobi") || ua.contains("iphone") || ua.contains("android") {
        "mobile"
    } else {
        "desktop"
    }
}

/// File types kept when the origin says nothing, with the content types such a
/// file may come with. A response of another type at such an address (a page
/// at `/account/x.css`) is not kept: that is how cache deception works.
///
/// Files a program reads are not among them (`.json`, `.xml`, `.txt`): an
/// application answers `/api/me.json` with one visitor's own data, in just
/// the type the name promises. A rule can keep those that are the same for
/// everyone.
const STATIC_TYPES: &[(&[&str], &[&str])] = &[
    (&["css"], &["text/css"]),
    (&["js", "mjs"], &["application/javascript", "text/javascript", "application/x-javascript"]),
    (&["map"], &["application/json", "application/octet-stream"]),
    (&["png"], &["image/png"]),
    (&["jpg", "jpeg"], &["image/jpeg"]),
    (&["gif"], &["image/gif"]),
    (&["webp"], &["image/webp"]),
    (&["avif"], &["image/avif"]),
    (&["svg"], &["image/svg+xml"]),
    (&["ico"], &["image/x-icon", "image/vnd.microsoft.icon"]),
    (&["woff"], &["font/woff", "application/font-woff"]),
    (&["woff2"], &["font/woff2", "application/font-woff2"]),
    (&["ttf"], &["font/ttf", "application/x-font-ttf", "font/sfnt"]),
    (&["otf"], &["font/otf", "font/sfnt"]),
    (&["mp4"], &["video/mp4"]),
    (&["webm"], &["video/webm"]),
    (&["mp3"], &["audio/mpeg"]),
    (&["pdf"], &["application/pdf"]),
    (&["wasm"], &["application/wasm"]),
];

/// Headers that would change what the origin answers but are not part of the
/// key: a cached answer to a request that carried one would be served to
/// everyone (cache poisoning). They are taken off requests that may be cached.
pub const UNKEYED_HEADERS: &[&str] = &["x-http-method-override", "x-method-override"];

/// Headers by which a client would tell the origin another path, host or
/// scheme than the one the proxy checked: rules and inspection would judge one
/// request and the origin serve another. Only the proxy may say these, so they
/// are taken off every request.
pub const REWRITING_HEADERS: &[&str] = &["x-forwarded-host", "x-forwarded-server", "x-host", "x-original-url", "x-rewrite-url", "forwarded",
    // what makes an origin answer with a redirect to another scheme, port or folder
    "x-forwarded-scheme", "x-forwarded-ssl", "x-forwarded-port", "x-forwarded-prefix", "x-forwarded-path", "x-original-host", "x-url-scheme", "front-end-https",
];

/// Why a request is not looked up in the cache, if it is not.
pub fn request_bypass(req: &RequestHeader, settings: &CacheSettings) -> Option<&'static str> {
    if !settings.site.enabled {
        return Some("off");
    }
    if settings.rule.bypass {
        return Some("rule");
    }
    if !matches!(req.method, http::Method::GET | http::Method::HEAD) {
        return Some("method");
    }
    if req.headers.contains_key(header::AUTHORIZATION) {
        return Some("credentials");
    }
    let signed_in = |name: &str| name_matches(&settings.site.bypass_cookies, name) || name_matches(&settings.rule.bypass_cookies, name);
    if cookies(req).any(|(name, _)| signed_in(name)) {
        return Some("cookie");
    }
    None
}

/// The address an object is kept under: scheme, host and path, and the query
/// as the site and the rule want it. Unambiguous, since a host holds no `/`.
pub fn key_url(scheme: &str, host: &str, path: &str, query: Option<&str>, settings: &CacheSettings) -> String {
    let host = host.to_ascii_lowercase();
    let kept = |pair: &&str| {
        let name = pair.split('=').next().unwrap_or("");
        let wanted = match &settings.rule.key.query {
            QueryFilter::All => true,
            QueryFilter::Only(names) => name_matches(names, name),
            QueryFilter::Except(names) => !name_matches(names, name),
        };
        !pair.is_empty() && wanted && !name_matches(&settings.site.ignore_query_params, name)
    };
    let mut pairs: Vec<&str> = query.unwrap_or("").split('&').filter(kept).collect();
    let query = match settings.site.query {
        _ if pairs.is_empty() => String::new(),
        QueryMode::Ignore => String::new(),
        QueryMode::Full => format!("?{}", pairs.join("&")),
        QueryMode::Sorted => {
            pairs.sort_unstable();
            format!("?{}", pairs.join("&"))
        }
    };
    format!("{scheme}://{host}{path}{query}")
}

/// Whether a path names a file type that is cached by default.
pub fn is_static_path(path: &str) -> bool {
    static_types(path).is_some()
}

/// The file type a path names, if it is one kept by default.
fn static_types(path: &str) -> Option<&'static [&'static str]> {
    let file = path.rsplit('/').next().unwrap_or(path);
    let (_, extension) = file.rsplit_once('.')?;
    let extension = extension.to_ascii_lowercase();
    STATIC_TYPES.iter().find(|(extensions, _)| extensions.contains(&extension.as_str())).map(|(_, types)| *types)
}

/// Statuses that may be kept, as Pingora's defaults have them.
fn keepable(status: StatusCode) -> bool {
    matches!(status.as_u16(), 200 | 203 | 204 | 300 | 301 | 308 | 404 | 410)
}

/// The time a rule gives a status, the narrowest range that covers it.
fn status_ttl(rule: &Override, status: StatusCode) -> Option<Duration> {
    let code = status.as_u16();
    rule.ttl_by_status.iter().filter(|s| (s.from..=s.to).contains(&code)).min_by_key(|s| s.to - s.from).map(|s| s.ttl)
}

/// Reasons a response was not kept that say nothing of the next one to the
/// same address: a cookie set for one visitor, an error.
pub fn passing(reason: &'static str) -> bool {
    matches!(reason, "set-cookie" | "status")
}

/// Whether, and for how long, a response may be kept. `path` is the request's.
pub fn response_cacheable(resp: &ResponseHeader, path: &str, had_credentials: bool, settings: &CacheSettings) -> RespCacheable {
    let no = |reason: &'static str| RespCacheable::Uncacheable(NoCacheReason::Custom(reason));
    let by_status = status_ttl(settings.rule, resp.status);
    // partial and conditional answers are never objects
    if matches!(resp.status.as_u16(), 100..=199 | 206 | 304) || (by_status.is_none() && !keepable(resp.status)) {
        return no("status");
    }
    if by_status.is_some_and(|ttl| ttl.is_zero()) {
        return no("status-rule");
    }
    if resp.headers.contains_key(header::SET_COOKIE) {
        return no("set-cookie");
    }
    if resp.headers.get_all(header::VARY).iter().any(|v| v.as_bytes().split(|c| *c == b',').any(|f| f.trim_ascii() == b"*")) {
        return no("vary-star");
    }
    let cache_control = CacheControl::from_resp_headers(resp);
    if cache_control.as_ref().is_some_and(|cc| cc.is_cacheable() == Cacheable::No) {
        return no("origin");
    }
    let site = settings.site;
    let now = SystemTime::now();
    let keep = |ttl: Duration| {
        let mut header = resp.clone();
        if let Some(cc) = &cache_control {
            cc.strip_private_headers(&mut header);
        }
        RespCacheable::Cacheable(CacheMeta::new(now + ttl, now, site.stale_while_revalidate_secs, site.stale_if_error_secs, header))
    };
    if let Some(ttl) = by_status.or(settings.rule.ttl) {
        return keep(ttl);
    }
    // what the origin says, without defaults of our own
    let says = cache_control.as_ref().and_then(|cc| cc.fresh_duration()).is_some() || resp.headers.contains_key(header::EXPIRES);
    if says {
        // no-cache: asked again before every use, stale only where the origin allows it
        let no_cache = cache_control.as_ref().is_some_and(|cc| cc.no_cache());
        let stale = |secs: u32| if no_cache { 0 } else { secs };
        let defaults = CacheMetaDefaults::new(|_| None, stale(site.stale_while_revalidate_secs), stale(site.stale_if_error_secs));
        return resp_cacheable(cache_control.as_ref(), resp.clone(), had_credentials, &defaults);
    }
    let content_type = resp.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let content_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match static_types(path) {
        Some(types) if resp.status == StatusCode::OK && types.contains(&content_type.as_str()) => keep(Duration::from_secs(site.static_ttl_secs)),
        Some(_) => no("type-mismatch"),
        None => no("not-static"),
    }
}

/// The part of the key a response that varies needs: the request headers it
/// names in `Vary`, `Accept-Encoding` reduced to the encoding that would be
/// chosen, so that small differences in it do not split the cache. A
/// compressed response varies by encoding even when its origin forgot to say
/// so: a client that cannot read it must not be given it.
///
/// `tagged`: the copy carries the sensor's script tag, and is kept apart from
/// the plain copy that programs and other clients are given.
///
/// What a rule adds to the key (headers, cookies, device) goes in here too,
/// so that purging an address removes every version kept for it.
pub fn variance(meta: &CacheMeta, req: &RequestHeader, tagged: bool, key: &KeyOptions) -> Option<pingora_cache::key::HashBinary> {
    let mut names: Vec<String> = meta
        .headers()
        .get_all(header::VARY)
        .iter()
        .flat_map(|vary| vary.to_str().unwrap_or("").split(',').map(|n| n.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .filter(|n| !n.is_empty())
        .collect();
    if meta.headers().contains_key(header::CONTENT_ENCODING) && !names.iter().any(|n| n == "accept-encoding") {
        names.push("accept-encoding".into());
    }
    let mut builder = pingora_cache::VarianceBuilder::new();
    for name in names {
        let value = req.headers.get(name.as_str()).map(|v| v.as_bytes()).unwrap_or_default();
        let value = if name == "accept-encoding" {
            accepted_encoding(value).as_bytes().to_vec()
        } else {
            value.to_vec()
        };
        builder.add_owned_name_value(name, value);
    }
    for name in &key.headers {
        let value = req.headers.get(name.as_str()).map(|v| v.as_bytes().to_vec()).unwrap_or_default();
        builder.add_owned_name_value(format!("header:{}", name.to_ascii_lowercase()), value);
    }
    for name in &key.cookies {
        let value = cookies(req).find(|(n, _)| n == name).map(|(_, v)| v.as_bytes().to_vec()).unwrap_or_default();
        builder.add_owned_name_value(format!("cookie:{name}"), value);
    }
    if key.device {
        let ua = req.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
        builder.add_owned_name_value("device".into(), device(ua).as_bytes().to_vec());
    }
    if tagged {
        builder.add_value("sensor", "tagged");
    }
    builder.finalize()
}

/// The `Cache-Control` browsers are given, when a rule sets their time: for
/// what may be kept at all, and only then.
pub fn browser_cache_control(resp: &ResponseHeader, rule: &Override) -> Option<String> {
    let ttl = rule.browser_ttl?;
    let refused = CacheControl::from_resp_headers(resp).is_some_and(|cc| cc.is_cacheable() == Cacheable::No);
    let keepable = resp.status.is_success() || resp.status.is_redirection() || resp.status == StatusCode::NOT_FOUND;
    (keepable && !refused && !resp.headers.contains_key(header::SET_COOKIE)).then(|| format!("max-age={}", ttl.as_secs()))
}

/// The encoding a visitor gets: `br`, `gzip`, or none (`""`).
pub fn encoding(req: &RequestHeader) -> &'static str {
    accepted_encoding(req.headers.get(header::ACCEPT_ENCODING).map(|v| v.as_bytes()).unwrap_or_default())
}

/// The one encoding an `Accept-Encoding` header would get: `br`, `gzip` or none.
fn accepted_encoding(value: &[u8]) -> &'static str {
    let value = String::from_utf8_lossy(value).to_ascii_lowercase();
    let accepts = |name: &str| {
        value.split(',').any(|part| {
            let mut fields = part.split(';');
            let refused = |q: &str| q.trim().strip_prefix("q=").and_then(|q| q.trim().parse::<f32>().ok()).is_some_and(|q| q <= 0.0);
            fields.next().is_some_and(|n| n.trim() == name) && !fields.any(refused)
        })
    };
    if accepts("br") {
        "br"
    } else if accepts("gzip") {
        "gzip"
    } else {
        ""
    }
}

/// Most tags an object is kept under, and the longest tag.
const MAX_TAGS: usize = 256;
const MAX_TAG_LEN: usize = 1024;

/// The tags an origin gave a response in `Cache-Tag` (comma-separated, any
/// number of fields), to purge it by later. Tags are matched without regard
/// to case.
pub fn cache_tags(headers: &http::HeaderMap) -> Vec<Box<str>> {
    let mut tags: Vec<Box<str>> = Vec::new();
    for value in headers.get_all("cache-tag") {
        for tag in String::from_utf8_lossy(value.as_bytes()).split(',') {
            let tag = tag.trim();
            if tag.is_empty() || tag.len() > MAX_TAG_LEN || tags.len() == MAX_TAGS {
                continue;
            }
            let tag = tag.to_ascii_lowercase();
            if !tags.iter().any(|t| **t == *tag) {
                tags.push(tag.into());
            }
        }
    }
    tags
}

/// The host of an address `key_url` made.
pub fn key_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', '?']).next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(site: &SiteCache) -> CacheSettings<'_> {
        CacheSettings { site, rule: &NO_RULE }
    }

    fn response(status: u16, headers: &[(&str, &str)]) -> ResponseHeader {
        let mut resp = ResponseHeader::build(status, None).unwrap();
        for (name, value) in headers {
            resp.append_header(name.to_string(), *value).unwrap();
        }
        resp
    }

    fn kept_for(result: RespCacheable) -> Option<u64> {
        match result {
            // to the nearest second: the time is kept in whole seconds
            RespCacheable::Cacheable(meta) => Some(meta.fresh_until().duration_since(SystemTime::now()).unwrap_or_default().as_secs_f64().round() as u64),
            RespCacheable::Uncacheable(_) => None,
        }
    }

    #[test]
    fn keys() {
        let site = |query| SiteCache { query, ..Default::default() };
        let key = |site: &SiteCache, rule: &Override, q: &str| key_url("https", "Shop.Example", "/a", Some(q), &CacheSettings { site, rule });
        let (full, sorted, ignore) = (site(QueryMode::Full), site(QueryMode::Sorted), site(QueryMode::Ignore));
        assert_eq!(key(&full, &NO_RULE, "b=2&a=1"), "https://shop.example/a?b=2&a=1");
        assert_eq!(key(&sorted, &NO_RULE, "b=2&a=1"), "https://shop.example/a?a=1&b=2");
        assert_eq!(key(&ignore, &NO_RULE, "b=2"), "https://shop.example/a");
        assert_eq!(key(&full, &NO_RULE, ""), "https://shop.example/a");
        // tracking parameters are left out by default
        assert_eq!(key(&full, &NO_RULE, "id=7&utm_source=news&fbclid=xyz"), "https://shop.example/a?id=7");
        assert_eq!(key(&full, &NO_RULE, "utm_campaign=x"), "https://shop.example/a");
        // a rule keeps only some, or all but some
        let only = Override { key: KeyOptions { query: QueryFilter::Only(vec!["page".into()]), ..Default::default() }, ..Default::default() };
        assert_eq!(key(&full, &only, "page=2&sort=asc&x=1"), "https://shop.example/a?page=2");
        let except = Override { key: KeyOptions { query: QueryFilter::Except(vec!["v".into(), "cb*".into()]), ..Default::default() }, ..Default::default() };
        assert_eq!(key(&full, &except, "v=9&cb_1=x&page=2"), "https://shop.example/a?page=2");
    }

    #[test]
    fn statuses() {
        assert_eq!(StatusTtl::parse("404", Duration::ZERO).map(|s| (s.from, s.to)), Ok((404, 404)));
        assert_eq!(StatusTtl::parse("4xx", Duration::ZERO).map(|s| (s.from, s.to)), Ok((400, 499)));
        assert_eq!(StatusTtl::parse("200-299", Duration::ZERO).map(|s| (s.from, s.to)), Ok((200, 299)));
        for bad in ["9xx", "abc", "300-200", "1000", ""] {
            assert!(StatusTtl::parse(bad, Duration::ZERO).is_err(), "{bad}");
        }
    }

    #[test]
    fn devices() {
        assert_eq!(device("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) Mobile/15E148"), "mobile");
        assert_eq!(device("Mozilla/5.0 (Linux; Android 14; Pixel 8) Mobile Safari/537.36"), "mobile");
        assert_eq!(device("Mozilla/5.0 (Linux; Android 13; SM-X700) Safari/537.36"), "tablet");
        assert_eq!(device("Mozilla/5.0 (iPad; CPU OS 17_0 like Mac OS X)"), "tablet");
        assert_eq!(device("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/126.0"), "desktop");
    }

    #[test]
    fn requests() {
        let site = SiteCache::default();
        let get = RequestHeader::build("GET", b"/a.css", None).unwrap();
        assert_eq!(request_bypass(&get, &settings(&site)), None);
        let post = RequestHeader::build("POST", b"/a.css", None).unwrap();
        assert_eq!(request_bypass(&post, &settings(&site)), Some("method"));
        let mut authorized = get.clone();
        authorized.insert_header("Authorization", "Bearer x").unwrap();
        assert_eq!(request_bypass(&authorized, &settings(&site)), Some("credentials"));
        let off = SiteCache { enabled: false, ..Default::default() };
        assert_eq!(request_bypass(&get, &settings(&off)), Some("off"));
        let bypass = Override { bypass: true, ..Default::default() };
        assert_eq!(request_bypass(&get, &CacheSettings { site: &site, rule: &bypass }), Some("rule"));
        // signed-in visitors, by their cookies
        let wordpress = SiteCache { bypass_cookies: vec!["wordpress_logged_in_*".into()], ..Default::default() };
        let mut signed_in = get.clone();
        signed_in.insert_header("Cookie", "theme=dark; wordpress_logged_in_ab12=admin%7C1").unwrap();
        assert_eq!(request_bypass(&signed_in, &settings(&wordpress)), Some("cookie"));
        let mut anonymous = get.clone();
        anonymous.insert_header("Cookie", "theme=dark; wordpress_test_cookie=1").unwrap();
        assert_eq!(request_bypass(&anonymous, &settings(&wordpress)), None);
        let session = Override { bypass_cookies: vec!["session".into()], ..Default::default() };
        let mut with_session = get.clone();
        with_session.insert_header("Cookie", "session=abc").unwrap();
        assert_eq!(request_bypass(&with_session, &CacheSettings { site: &site, rule: &session }), Some("cookie"));
    }

    #[test]
    fn responses() {
        let site = SiteCache::default();
        let s = settings(&site);
        // static files are kept without headers, for the site's time
        let css = response(200, &[("Content-Type", "text/css; charset=utf-8")]);
        assert_eq!(kept_for(response_cacheable(&css, "/assets/site.css", false, &s)), Some(site.static_ttl_secs));
        // nor is what a program reads: at such an address an application
        // answers with one visitor's own data, in the type its name promises
        for (path, content_type) in [("/api/me.json", "application/json"), ("/account/export.xml", "application/xml"), ("/orders/42.txt", "text/plain")] {
            let data = response(200, &[("Content-Type", content_type)]);
            assert_eq!(kept_for(response_cacheable(&data, path, false, &s)), None, "{path}");
            assert!(!is_static_path(path), "{path}");
        }
        // a page is not, unless its origin says so
        let page = response(200, &[("Content-Type", "text/html")]);
        assert_eq!(kept_for(response_cacheable(&page, "/about", false, &s)), None);
        let public_page = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "public, max-age=300")]);
        assert_eq!(kept_for(response_cacheable(&public_page, "/about", false, &s)), Some(300));
        // no-cache: kept, but never served without asking the origin first
        let no_cache = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "no-cache")]);
        let RespCacheable::Cacheable(meta) = response_cacheable(&no_cache, "/about", false, &s) else { panic!("no-cache is kept") };
        assert!(!meta.is_fresh(SystemTime::now()));
        assert!(!meta.serve_stale_while_revalidate(SystemTime::now()) && !meta.serve_stale_if_error(SystemTime::now()));
        let allowed = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "no-cache, stale-if-error=30")]);
        let RespCacheable::Cacheable(meta) = response_cacheable(&allowed, "/about", false, &s) else { panic!("no-cache is kept") };
        assert!(meta.serve_stale_if_error(SystemTime::now()));
        // what the origin says wins over our default
        let short = response(200, &[("Content-Type", "text/css"), ("Cache-Control", "max-age=60")]);
        assert_eq!(kept_for(response_cacheable(&short, "/a.css", false, &s)), Some(60));
        // never: cookies, private, no-store, vary *
        for headers in [
            &[("Content-Type", "text/css"), ("Set-Cookie", "s=1")][..],
            &[("Content-Type", "text/css"), ("Cache-Control", "private, max-age=600")],
            &[("Content-Type", "text/css"), ("Cache-Control", "no-store")],
            &[("Content-Type", "text/css"), ("Vary", "*")],
        ] {
            assert_eq!(kept_for(response_cacheable(&response(200, headers), "/a.css", false, &s)), None, "{headers:?}");
        }
        // a page at a static-looking address is not kept (cache deception)
        let deception = response(200, &[("Content-Type", "text/html")]);
        assert_eq!(kept_for(response_cacheable(&deception, "/account/settings/x.css", false, &s)), None);
        // errors are not kept
        assert_eq!(kept_for(response_cacheable(&response(500, &[("Content-Type", "text/css")]), "/a.css", false, &s)), None);
        // a rule's time wins over the origin's freshness, not over its refusals
        let ttl = Override { ttl: Some(Duration::from_secs(900)), ..Default::default() };
        let rule = CacheSettings { site: &site, rule: &ttl };
        assert_eq!(kept_for(response_cacheable(&page, "/about", false, &rule)), Some(900));
        let private = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "private")]);
        assert_eq!(kept_for(response_cacheable(&private, "/about", false, &rule)), None);
        // times by status: the narrowest range wins, zero means never
        let by_status = Override {
            ttl: Some(Duration::from_secs(900)),
            ttl_by_status: vec![
                StatusTtl::parse("2xx", Duration::from_secs(3600)).unwrap(),
                StatusTtl::parse("404", Duration::from_secs(60)).unwrap(),
                StatusTtl::parse("4xx", Duration::ZERO).unwrap(),
                StatusTtl::parse("302", Duration::from_secs(30)).unwrap(),
            ],
            ..Default::default()
        };
        let rule = CacheSettings { site: &site, rule: &by_status };
        assert_eq!(kept_for(response_cacheable(&page, "/about", false, &rule)), Some(3600));
        assert_eq!(kept_for(response_cacheable(&response(404, &[]), "/gone", false, &rule)), Some(60));
        assert_eq!(kept_for(response_cacheable(&response(403, &[]), "/x", false, &rule)), None);
        assert_eq!(kept_for(response_cacheable(&response(302, &[("Location", "/b")]), "/a", false, &rule)), Some(30));
        assert_eq!(kept_for(response_cacheable(&response(500, &[]), "/x", false, &rule)), None);
        assert_eq!(kept_for(response_cacheable(&response(206, &[]), "/x", false, &rule)), None);
        // what browsers are told
        let browser = Override { browser_ttl: Some(Duration::from_secs(120)), ..Default::default() };
        assert_eq!(browser_cache_control(&page, &browser).as_deref(), Some("max-age=120"));
        assert_eq!(browser_cache_control(&private, &browser), None);
        assert_eq!(browser_cache_control(&response(500, &[]), &browser), None);
        assert_eq!(browser_cache_control(&page, &NO_RULE), None);
    }

    #[test]
    fn variants() {
        let meta = |headers: &[(&str, &str)]| {
            let now = SystemTime::now();
            CacheMeta::new(now, now, 0, 0, response(200, headers))
        };
        let mut gzip = RequestHeader::build("GET", b"/", None).unwrap();
        gzip.insert_header("Accept-Encoding", "gzip, deflate").unwrap();
        let mut gzip_too = RequestHeader::build("GET", b"/", None).unwrap();
        gzip_too.insert_header("Accept-Encoding", "deflate, gzip;q=0.8").unwrap();
        let plain = RequestHeader::build("GET", b"/", None).unwrap();
        let none = KeyOptions::default();
        // a response that does not vary needs nothing more in its key
        assert_eq!(variance(&meta(&[]), &gzip, false, &none), None);
        // one that varies by encoding: by the encoding that would be used
        let varies = meta(&[("Vary", "Accept-Encoding")]);
        assert_eq!(variance(&varies, &gzip, false, &none), variance(&varies, &gzip_too, false, &none));
        assert_ne!(variance(&varies, &gzip, false, &none), variance(&varies, &plain, false, &none));
        // a compressed one without Vary all the same
        let compressed = meta(&[("Content-Encoding", "gzip")]);
        assert_ne!(variance(&compressed, &gzip, false, &none), variance(&compressed, &plain, false, &none));
        // a copy with the sensor's tag is kept apart from the plain one
        assert_ne!(variance(&varies, &gzip, true, &none), variance(&varies, &gzip, false, &none));
        assert!(variance(&meta(&[]), &gzip, true, &none).is_some());
        // what a rule adds to the key
        let by_device = KeyOptions { device: true, cookies: vec!["currency".into()], headers: vec!["X-Region".into()], ..Default::default() };
        let request = |ua: &str, cookie: &str| {
            let mut r = RequestHeader::build("GET", b"/", None).unwrap();
            r.insert_header("User-Agent", ua).unwrap();
            r.insert_header("Cookie", cookie).unwrap();
            r
        };
        let phone = request("Mozilla/5.0 (iPhone) Mobile", "currency=EUR; other=1");
        let phone_too = request("Mozilla/5.0 (Linux; Android 14) Mobile", "other=2; currency=EUR");
        let desktop = request("Mozilla/5.0 (Windows NT 10.0)", "currency=EUR");
        let dollars = request("Mozilla/5.0 (iPhone) Mobile", "currency=USD");
        let page = meta(&[]);
        assert_eq!(variance(&page, &phone, false, &by_device), variance(&page, &phone_too, false, &by_device));
        assert_ne!(variance(&page, &phone, false, &by_device), variance(&page, &desktop, false, &by_device));
        assert_ne!(variance(&page, &phone, false, &by_device), variance(&page, &dollars, false, &by_device));
    }

    #[test]
    fn encodings() {
        assert_eq!(accepted_encoding(b"gzip, deflate, br, zstd"), "br");
        assert_eq!(accepted_encoding(b"gzip;q=1.0, br;q=0"), "gzip");
        assert_eq!(accepted_encoding(b"identity"), "");
        assert_eq!(accepted_encoding(b""), "");
        assert_eq!(accepted_encoding(b"br;q=0.000, gzip"), "gzip");
        assert_eq!(accepted_encoding(b"BR;Q=0.5"), "br");
    }

    #[test]
    fn tags_and_hosts() {
        let mut headers = http::HeaderMap::new();
        headers.append("Cache-Tag", "product-42, Shop ,product-42".parse().unwrap());
        headers.append("cache-tag", ",,category-7".parse().unwrap());
        let tags = cache_tags(&headers);
        assert_eq!(tags.iter().map(|t| &**t).collect::<Vec<_>>(), ["product-42", "shop", "category-7"]);
        assert_eq!(key_host("https://shop.example/a.css?v=1"), "shop.example");
        assert_eq!(key_host("http://shop.example?x"), "shop.example");
    }
}
