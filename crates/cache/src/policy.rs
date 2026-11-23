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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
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
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SiteCache {
    pub enabled: bool,
    /// How long a static file is kept when its origin says nothing, seconds.
    pub static_ttl_secs: u64,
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
        Self { enabled: true, static_ttl_secs: 2 * 3600, query: QueryMode::Full, stale_while_revalidate_secs: 60, stale_if_error_secs: 24 * 3600 }
    }
}

/// What a rule decided about caching one request.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Override {
    /// Keep the response this long, whatever the origin says about freshness
    /// (but not about cookies, `private` or `no-store`).
    pub ttl: Option<Duration>,
    /// Neither look up nor store.
    pub bypass: bool,
}

/// Everything that decides about one request.
#[derive(Debug, Clone, Copy)]
pub struct CacheSettings<'a> {
    pub site: &'a SiteCache,
    pub rule: Override,
}

/// File types kept when the origin says nothing, with the content types such a
/// file may come with. A response of another type at such an address (a page
/// at `/account/x.css`) is not kept: that is how cache deception works.
const STATIC_TYPES: &[(&[&str], &[&str])] = &[
    (&["css"], &["text/css"]),
    (&["js", "mjs"], &["application/javascript", "text/javascript", "application/x-javascript"]),
    (&["json"], &["application/json", "application/manifest+json"]),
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
    (&["txt"], &["text/plain"]),
    (&["xml"], &["application/xml", "text/xml"]),
    (&["wasm"], &["application/wasm"]),
];

/// Headers that would change what the origin answers but are not part of the
/// key: a cached answer to a request that carried one would be served to
/// everyone (cache poisoning). They are taken off requests that may be cached.
pub const UNKEYED_HEADERS: &[&str] = &["x-forwarded-host", "x-forwarded-server", "x-host", "x-original-url", "x-rewrite-url", "x-http-method-override", "x-method-override", "forwarded"];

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
    None
}

/// The address an object is kept under: scheme, host and path, and the query
/// as the site wants it. Unambiguous, since a host holds no `/`.
pub fn key_url(scheme: &str, host: &str, path: &str, query: Option<&str>, mode: QueryMode) -> String {
    let host = host.to_ascii_lowercase();
    let query = match (query.filter(|q| !q.is_empty()), mode) {
        (None, _) | (_, QueryMode::Ignore) => String::new(),
        (Some(q), QueryMode::Full) => format!("?{q}"),
        (Some(q), QueryMode::Sorted) => {
            let mut pairs: Vec<&str> = q.split('&').filter(|p| !p.is_empty()).collect();
            pairs.sort_unstable();
            format!("?{}", pairs.join("&"))
        }
    };
    format!("{scheme}://{host}{path}{query}")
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

/// Whether, and for how long, a response may be kept. `path` is the request's.
pub fn response_cacheable(resp: &ResponseHeader, path: &str, had_credentials: bool, settings: &CacheSettings) -> RespCacheable {
    let no = |reason: &'static str| RespCacheable::Uncacheable(NoCacheReason::Custom(reason));
    if !keepable(resp.status) {
        return no("status");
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
    if let Some(ttl) = settings.rule.ttl {
        return keep(ttl);
    }
    // what the origin says, without defaults of our own
    let says = cache_control.as_ref().and_then(|cc| cc.fresh_duration()).is_some() || resp.headers.contains_key(header::EXPIRES);
    if says {
        let defaults = CacheMetaDefaults::new(|_| None, site.stale_while_revalidate_secs, site.stale_if_error_secs);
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
/// `asked_encoding` is the `Accept-Encoding` the proxy sent the origin, when it
/// changed the client's (it asks for plain pages it adds a script to).
pub fn variance(meta: &CacheMeta, req: &RequestHeader, asked_encoding: Option<&str>) -> Option<pingora_cache::key::HashBinary> {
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
            accepted_encoding(asked_encoding.map_or(value, str::as_bytes)).as_bytes().to_vec()
        } else {
            value.to_vec()
        };
        builder.add_owned_name_value(name, value);
    }
    builder.finalize()
}

/// The one encoding an `Accept-Encoding` header would get: `br`, `gzip` or none.
fn accepted_encoding(value: &[u8]) -> &'static str {
    let value = String::from_utf8_lossy(value).to_ascii_lowercase();
    let accepts = |name: &str| value.split(',').any(|part| {
        let mut fields = part.split(';');
        fields.next().is_some_and(|n| n.trim() == name) && !fields.any(|q| q.trim().replace(' ', "") == "q=0")
    });
    if accepts("br") {
        "br"
    } else if accepts("gzip") {
        "gzip"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(site: &SiteCache) -> CacheSettings<'_> {
        CacheSettings { site, rule: Override::default() }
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
            RespCacheable::Cacheable(meta) => Some(meta.fresh_until().duration_since(SystemTime::now()).unwrap_or_default().as_secs() + 1),
            RespCacheable::Uncacheable(_) => None,
        }
    }

    #[test]
    fn keys() {
        assert_eq!(key_url("https", "Shop.Example", "/a", Some("b=2&a=1"), QueryMode::Full), "https://shop.example/a?b=2&a=1");
        assert_eq!(key_url("https", "shop.example", "/a", Some("b=2&a=1"), QueryMode::Sorted), "https://shop.example/a?a=1&b=2");
        assert_eq!(key_url("http", "shop.example", "/a", Some("b=2"), QueryMode::Ignore), "http://shop.example/a");
        assert_eq!(key_url("http", "shop.example", "/a", Some(""), QueryMode::Full), "http://shop.example/a");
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
        let rule = CacheSettings { site: &site, rule: Override { bypass: true, ..Default::default() } };
        assert_eq!(request_bypass(&get, &rule), Some("rule"));
    }

    #[test]
    fn responses() {
        let site = SiteCache::default();
        let s = settings(&site);
        // static files are kept without headers, for the site's time
        let css = response(200, &[("Content-Type", "text/css; charset=utf-8")]);
        assert_eq!(kept_for(response_cacheable(&css, "/assets/site.css", false, &s)), Some(site.static_ttl_secs));
        // a page is not, unless its origin says so
        let page = response(200, &[("Content-Type", "text/html")]);
        assert_eq!(kept_for(response_cacheable(&page, "/about", false, &s)), None);
        let public_page = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "public, max-age=300")]);
        assert_eq!(kept_for(response_cacheable(&public_page, "/about", false, &s)), Some(300));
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
        let rule = CacheSettings { site: &site, rule: Override { ttl: Some(Duration::from_secs(900)), bypass: false } };
        assert_eq!(kept_for(response_cacheable(&page, "/about", false, &rule)), Some(900));
        let private = response(200, &[("Content-Type", "text/html"), ("Cache-Control", "private")]);
        assert_eq!(kept_for(response_cacheable(&private, "/about", false, &rule)), None);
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
        // a response that does not vary needs nothing more in its key
        assert_eq!(variance(&meta(&[]), &gzip, None), None);
        // one that varies by encoding: by the encoding that would be used
        let varies = meta(&[("Vary", "Accept-Encoding")]);
        assert_eq!(variance(&varies, &gzip, None), variance(&varies, &gzip_too, None));
        assert_ne!(variance(&varies, &gzip, None), variance(&varies, &plain, None));
        // a compressed one without Vary all the same
        let compressed = meta(&[("Content-Encoding", "gzip")]);
        assert_ne!(variance(&compressed, &gzip, None), variance(&compressed, &plain, None));
        // what the proxy asked for counts, not what the client sent
        assert_eq!(variance(&varies, &gzip, Some("")), variance(&varies, &plain, None));
    }

    #[test]
    fn encodings() {
        assert_eq!(accepted_encoding(b"gzip, deflate, br, zstd"), "br");
        assert_eq!(accepted_encoding(b"gzip;q=1.0, br;q=0"), "gzip");
        assert_eq!(accepted_encoding(b"identity"), "");
        assert_eq!(accepted_encoding(b""), "");
    }
}
