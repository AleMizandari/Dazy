//! How a client behaves over many requests. Each request on its own can look
//! exactly like a browser's: a scraper with a borrowed TLS stack on a home
//! address passes every check that looks at one request. It shows itself in
//! what it does across them:
//! - `scanning`: most of the pages it asks for do not exist (path guessing);
//! - `no-resources`: page after page, and never the scripts, styles and
//!   images a browser loads with them;
//! - `ignores-cookies`: cookies the site sets never come back;
//! - `machine-timing`: new pages at intervals no person keeps;
//! - `no-navigation`: page after page, and never by following a link.
//!
//! A client is an address (an IPv6 /64) with a TLS stack, per site. Many
//! people behind one gateway share a record, so every finding is a share or a
//! total over many requests that a crowd of people does not reach either.
//! A finding says nothing until a client has made enough requests, and one
//! finding alone does not move the bot score (see [`crate::bot::apply_behaviour`]).
//!
//! Time is always passed in, never read, so all of it is testable.

use quick_cache::sync::Cache;
use serde::Deserialize;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

#[derive(Debug, Deserialize, Clone, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BehaviourConfig {
    /// Clients remembered at once; the least used are forgotten first.
    pub clients: usize,
    /// A client unseen this long starts over, seconds.
    pub idle_secs: u64,
}

impl Default for BehaviourConfig {
    fn default() -> Self {
        Self { clients: 100_000, idle_secs: 1800 }
    }
}

/// What a request is, as a browser would have meant it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A page someone navigates to.
    Page,
    /// What a page loads: scripts, styles, images, fonts, its fetch calls.
    Resource,
    /// Neither, as far as can be told: a tool's request for anything.
    Other,
}

/// Extensions of files pages load, for browsers that do not send `Sec-Fetch-Dest`.
const RESOURCE_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "png", "jpg", "jpeg", "gif", "webp", "avif", "svg", "ico", "woff", "woff2", "ttf", "otf", "mp4", "webm",
];

impl Kind {
    pub fn of(method: &str, sec_fetch_dest: Option<&str>, accept: &str, path: &str) -> Kind {
        match sec_fetch_dest {
            Some("document" | "iframe" | "frame") if method == "GET" => Kind::Page,
            Some("document" | "iframe" | "frame") => Kind::Other,
            Some(_) => Kind::Resource,
            None => {
                let extension = path.rsplit_once('.').map_or("", |(_, ext)| ext);
                let last = path.rsplit('/').next().unwrap_or("");
                if last.contains('.') && RESOURCE_EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(extension)) {
                    Kind::Resource
                } else if method == "GET" && accept.contains("text/html") {
                    Kind::Page
                } else {
                    Kind::Other
                }
            }
        }
    }
}

/// The request came from one of the site's own pages. `Sec-Fetch-Site` says so
/// even where a referrer policy keeps the `Referer` back.
pub fn linked(sec_fetch_site: Option<&str>, referer: &str, host: &str) -> bool {
    if matches!(sec_fetch_site, Some("same-origin" | "same-site")) {
        return true;
    }
    let from = referer.split_once("://").map_or("", |(_, rest)| rest);
    let from = from.split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && without_port(from).eq_ignore_ascii_case(without_port(host))
}

fn without_port(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => authority,
    }
}

/// A response sets a cookie a browser keeps and sends back. Not when it deletes
/// one, nor a `Secure` cookie over plain HTTP, which browsers refuse.
pub fn sets_cookie<'a>(set_cookies: impl IntoIterator<Item = &'a str>, tls: bool) -> bool {
    set_cookies.into_iter().any(|cookie| {
        let attributes: Vec<String> = cookie.split(';').skip(1).map(|a| a.trim().to_ascii_lowercase()).collect();
        let deletes = attributes.iter().any(|a| {
            a.strip_prefix("max-age=").is_some_and(|age| age.trim().starts_with('-') || age.trim() == "0")
                || a.strip_prefix("expires=").is_some_and(|date| date.contains("1970"))
        });
        let refused = !tls && attributes.iter().any(|a| a == "secure");
        !deletes && !refused
    })
}

/// Paths browsers and well-behaved tools ask for by themselves, which many
/// sites do not have. A miss on these says nothing about the client.
fn asked_for_by_itself(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    path.starts_with("/.well-known/")
        || last.starts_with("apple-touch-icon")
        || last.ends_with(".map")
        || matches!(
            path,
            "/favicon.ico" | "/robots.txt" | "/ads.txt" | "/app-ads.txt" | "/browserconfig.xml" | "/manifest.json" | "/site.webmanifest"
        )
        || (path.starts_with("/sitemap") && path.ends_with(".xml"))
}

const NAMES: [&str; 5] = ["scanning", "no-resources", "ignores-cookies", "machine-timing", "no-navigation"];
const SCANNING: u8 = 1;
const NO_RESOURCES: u8 = 1 << 1;
const IGNORES_COOKIES: u8 = 1 << 2;
const MACHINE_TIMING: u8 = 1 << 3;
const NO_NAVIGATION: u8 = 1 << 4;

/// What a client's behaviour gave away so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Findings(u8);

impl Findings {
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn count(self) -> u32 {
        self.0.count_ones()
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        NAMES.into_iter().enumerate().filter(move |(i, _)| self.0 & (1 << i) != 0).map(|(_, name)| name)
    }
}

// How much a client must have done before each finding counts. A crowd of
// people behind one address stays far from every one of them.
/// Distinct missing pages, and at least half of what it navigated to.
const SCANNING_MISSES: u32 = 20;
/// Pages without a single resource, on a site whose pages have them.
const BARE_PAGES: u32 = 10;
/// Requests after a cookie was set that came without any cookie, and none with one.
const COOKIES_IGNORED: u32 = 8;
/// Gaps between new pages looked at, the shortest average gap, and how little
/// they may vary: the standard deviation over the mean. A person's reading
/// times vary by far more than a tenth.
const GAPS: usize = 12;
const MIN_GAP_MS: u32 = 500;
const MAX_VARIATION: f64 = 0.1;
/// New pages, none of them reached from another page of the site.
const UNLINKED_PAGES: u32 = 15;

/// Past this many requests, a record's counts are halved: it follows what a
/// client does now, and a long-lived gateway's counts never run over.
const HALVE_AT: u32 = 4096;
/// A site has resources when its clients that loaded 5 pages also loaded one,
/// in at least 60% of 30 clients or more. Until then, and on a site whose
/// assets come from elsewhere, `no-resources` is never found.
const PAGES_TO_JUDGE: u32 = 5;
const SITE_CLIENTS: u32 = 30;
const SITE_SHARE_PERCENT: u32 = 60;
const SITE_HALVE_AT: u32 = 10_000;

#[derive(Default)]
struct Record {
    last_seen: Option<Instant>,
    /// Pages and other non-resource requests: what scanning is a share of.
    navigations: u32,
    pages: u32,
    /// Pages whose path differs from the page before.
    new_pages: u32,
    linked: u32,
    resources: u32,
    not_found: u32,
    /// Hashes of the latest missing paths, so asking again is not counted twice.
    missing: [u32; 8],
    missing_at: usize,
    /// A response set a cookie; the next request shows whether it came back.
    owed_cookie: bool,
    cookies_returned: u32,
    cookies_ignored: u32,
    last_page: Option<(Instant, u32)>,
    /// Milliseconds between new pages, the latest `GAPS` of them.
    gaps: [u32; GAPS],
    gaps_seen: usize,
    judged: bool,
}

impl Record {
    fn halve(&mut self) {
        // rounded up, so what was seen at all stays seen
        for count in [
            &mut self.navigations,
            &mut self.pages,
            &mut self.new_pages,
            &mut self.linked,
            &mut self.resources,
            &mut self.not_found,
            &mut self.cookies_returned,
            &mut self.cookies_ignored,
        ] {
            *count = count.div_ceil(2);
        }
    }

    fn machine_timing(&self) -> bool {
        if self.gaps_seen < GAPS {
            return false;
        }
        let gaps = self.gaps.map(f64::from);
        let mean = gaps.iter().sum::<f64>() / GAPS as f64;
        let variance = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / GAPS as f64;
        mean >= f64::from(MIN_GAP_MS) && variance.sqrt() < MAX_VARIATION * mean
    }

    fn findings(&self, site_has_resources: impl FnOnce() -> bool) -> Findings {
        let mut found = 0;
        if self.not_found >= SCANNING_MISSES && self.not_found * 2 >= self.navigations {
            found |= SCANNING;
        }
        if self.pages >= BARE_PAGES && self.resources == 0 && site_has_resources() {
            found |= NO_RESOURCES;
        }
        if self.cookies_ignored >= COOKIES_IGNORED && self.cookies_returned == 0 {
            found |= IGNORES_COOKIES;
        }
        if self.machine_timing() {
            found |= MACHINE_TIMING;
        }
        if self.new_pages >= UNLINKED_PAGES && self.linked == 0 {
            found |= NO_NAVIGATION;
        }
        Findings(found)
    }
}

/// How the clients of one site load pages.
#[derive(Default)]
struct SiteBaseline {
    judged: AtomicU32,
    with_resources: AtomicU32,
}

impl SiteBaseline {
    fn has_resources(&self) -> bool {
        let judged = self.judged.load(Ordering::Relaxed);
        judged >= SITE_CLIENTS && self.with_resources.load(Ordering::Relaxed) * 100 >= judged * SITE_SHARE_PERCENT
    }

    fn judge(&self, had_resources: bool) {
        if self.judged.fetch_add(1, Ordering::Relaxed) >= SITE_HALVE_AT {
            self.judged.store(SITE_HALVE_AT / 2, Ordering::Relaxed);
            let with = self.with_resources.load(Ordering::Relaxed);
            self.with_resources.store(with / 2, Ordering::Relaxed);
        }
        if had_resources {
            self.with_resources.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// One request, as far as behaviour goes.
pub struct Request<'a> {
    pub site: &'a str,
    pub ip: IpAddr,
    /// The cipher-list part of JA4, which a browser keeps across its
    /// connections; empty on plain HTTP.
    pub tls_stack: &'a str,
    pub path: &'a str,
    pub kind: Kind,
    /// Came from one of the site's pages; see [`linked`].
    pub linked: bool,
    /// Carries any cookie at all.
    pub has_cookie: bool,
}

/// A request that was recorded, to be completed by [`Behaviour::answered`].
#[derive(Debug, Clone, Copy)]
pub struct Observed {
    key: u64,
    path: u32,
    kind: Kind,
    asked_for_by_itself: bool,
    /// What the client's behaviour, this request included, gave away.
    pub findings: Findings,
}

pub struct Behaviour {
    clients: Cache<u64, Arc<Mutex<Record>>>,
    sites: RwLock<HashMap<Box<str>, Arc<SiteBaseline>>>,
    hasher: RandomState,
    idle: Duration,
}

impl Behaviour {
    pub fn new(cfg: &BehaviourConfig) -> Self {
        Self {
            clients: Cache::new(cfg.clients.max(1)),
            sites: RwLock::default(),
            hasher: RandomState::new(),
            idle: Duration::from_secs(cfg.idle_secs),
        }
    }

    fn site(&self, name: &str) -> Arc<SiteBaseline> {
        if let Some(site) = self.sites.read().unwrap_or_else(|e| e.into_inner()).get(name) {
            return site.clone();
        }
        self.sites.write().unwrap_or_else(|e| e.into_inner()).entry(name.into()).or_default().clone()
    }

    /// Records a request and says what the client's behaviour gave away.
    pub fn observe(&self, request: &Request, now: Instant) -> Observed {
        // an IPv6 /64 is one subscriber, whatever address in it is used
        let network = match request.ip.to_canonical() {
            IpAddr::V6(v6) => IpAddr::V6((u128::from(v6) & !0u128 << 64).into()),
            v4 => v4,
        };
        let key = self.hasher.hash_one((request.site, network, request.tls_stack));
        let path = self.hasher.hash_one(request.path) as u32;
        let record = self.clients.get_or_insert_with(&key, || Ok::<_, ()>(Arc::default())).expect("infallible");
        let mut r = record.lock().unwrap_or_else(|e| e.into_inner());

        if r.last_seen.is_some_and(|seen| now.saturating_duration_since(seen) > self.idle) {
            *r = Record::default();
        }
        r.last_seen = Some(now);
        if std::mem::take(&mut r.owed_cookie) {
            if request.has_cookie {
                r.cookies_returned += 1;
            } else {
                r.cookies_ignored += 1;
            }
        }
        match request.kind {
            Kind::Resource => r.resources += 1,
            Kind::Other => r.navigations += 1,
            Kind::Page => {
                r.navigations += 1;
                r.pages += 1;
                if request.linked {
                    r.linked += 1;
                }
                // reloading one page, by hand or on a timer, is not visiting new ones
                let previous = r.last_page.replace((now, path));
                if previous.is_none_or(|(_, before)| before != path) {
                    r.new_pages += 1;
                    if let Some((at, _)) = previous {
                        let gap = u32::try_from(now.saturating_duration_since(at).as_millis()).unwrap_or(u32::MAX);
                        let slot = r.gaps_seen % GAPS;
                        r.gaps[slot] = gap;
                        r.gaps_seen += 1;
                    }
                }
                if r.pages >= PAGES_TO_JUDGE && !r.judged {
                    r.judged = true;
                    self.site(request.site).judge(r.resources > 0);
                }
            }
        }
        if r.navigations + r.resources >= HALVE_AT {
            r.halve();
        }
        let findings = r.findings(|| self.site(request.site).has_resources());
        Observed { key, path, kind: request.kind, asked_for_by_itself: asked_for_by_itself(request.path), findings }
    }

    /// Completes a recorded request with what it was answered.
    pub fn answered(&self, observed: &Observed, status: u16, sets_cookie: bool) {
        let Some(record) = self.clients.get(&observed.key) else {
            return;
        };
        let mut r = record.lock().unwrap_or_else(|e| e.into_inner());
        // a page's missing images are the site's fault, not the visitor's
        let counts = observed.kind != Kind::Resource && !observed.asked_for_by_itself;
        if matches!(status, 404 | 410) && counts && !r.missing.contains(&observed.path) {
            let slot = r.missing_at % r.missing.len();
            r.missing[slot] = observed.path;
            r.missing_at += 1;
            r.not_found += 1;
        }
        if sets_cookie {
            r.owed_cookie = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: &str = "shop";

    fn behaviour() -> Behaviour {
        Behaviour::new(&BehaviourConfig::default())
    }

    fn request(ip: &str, path: &str, kind: Kind) -> Request<'static> {
        Request {
            site: SITE,
            ip: ip.parse().unwrap(),
            tls_stack: "8daaf6152771",
            path: Box::leak(path.to_string().into_boxed_str()),
            kind,
            linked: true,
            has_cookie: true,
        }
    }

    /// Teaches the site that its pages come with resources.
    fn site_with_resources(b: &Behaviour, now: Instant) {
        for client in 0..SITE_CLIENTS {
            let ip = format!("10.9.{}.{}", client / 250, client % 250);
            for page in 0..PAGES_TO_JUDGE {
                b.observe(&request(&ip, "/app.css", Kind::Resource), now);
                b.observe(&request(&ip, &format!("/p{page}"), Kind::Page), now);
            }
        }
    }

    /// Someone reading: pages a few seconds to minutes apart, each with its
    /// resources, reached by links, cookies returned.
    fn person(b: &Behaviour, ip: &str, pages: u32, start: Instant) -> Findings {
        let mut now = start;
        let mut found = Findings::default();
        for page in 0..pages {
            now += Duration::from_millis(3_000 + u64::from(page * 7919 % 40_000));
            let o = b.observe(&request(ip, &format!("/article/{page}"), Kind::Page), now);
            b.answered(&o, 200, page == 0);
            for asset in ["/app.css", "/app.js", "/hero.jpg"] {
                b.observe(&request(ip, asset, Kind::Resource), now);
            }
            found = b.observe(&request(ip, "/missing.png", Kind::Resource), now).findings;
        }
        found
    }

    #[test]
    fn people_give_nothing_away() {
        let b = behaviour();
        let start = Instant::now();
        site_with_resources(&b, start);
        assert_eq!(person(&b, "203.0.113.5", 200, start), Findings::default());

        // a gateway many people share: their pages interleave
        let mut now = start;
        let mut found = Findings::default();
        for page in 0..500u32 {
            now += Duration::from_millis(200 + u64::from(page * 104_729 % 5_000));
            let mut r = request("198.51.100.1", &format!("/item/{}", page % 97), Kind::Page);
            r.linked = page % 3 != 0;
            r.has_cookie = page % 10 != 0;
            let o = b.observe(&r, now);
            b.answered(&o, if page % 25 == 0 { 404 } else { 200 }, page % 10 == 0);
            found = b.observe(&request("198.51.100.1", "/app.js", Kind::Resource), now).findings;
        }
        assert_eq!(found, Findings::default());
    }

    #[test]
    fn a_page_refreshing_itself_on_a_timer_is_not_machine_timing() {
        let b = behaviour();
        let mut now = Instant::now();
        let mut found = Findings::default();
        for _ in 0..100 {
            now += Duration::from_secs(30);
            found = b.observe(&request("203.0.113.6", "/dashboard", Kind::Page), now).findings;
        }
        assert!(found.is_empty(), "{:?}", found.names().collect::<Vec<_>>());
    }

    #[test]
    fn broken_images_and_favicons_are_not_scanning() {
        let b = behaviour();
        let now = Instant::now();
        let mut found = Findings::default();
        for page in 0..50 {
            let o = b.observe(&request("203.0.113.7", &format!("/p{page}"), Kind::Page), now);
            b.answered(&o, 200, false);
            for missing in ["/img/gone.png", "/favicon.ico", "/apple-touch-icon-precomposed.png"] {
                let kind = if missing.starts_with("/img") { Kind::Resource } else { Kind::Other };
                let o = b.observe(&request("203.0.113.7", &format!("{missing}?v={page}"), kind), now);
                b.answered(&o, 404, false);
                found = o.findings;
            }
        }
        assert!(found.is_empty());
    }

    #[test]
    fn a_scanner_is_found() {
        let b = behaviour();
        let now = Instant::now();
        let mut found = Findings::default();
        for (i, path) in ["/.env", "/wp-admin/", "/backup.zip", "/.git/config", "/phpinfo.php"].iter().cycle().take(60).enumerate() {
            let o = b.observe(&request("192.0.2.1", &format!("{path}{i}"), Kind::Other), now);
            found = o.findings;
            b.answered(&o, 404, false);
        }
        assert_eq!(found.names().collect::<Vec<_>>(), ["scanning"]);
        // asking for the same missing page again and again is not guessing
        let b = behaviour();
        for _ in 0..60 {
            let o = b.observe(&request("192.0.2.2", "/old-link", Kind::Page), now);
            found = o.findings;
            b.answered(&o, 404, false);
        }
        assert!(found.is_empty());
    }

    #[test]
    fn a_scraper_gives_itself_away_several_ways() {
        let b = behaviour();
        let start = Instant::now();
        site_with_resources(&b, start);
        let mut now = start;
        let mut found = Findings::default();
        for page in 0..40u32 {
            // sleeps two seconds, give or take the network
            now += Duration::from_millis(2_000 + u64::from(page * 37 % 90));
            let mut r = request("192.0.2.9", &format!("/product/{page}"), Kind::Page);
            r.linked = false;
            r.has_cookie = false;
            let o = b.observe(&r, now);
            found = o.findings;
            b.answered(&o, 200, true);
        }
        assert_eq!(found.names().collect::<Vec<_>>(), ["no-resources", "ignores-cookies", "machine-timing", "no-navigation"]);
        assert_eq!(crate::bot::apply_behaviour(crate::bot::TRUSTED_BROWSER, found), crate::bot::BOT_BEHAVIOUR);
        // one finding alone leaves the score to rules
        assert_eq!(crate::bot::apply_behaviour(crate::bot::TRUSTED_BROWSER, Findings(SCANNING)), crate::bot::TRUSTED_BROWSER);
        assert_eq!(crate::bot::apply_behaviour(crate::bot::BAD_IP, found), crate::bot::BAD_IP);
    }

    #[test]
    fn no_resources_needs_a_site_whose_pages_have_them() {
        let b = behaviour();
        let now = Instant::now();
        // assets come from a CDN: nobody fetches them through us
        for client in 0..50 {
            for page in 0..PAGES_TO_JUDGE {
                b.observe(&request(&format!("10.1.0.{client}"), &format!("/p{page}"), Kind::Page), now);
            }
        }
        let mut found = Findings::default();
        for page in 0..30 {
            found = b.observe(&request("192.0.2.10", &format!("/p{page}"), Kind::Page), now).findings;
        }
        assert!(found.is_empty());
    }

    #[test]
    fn a_record_starts_over_after_a_quiet_spell_and_v6_is_kept_per_64() {
        let b = behaviour();
        let start = Instant::now();
        for i in 0..30u32 {
            let o = b.observe(&request(&format!("2001:db8:1:2::{i:x}"), &format!("/x{i}"), Kind::Other), start);
            b.answered(&o, 404, false);
        }
        let o = b.observe(&request("2001:db8:1:2:ffff::1", "/y", Kind::Other), start);
        assert_eq!(o.findings.names().collect::<Vec<_>>(), ["scanning"]);
        let o = b.observe(&request("2001:db8:1:3::1", "/y", Kind::Other), start);
        assert!(o.findings.is_empty(), "another /64");
        let later = start + Duration::from_secs(BehaviourConfig::default().idle_secs + 1);
        let o = b.observe(&request("2001:db8:1:2::1", "/z", Kind::Other), later);
        assert!(o.findings.is_empty());
    }

    #[test]
    fn requests_and_responses_are_read_as_a_browser_means_them() {
        assert_eq!(Kind::of("GET", Some("document"), "", "/"), Kind::Page);
        assert_eq!(Kind::of("POST", Some("document"), "", "/form"), Kind::Other);
        assert_eq!(Kind::of("GET", Some("empty"), "*/*", "/api/cart"), Kind::Resource);
        assert_eq!(Kind::of("GET", Some("image"), "image/*", "/a"), Kind::Resource);
        assert_eq!(Kind::of("GET", None, "text/html,*/*", "/about"), Kind::Page);
        assert_eq!(Kind::of("GET", None, "*/*", "/static/app.JS"), Kind::Resource);
        assert_eq!(Kind::of("GET", None, "*/*", "/v1.2/list"), Kind::Other);

        assert!(linked(Some("same-origin"), "", "shop.example"));
        assert!(linked(None, "https://shop.example/cart?x=1", "shop.example"));
        // plain HTTP: browsers send no Sec-Fetch-*, and the Referer keeps the port
        assert!(linked(None, "http://shop.example:8080/p/1", "shop.example"));
        assert!(linked(None, "http://shop.example:8080/p/1", "shop.example:8080"));
        assert!(!linked(Some("cross-site"), "https://search.example/?q=shop", "shop.example"));
        assert!(!linked(Some("none"), "", "shop.example"));

        assert!(sets_cookie(["sid=1; Path=/; HttpOnly"], false));
        assert!(!sets_cookie(["sid=; Max-Age=0"], true));
        assert!(!sets_cookie(["sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], true));
        assert!(!sets_cookie(["sid=1; Secure"], false));
        assert!(sets_cookie(["sid=1; Secure"], true));
    }
}
