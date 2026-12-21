use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

const GOOGLEBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Googlebot/2.1; +http://www.google.com/bot.html) Chrome/131.0.6778.204 Safari/537.36";
const YANDEXBOT: &str = "Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)";
const GPTBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot";
const CLAUDEBOT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)";
const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Default)]
struct FakeDns {
    names: HashMap<IpAddr, Result<Vec<String>, ()>>,
    addresses: HashMap<String, Result<Vec<IpAddr>, ()>>,
    asked: AtomicUsize,
}

impl Dns for Arc<FakeDns> {
    fn names(&self, ip: IpAddr) -> Pin<Box<dyn Future<Output = Result<Vec<String>, ()>> + Send + '_>> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        let found = self.names.get(&ip).cloned().unwrap_or(Ok(Vec::new()));
        Box::pin(async move { found })
    }

    fn addresses<'a>(&'a self, name: &'a str) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ()>> + Send + 'a>> {
        let found = self.addresses.get(name).cloned().unwrap_or(Ok(Vec::new()));
        Box::pin(async move { found })
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn bots(dns: FakeDns, cfg: VerifiedBotsConfig) -> (VerifiedBots, Arc<FakeDns>) {
    let dns = Arc::new(dns);
    (VerifiedBots::with(Catalog::parse(BUILT_IN).unwrap(), cfg, Some(Box::new(dns.clone()))), dns)
}

fn listed(bots: &VerifiedBots, list: &str, prefixes: &[&str]) {
    let saved = Saved { fetched: unix_now(), prefixes: prefixes.iter().map(|p| p.to_string()).collect() };
    bots.saved.lock().unwrap().insert(list.into(), saved);
    bots.publish();
}

fn asked(dns: &FakeDns) -> usize {
    dns.asked.load(Ordering::Relaxed)
}

#[test]
fn the_built_in_list_reads() {
    let catalog = Catalog::parse(BUILT_IN).unwrap();
    assert!(catalog.bots.len() > 80);
    assert!(catalog.lists.iter().any(|(name, urls)| name == "google-fetchers" && urls.len() == 2));
}

#[test]
fn a_user_agent_names_its_bot() {
    let (bots, _) = bots(FakeDns::default(), VerifiedBotsConfig::default());
    let name = |ua: &str| bots.identify(ua).map(|bot| (bot.name.as_str(), bot.category));
    assert_eq!(name(GOOGLEBOT), Some(("Googlebot", "search-engine")));
    assert_eq!(name(YANDEXBOT), Some(("YandexBot", "search-engine")));
    assert_eq!(name("Mozilla/5.0 (compatible; YandexImages/3.0; +http://yandex.com/bots)"), Some(("YandexImages", "search-engine")));
    assert_eq!(name("Googlebot-Image/1.0"), Some(("Googlebot", "search-engine")));
    assert_eq!(name("Sogou web spider/4.0(+http://www.sogou.com/docs/help/webmasters.htm#07)"), Some(("Sogou", "search-engine")));
    assert_eq!(name("WhatsApp/2.23.20.0 A"), Some(("WhatsApp", "page-preview")));
    assert_eq!(name("Stripe/1.0 (+https://stripe.com/docs/webhooks)"), Some(("Stripe", "webhooks")));
    assert_eq!(name(GPTBOT), Some(("GPTBot", "ai-crawler")));
    assert_eq!(name(CLAUDEBOT), Some(("ClaudeBot", "ai-crawler")));
    assert_eq!(name("Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X) (compatible; AdsBot-Google-Mobile; +http://www.google.com/mobile/adsbot.html)"), Some(("AdsBot-Google", "advertising")));
    assert_eq!(name("facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)"), Some(("facebookexternalhit", "page-preview")));
    assert_eq!(name("Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"), Some(("AhrefsBot", "seo")));
    assert_eq!(name(CHROME), None);
}

#[test]
fn an_app_people_use_is_not_the_bot_in_its_name() {
    let (bots, _) = bots(FakeDns::default(), VerifiedBotsConfig::default());
    for people in [
        "Mozilla/5.0 (Linux; arm_64; Android 14; SM-A546E) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.6367.179 YaApp_Android/24.52.1 YaSearchBrowser/24.52.1 BroPP/1.0 SA/3 Mobile Safari/537.36 YandexSearch/24.52.1",
        "Mozilla/5.0 (Linux; Android 10; MI 9) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/78.0.3904.108 Mobile Safari/537.36 SogouMobileBrowser/6.2.5",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 WhatsApp/2.24.9.76",
        "MyGooglebotMonitor/1.0",
    ] {
        assert!(bots.identify(people).is_none(), "{people}");
    }
}

#[test]
fn own_entries_come_after_the_built_in_ones_and_win() {
    let catalog = Catalog::parse(&format!("{BUILT_IN}\ngooglebot Mine other -\nexamplebot ExampleBot monitoring ranges:google")).unwrap();
    let bots = VerifiedBots::with(catalog, VerifiedBotsConfig::default(), None);
    assert_eq!(bots.identify(GOOGLEBOT).unwrap().name, "Mine");
    assert_eq!(bots.identify("ExampleBot/1.0").unwrap().lists.len(), 1);
}

#[test]
fn a_bad_line_is_refused() {
    assert!(Catalog::parse("somebot SomeBot no-such-category -").is_err());
    assert!(Catalog::parse("somebot SomeBot seo ranges:nowhere").is_err());
    assert!(Catalog::parse("somebot SomeBot seo").is_err());
    assert!(Catalog::parse("somebot SomeBot seo dns:example.com").is_err());
}

#[test]
fn prefixes_are_read_as_operators_publish_them() {
    let body = br#"{"creationTime":"2026-12-01T00:00:00","prefixes":[{"ipv6Prefix":"2001:4860:4801:10::/64"},{"ipv4Prefix":"66.249.64.0/27"}]}"#;
    assert_eq!(prefixes(body), ["2001:4860:4801:10::/64", "66.249.64.0/27"]);
    assert!(prefixes(b"not json").is_empty());
}

#[test]
fn lists_are_read_as_text_and_as_any_json() {
    assert_eq!(prefixes(b"# probes\n3.10.222.182\n\n2001:19f0:200:125d::426\n91.108.56.0/22\n"), ["3.10.222.182", "2001:19f0:200:125d::426", "91.108.56.0/22"]);
    let servers = br#"{"1":{"guid":"27","servercode":"NL4","ip":"146.190.20.113","ipv6":"2a03:b0c0:2:d0::12d1:1","status":"Up"},"2":{"guid":"76","ip":"159.223.1.2","ipv6":""}}"#;
    assert_eq!(prefixes(servers), ["146.190.20.113", "2a03:b0c0:2:d0::12d1:1", "159.223.1.2"]);
    // a page in place of the list, with an address somewhere in it
    assert!(prefixes(b"<html><body>\nblocked\n203.0.113.5\n</body></html>").is_empty());
    assert!(prefixes(b"203.0.113.5\nsee https://example.com/ips\n").is_empty());
}

#[test]
fn a_prefix_too_wide_to_be_a_bots_is_not_taken() {
    for wide in ["0.0.0.0/0", "64.0.0.0/2", "::/0", "2000::/3"] {
        assert!(span(wide).is_none(), "{wide}");
    }
    assert!(span("17.0.0.0/8").is_some());
    assert!(span("2a0a:f280::/32").is_some());
}

#[test]
fn spans_hold_their_addresses_and_merge() {
    let ranges = Ranges(vec![Some(spans(&["66.249.64.0/27".into(), "66.249.64.32/27".into(), "2001:4860:4801:10::/64".into(), "192.0.2.7".into()]))]);
    let has = |text: &str| ranges.contains(0, key(ip(text)));
    assert_eq!(ranges.0[0].as_ref().unwrap().len(), 3);
    assert_eq!(has("66.249.64.5"), Some(true));
    assert_eq!(has("66.249.64.63"), Some(true));
    assert_eq!(has("66.249.64.64"), Some(false));
    assert_eq!(has("::ffff:66.249.64.5"), Some(true));
    assert_eq!(has("2001:4860:4801:10::99"), Some(true));
    assert_eq!(has("2001:4860:4801:11::1"), Some(false));
    assert_eq!(has("192.0.2.7"), Some(true));
    assert_eq!(has("192.0.2.8"), Some(false));
    assert_eq!(Ranges(vec![None]).contains(0, key(ip("66.249.64.5"))), None);
}

#[test]
fn a_name_is_under_a_domain_only_at_a_dot() {
    assert!(under("crawl-66-249-66-1.googlebot.com", "googlebot.com"));
    assert!(under("googlebot.com", "googlebot.com"));
    assert!(!under("evilgooglebot.com", "googlebot.com"));
    assert!(!under("googlebot.com.evil.example", "googlebot.com"));
}

#[tokio::test]
async fn an_address_in_the_published_list_is_verified() {
    let (bots, dns) = bots(FakeDns::default(), VerifiedBotsConfig::default());
    listed(&bots, "google", &["66.249.64.0/19"]);
    listed(&bots, "google-special", &["108.177.2.0/27"]);
    listed(&bots, "gptbot", &["20.171.206.0/24"]);
    let now = Instant::now();
    let check = |ua: &str, from: &str| {
        let bot = bots.identify(ua).unwrap();
        bots.verify(bot, ip(from), now, true)
    };
    assert_eq!(check(GOOGLEBOT, "66.249.66.1").await, Verification::Verified);
    assert_eq!(check(GPTBOT, "20.171.206.10").await, Verification::Verified);
    assert_eq!(check(GPTBOT, "203.0.113.5").await, Verification::Spoofed);
    assert_eq!(check(GOOGLEBOT, "203.0.113.5").await, Verification::Spoofed);
    // Googlebot's name from the addresses of Google's other crawlers is not Googlebot
    assert_eq!(check(GOOGLEBOT, "108.177.2.5").await, Verification::Spoofed);
    assert_eq!(check("AdsBot-Google (+http://www.google.com/adsbot.html)", "108.177.2.5").await, Verification::Verified);
    assert_eq!(check(CLAUDEBOT, "203.0.113.5").await, Verification::Unknown);
    // the lists were all there is to it
    assert_eq!(asked(&dns), 0);
}

#[tokio::test]
async fn before_its_list_is_fetched_a_bot_is_unknown() {
    let (bots, _) = bots(FakeDns::default(), VerifiedBotsConfig::default());
    let gptbot = bots.identify(GPTBOT).unwrap();
    assert_eq!(bots.verify(gptbot, ip("203.0.113.5"), Instant::now(), true).await, Verification::Unknown);
}

#[tokio::test]
async fn reverse_dns_confirmed_forward_verifies() {
    let real = ip("5.255.253.10");
    let pretends = ip("198.51.100.20");
    let elsewhere = ip("198.51.100.30");
    let failing = ip("198.51.100.40");
    let mut dns = FakeDns::default();
    dns.names.insert(real, Ok(vec!["5-255-253-10.spider.yandex.com.".into()]));
    dns.addresses.insert("5-255-253-10.spider.yandex.com".into(), Ok(vec![real]));
    // a name under the bot's domain that does not lead back here
    dns.names.insert(pretends, Ok(vec!["fake.yandex.com.".into()]));
    dns.addresses.insert("fake.yandex.com".into(), Ok(vec![real]));
    dns.names.insert(elsewhere, Ok(vec!["host.example.net.".into()]));
    dns.names.insert(failing, Err(()));
    // the name is right, and DNS fails on the way back: not known, and not spoofed
    let half = ip("5.255.253.20");
    dns.names.insert(half, Ok(vec!["5-255-253-20.spider.yandex.com.".into()]));
    dns.addresses.insert("5-255-253-20.spider.yandex.com".into(), Err(()));
    let (bots, dns) = bots(dns, VerifiedBotsConfig::default());
    let yandex = bots.identify(YANDEXBOT).unwrap();
    let now = Instant::now();
    assert_eq!(bots.verify(yandex, real, now, true).await, Verification::Verified);
    assert_eq!(bots.verify(yandex, pretends, now, true).await, Verification::Spoofed);
    assert_eq!(bots.verify(yandex, elsewhere, now, true).await, Verification::Spoofed);
    assert_eq!(bots.verify(yandex, ip("198.51.100.50"), now, true).await, Verification::Spoofed);
    assert_eq!(bots.verify(yandex, failing, now, true).await, Verification::Unknown);
    assert_eq!(bots.verify(yandex, half, now, true).await, Verification::Unknown);
    assert_eq!(asked(&dns), 6);
    // a client that is not to be asked about is judged from memory alone
    assert_eq!(bots.verify(yandex, real, now, false).await, Verification::Verified);
    assert_eq!(bots.verify(yandex, ip("198.51.100.60"), now, false).await, Verification::Unknown);
    assert_eq!(asked(&dns), 6);
    // remembered, failures included, until they are due again
    for from in [real, pretends, elsewhere, failing, half] {
        bots.verify(yandex, from, now + Duration::from_secs(60), true).await;
    }
    assert_eq!(asked(&dns), 6);
    bots.verify(yandex, half, now + FAILED_FOR, true).await;
    assert_eq!(asked(&dns), 7);
}

#[tokio::test]
async fn a_flood_of_claims_costs_no_more_than_the_caps() {
    let cfg = VerifiedBotsConfig { dns_per_sec: 20.0, dns_cache: 1000, ..VerifiedBotsConfig::default() };
    let (bots, dns) = bots(FakeDns::default(), cfg);
    let yandex = bots.identify(YANDEXBOT).unwrap();
    let now = Instant::now();
    let mut unknown = 0;
    for n in 0..100_000u32 {
        let from = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n));
        if bots.verify(yandex, from, now, true).await == Verification::Unknown {
            unknown += 1;
        }
    }
    assert_eq!(asked(&dns), 20);
    assert_eq!(unknown, 100_000 - 20);
    // a second later, the budget has room for as many again
    bots.verify(yandex, ip("198.51.100.1"), now + Duration::from_secs(1), true).await;
    assert_eq!(asked(&dns), 21);
    for n in 0..5000u32 {
        bots.memo.insert(IpAddr::from(std::net::Ipv4Addr::from(n)), Memo { known: Known::Nameless, until: now });
    }
    assert!(bots.memo.len() as u64 <= bots.memo.capacity());
    assert!(bots.memo.capacity() < 1100);
}

#[test]
fn a_list_is_taken_whole_or_not_at_all() {
    let part = |prefix: &str| vec![prefix.to_string()];
    assert_eq!(whole(vec![part("192.0.2.0/24"), part("198.51.100.0/24")], 2), Some(vec!["192.0.2.0/24".to_string(), "198.51.100.0/24".to_string()]));
    assert_eq!(whole(vec![part("192.0.2.0/24")], 2), None);
}

#[tokio::test]
async fn lists_are_kept_across_restarts() {
    let path = std::env::temp_dir().join(format!("dazy-bot-lists-{}.json", std::process::id()));
    let path = path.to_str().unwrap();
    let cfg = VerifiedBotsConfig { lists_file: Some(path.into()), ..VerifiedBotsConfig::default() };
    let (first, _) = bots(FakeDns::default(), cfg.clone());
    listed(&first, "gptbot", &["20.171.206.0/24"]);
    first.save(path);
    let (second, _) = bots(FakeDns::default(), cfg);
    second.load(path);
    std::fs::remove_file(path).unwrap();
    let gptbot = second.identify(GPTBOT).unwrap();
    assert_eq!(second.verify(gptbot, ip("20.171.206.10"), Instant::now(), true).await, Verification::Verified);
}

#[tokio::test]
#[ignore = "fetches the published lists and asks real DNS"]
async fn real_lists_and_real_dns() {
    let bots = VerifiedBots::new(&VerifiedBotsConfig::default()).unwrap();
    bots.refresh(&reqwest::Client::new()).await;
    for (name, _) in &bots.catalog.lists {
        let count = bots.saved.lock().unwrap().get(name).map_or(0, |s| s.prefixes.len());
        println!("{name}: {count} prefixes");
        assert!(count > 0, "{name}");
    }
    let googlebot = bots.identify(GOOGLEBOT).unwrap();
    let crawler = ip("66.249.66.1");
    assert_eq!(bots.verify(googlebot, crawler, Instant::now(), true).await, Verification::Verified);
    assert_eq!(bots.verify(googlebot, ip("1.1.1.1"), Instant::now(), true).await, Verification::Spoofed);
    let by_name = VerifiedBots::new(&VerifiedBotsConfig::default()).unwrap();
    assert_eq!(by_name.verify(googlebot, crawler, Instant::now(), true).await, Verification::Verified);
    assert!(matches!(by_name.memo.get(&crawler).unwrap().known, Known::Name(ref name) if name.ends_with(".googlebot.com")));
    assert_eq!(by_name.verify(googlebot, ip("1.1.1.1"), Instant::now(), true).await, Verification::Spoofed);
}

#[tokio::test]
#[ignore = "timing; run with --release"]
async fn cost_on_the_request_path() {
    let (bots, _) = bots(FakeDns::default(), VerifiedBotsConfig::default());
    listed(&bots, "google", &["66.249.64.0/19"]);
    let n = 1_000_000;
    let started = Instant::now();
    for _ in 0..n {
        std::hint::black_box(bots.identify(std::hint::black_box(CHROME)));
    }
    println!("identify, a browser: {:?} each", started.elapsed() / n);
    let googlebot = bots.identify(GOOGLEBOT).unwrap();
    let now = Instant::now();
    let started = Instant::now();
    for _ in 0..n {
        std::hint::black_box(bots.verify(googlebot, ip("66.249.66.1"), now, true).await);
    }
    println!("verify, a listed address: {:?} each", started.elapsed() / n);
}
