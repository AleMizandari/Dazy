//! What a TLS client stack is, by its JA4 fingerprint: a browser, a library, a
//! tool or a bot. Two sources:
//! - the list in `data/ja4.txt`, built in, plus an optional file of the
//!   operator's own entries, which win over it;
//! - stacks people were seen using: a JA4 that browsers verified by the sensor,
//!   with a person at the keyboard, came through from several networks. That
//!   covers the browsers the list does not know, and people behind proxies and
//!   antivirus that put their own TLS stack in front of the browser.
//!
//! A JA4 is `a_b_c`. `b`, the hash of the cipher suites, is set by the TLS
//! library and its build, so most entries name `b` alone or `b` and `c`.

use quick_cache::sync::Cache;
use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};

const BUILT_IN: &str = include_str!("../data/ja4.txt");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Browser,
    Library,
    Tool,
    Bot,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Browser => "browser",
            Kind::Library => "library",
            Kind::Tool => "tool",
            Kind::Bot => "bot",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "browser" => Kind::Browser,
            "library" => Kind::Library,
            "tool" => Kind::Tool,
            "bot" => Kind::Bot,
            _ => return None,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Known {
    pub kind: Kind,
    pub name: Box<str>,
}

/// JA4s seen with people, at most this many; the least used are forgotten.
const PEOPLE_CAPACITY: usize = 20_000;
/// Networks (IPv4 /24, IPv6 /48) verified people must have used a JA4 from
/// before it counts as theirs: one person cannot vouch for a stack.
const PEOPLE_NETWORKS: usize = 5;

pub struct Ja4Db {
    exact: HashMap<Box<str>, Known>,
    /// By `b_c`.
    stacks: HashMap<Box<str>, Known>,
    /// By `b`.
    ciphers: HashMap<Box<str>, Known>,
    people: Cache<u64, Arc<Mutex<Vec<u64>>>>,
    hasher: RandomState,
}

/// Whether `s` is one part of a JA4: `a` is 10 characters, `b` and `c` 12 hex digits.
fn part_ok(s: &str, a: bool) -> bool {
    if a {
        s.len() == 10 && s.is_ascii()
    } else {
        s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
}

impl Ja4Db {
    fn empty() -> Self {
        Self {
            exact: HashMap::new(),
            stacks: HashMap::new(),
            ciphers: HashMap::new(),
            people: Cache::new(PEOPLE_CAPACITY),
            hasher: RandomState::new(),
        }
    }

    /// The built-in list.
    pub fn built_in() -> Self {
        let mut db = Self::empty();
        db.add(BUILT_IN, "built-in list").expect("the built-in list is valid");
        db
    }

    /// The built-in list and the entries of `path`, which win over it.
    pub fn with_file(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let mut db = Self::built_in();
        db.add(&text, path)?;
        Ok(db)
    }

    /// Adds the entries of a list: one per line, `pattern kind name`, `#` comments.
    fn add(&mut self, text: &str, source: &str) -> Result<(), String> {
        for (number, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let at = || format!("{source}:{}", number + 1);
            let mut fields = line.split_whitespace();
            let (Some(pattern), Some(kind)) = (fields.next(), fields.next()) else {
                return Err(format!("{}: expected `pattern kind name`", at()));
            };
            let kind = Kind::parse(kind).ok_or_else(|| format!("{}: unknown kind '{kind}' (browser, library, tool, bot)", at()))?;
            let name: Vec<&str> = fields.collect();
            if name.is_empty() {
                return Err(format!("{}: the entry needs a name", at()));
            }
            let known = Known { kind, name: name.join(" ").into() };
            let parts: Vec<&str> = pattern.split('_').collect();
            match parts[..] {
                [a, b, c] if part_ok(a, true) && part_ok(b, false) && part_ok(c, false) => {
                    self.exact.insert(pattern.into(), known);
                }
                ["*", b, "*"] if part_ok(b, false) => {
                    self.ciphers.insert(b.into(), known);
                }
                ["*", b, c] if part_ok(b, false) && part_ok(c, false) => {
                    self.stacks.insert(format!("{b}_{c}").into(), known);
                }
                _ => return Err(format!("{}: '{pattern}' is not a JA4, `*_b_c` or `*_b_*`", at())),
            }
        }
        Ok(())
    }

    /// The most precise entry that matches.
    pub fn lookup(&self, ja4: &str) -> Option<&Known> {
        if let Some(known) = self.exact.get(ja4) {
            return Some(known);
        }
        let (_, b_c) = ja4.split_once('_')?;
        let b = b_c.split('_').next()?;
        self.stacks.get(b_c).or_else(|| self.ciphers.get(b))
    }

    fn network(&self, ip: IpAddr) -> u64 {
        match ip.to_canonical() {
            IpAddr::V4(v4) => self.hasher.hash_one((4u8, u32::from(v4) >> 8)),
            IpAddr::V6(v6) => self.hasher.hash_one((6u8, u128::from(v6) >> 80)),
        }
    }

    /// A browser the sensor verified, with a person using it, came with `ja4`.
    pub fn seen_with_people(&self, ja4: &str, ip: IpAddr) {
        if ja4.is_empty() {
            return;
        }
        let network = self.network(ip);
        let fresh = || Ok::<_, std::convert::Infallible>(Arc::default());
        let Ok(networks) = self.people.get_or_insert_with(&self.hasher.hash_one(ja4), fresh);
        let mut networks = networks.lock().unwrap_or_else(|e| e.into_inner());
        if networks.len() < PEOPLE_NETWORKS && !networks.contains(&network) {
            networks.push(network);
        }
    }

    /// Whether verified people use this stack.
    pub fn people_use(&self, ja4: &str) -> bool {
        self.people
            .get(&self.hasher.hash_one(ja4))
            .is_some_and(|networks| networks.lock().unwrap_or_else(|e| e.into_inner()).len() >= PEOPLE_NETWORKS)
    }

    /// Whether the stack is one people's browsers use: known as one, or seen with people.
    pub fn browser_like(&self, ja4: &str) -> bool {
        self.lookup(ja4).is_some_and(|k| k.kind == Kind::Browser) || self.people_use(ja4)
    }
}

static DB: OnceLock<Ja4Db> = OnceLock::new();

/// Sets the database the process uses; only the first call counts. Without
/// one, the built-in list is used.
pub fn install(db: Ja4Db) {
    let _ = DB.set(db);
}

pub fn db() -> &'static Ja4Db {
    DB.get_or_init(Ja4Db::built_in)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "t13d1516h2_8daaf6152771_806a8c22fdea";

    #[test]
    fn the_built_in_list_reads_and_the_most_precise_entry_wins() {
        let db = Ja4Db::built_in();
        assert_eq!(db.lookup(CHROME).unwrap().name.as_ref(), "Chrome");
        // another Chrome build: the engine's cipher list still says what it is
        let other = db.lookup("t13d1517h2_8daaf6152771_b6f405a00624").unwrap();
        assert_eq!((other.kind, other.name.as_ref()), (Kind::Browser, "Chromium (BoringSSL)"));
        assert_eq!(db.lookup("t13d171100_ab0a1bf427ad_8e6e362c5eac").unwrap().name.as_ref(), "Python urllib / httpx (OpenSSL 3)");
        assert_eq!(db.lookup("t13d1712h1_ab0a1bf427ad_000000000000").unwrap().name.as_ref(), "OpenSSL 3 (default ciphers)");
        assert_eq!(db.lookup("t13d1312h2_f57a46bbacb6_f50d94e863eb").unwrap().kind, Kind::Library);
        assert_eq!(db.lookup("t13d4907h2_0d8feac7bc37_7395dae3b2f3").unwrap().name.as_ref(), "curl 8.7 (macOS, LibreSSL)");
        assert!(db.lookup("t13d1312h2_123456789abc_f50d94e863eb").is_none());
        assert!(db.lookup("").is_none() && db.lookup("garbage").is_none());
    }

    #[test]
    fn an_operator_file_adds_and_overrides_and_mistakes_are_refused() {
        let mut db = Ja4Db::built_in();
        db.add("*_f57a46bbacb6_*  bot  our botnet # seen 2026-11\nt13d1312h2_aaaaaaaaaaaa_bbbbbbbbbbbb tool x", "extra").unwrap();
        assert_eq!(db.lookup("t13d1312h2_f57a46bbacb6_f50d94e863eb").unwrap().kind, Kind::Bot);
        assert_eq!(db.lookup("t13d1312h2_aaaaaaaaaaaa_bbbbbbbbbbbb").unwrap().kind, Kind::Tool);
        for bad in ["t13d1312h2_f57a46bbacb6 library x", "*_f57a46bbacb6_* robot x", "*_f57a46bbacb6_*  library", "t13_ab_cd tool x", "*_*_f50d94e863eb tool x"] {
            assert!(Ja4Db::empty().add(bad, "extra").is_err(), "{bad}");
        }
    }

    #[test]
    fn a_stack_counts_as_people_s_once_verified_people_used_it_from_several_networks() {
        let db = Ja4Db::built_in();
        let proxy = "t13d1712h1_ab0a1bf427ad_8e6e362c5eac";
        assert!(!db.browser_like(proxy));
        // one person, many requests, one network: not enough
        for _ in 0..50 {
            db.seen_with_people(proxy, "203.0.113.7".parse().unwrap());
        }
        assert!(!db.people_use(proxy));
        for n in 1..PEOPLE_NETWORKS {
            db.seen_with_people(proxy, format!("198.51.{n}.9").parse().unwrap());
        }
        assert!(db.people_use(proxy) && db.browser_like(proxy));
        assert!(db.browser_like(CHROME) && !db.browser_like("t13d1312h2_f57a46bbacb6_f50d94e863eb"));
    }
}
