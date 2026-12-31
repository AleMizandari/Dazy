use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Simulated time: milliseconds after a fixed start.
struct Sim {
    t0: Instant,
}

impl Sim {
    fn new() -> Self {
        Self { t0: Instant::now() }
    }

    fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    fn shield(&self, cfg: ShieldConfig) -> Shield {
        Shield::new(cfg, self.t0).unwrap()
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn v4(n: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(n))
}

fn get(ip: IpAddr) -> Request<'static> {
    Request {
        ip,
        site: "example.com",
        method: "GET",
        path: "/",
        ja4: Some("t13d1516h2_8daaf6152771_02713d6af862"),
        user_agent: Some("Mozilla/5.0"),
        verified: false,
        page: true,
        api: false,
        excepted: false,
    }
}

fn reason(d: Decision) -> &'static str {
    d.reason().map_or("allow", |r| r.as_str())
}

/// Deterministic pseudo-random numbers for traffic generation.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn request_bucket_refills() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(10.0, 10.0);
    let s = sim.shield(cfg);
    let a = ip("192.0.2.1");
    assert!((0..10).all(|_| s.check(&get(a), sim.at(0)).is_allow()));
    assert_eq!(
        s.check(&get(a), sim.at(0)),
        Decision::Throttle {
            retry_after: Duration::from_millis(100),
            reason: Reason::IpRate
        }
    );
    assert!(s.check(&get(a), sim.at(100)).is_allow());
    assert!(!s.check(&get(a), sim.at(100)).is_allow());
    // POST costs two tokens
    assert!(s.check(&get(a), sim.at(300)).is_allow());
    let post = Request { method: "POST", ..get(a) };
    assert!(!s.check(&post, sim.at(300)).is_allow());
    assert!(s.check(&post, sim.at(500)).is_allow());
    // others are not affected
    assert!(s.check(&get(ip("192.0.3.1")), sim.at(100)).is_allow());
}

#[test]
fn connection_bucket_refills() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.connections.per_ip = Rate::new(2.0, 3.0);
    let s = sim.shield(cfg);
    let a = ip("198.51.100.7");
    assert!((0..3).all(|_| s.should_accept(a, sim.at(0))));
    assert_eq!(
        s.check_connection(a, sim.at(0)),
        Decision::Drop {
            reason: Reason::ConnectionRate
        }
    );
    assert!(s.should_accept(a, sim.at(500)));
    assert!(!s.should_accept(a, sim.at(500)));
}

#[test]
fn global_accept_cap() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.connections.global = Some(Rate::new(100.0, 100.0));
    let s = sim.shield(cfg);
    let accepted = (0..1000).filter(|&i| s.should_accept(v4(0x0a00_0000 + i * 256), sim.at(0))).count();
    assert_eq!(accepted, 100);
    assert_eq!(reason(s.check_connection(v4(0x0b00_0000), sim.at(0))), "global-conn-rate");
}

/// One over-limit request per second until something else than a throttle comes back.
fn strike_until_banned(s: &Shield, sim: &Sim, a: IpAddr, from_ms: u64) -> u64 {
    for sec in 0..100 {
        let now = sim.at(from_ms + sec * 1000);
        loop {
            match s.check(&get(a), now) {
                Decision::Allow => continue,
                Decision::Drop { reason } => {
                    assert_eq!(reason, Reason::Banned);
                    return from_ms + sec * 1000;
                }
                _ => break,
            }
        }
    }
    panic!("never banned");
}

#[test]
fn strikes_lead_to_growing_capped_bans() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(1.0, 1.0);
    cfg.bans = BanConfig {
        strikes: 3,
        strike_window_secs: 60,
        base_secs: 10,
        max_secs: 40,
        memory_secs: 3600,
        ban_networks: true,
    };
    let s = sim.shield(cfg);
    let a = ip("203.0.113.9");

    let mut t = 0;
    let mut lengths = Vec::new();
    for _ in 0..4 {
        let banned_at = strike_until_banned(&s, &sim, a, t);
        let st = s.client_status(a, sim.at(banned_at));
        let length = st.banned_for.expect("banned").as_secs();
        lengths.push(length);
        assert_eq!(st.strikes, 0, "strikes are cleared by the ban");
        // refused at accept time too, before TLS
        assert!(!s.should_accept(a, sim.at(banned_at + 1000)));
        assert_eq!(reason(s.check(&get(a), sim.at(banned_at + 1000))), "banned");
        t = banned_at + length * 1000;
        // expired: back in
        assert!(s.should_accept(a, sim.at(t)));
        assert_eq!(s.client_status(a, sim.at(t)).banned_for, None);
    }
    assert_eq!(lengths, [10, 20, 40, 40]);
    assert_eq!(s.client_status(a, sim.at(t)).bans, 4);
}

#[test]
fn a_single_burst_is_not_a_ban() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(1.0, 5.0);
    let s = sim.shield(cfg);
    let a = ip("203.0.113.10");
    // a thousand refused requests within one second are one strike
    for _ in 0..1000 {
        s.check(&get(a), sim.at(0));
    }
    assert_eq!(s.client_status(a, sim.at(0)).strikes, 1);
    assert!(s.client_status(a, sim.at(0)).banned_for.is_none());
    // strikes are forgotten after their window
    assert_eq!(s.client_status(a, sim.at(61_000)).strikes, 0);
}

#[test]
fn offences_are_forgotten_after_the_memory_period() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.bans.memory_secs = 100;
    let s = sim.shield(cfg);
    let a = ip("203.0.113.11");
    s.ban(a, false, None, sim.at(0));
    assert_eq!(s.client_status(a, sim.at(0)).banned_for, Some(Duration::from_secs(60)));
    s.ban(a, false, None, sim.at(60_000));
    assert_eq!(s.client_status(a, sim.at(60_000)).banned_for, Some(Duration::from_secs(120)));
    // 100 s after the second ban ended
    s.ban(a, false, None, sim.at(280_000));
    assert_eq!(s.client_status(a, sim.at(280_000)).banned_for, Some(Duration::from_secs(60)));
    s.unban(a, false);
    assert!(s.should_accept(a, sim.at(280_000)));
    // the sweep in tick frees expired bans once they no longer count
    s.ban(a, false, Some(Duration::from_secs(1)), sim.at(300_000));
    s.tick(sim.at(500_000));
    assert_eq!(s.tracked().2, 0);
}

#[test]
fn allow_list_is_never_limited() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig {
        allow: vec!["10.0.0.0/8".into(), "2001:db8::/32".into()],
        ..ShieldConfig::default()
    };
    cfg.requests.per_ip = Rate::new(1.0, 1.0);
    cfg.connections.per_ip = Rate::new(1.0, 1.0);
    cfg.connections.max_open_per_ip = 1;
    let s = sim.shield(cfg);
    for a in [ip("10.1.2.3"), ip("::ffff:10.1.2.3"), ip("2001:db8::5")] {
        s.ban(a, false, None, sim.at(0));
        s.ban(a, true, None, sim.at(0));
        for i in 0..10_000 {
            assert!(s.check(&get(a), sim.at(i / 100)).is_allow());
            assert!(s.should_accept(a, sim.at(i / 100)));
        }
        let guards: Vec<_> = (0..100).map(|_| s.open_connection(a).unwrap()).collect();
        assert_eq!(guards.len(), 100);
        assert!(s.client_status(a, sim.at(0)).allowed);
    }
    // the same limits do apply elsewhere
    let other = ip("11.1.2.3");
    assert!(s.check(&get(other), sim.at(0)).is_allow());
    assert!(!s.check(&get(other), sim.at(0)).is_allow());
}

#[test]
fn open_connections_are_capped_per_address() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.connections.max_open_per_ip = 3;
    let s = sim.shield(cfg);
    let a = ip("192.0.2.50");
    let mut held: Vec<_> = (0..3).map(|_| s.open_connection(a).unwrap()).collect();
    assert!(s.open_connection(a).is_none());
    assert!(s.open_connection(ip("192.0.2.51")).is_some());
    assert_eq!(s.client_status(a, sim.at(0)).open_connections, 3);
    held.pop();
    assert!(s.open_connection(a).is_some());
}

#[test]
fn open_connections_are_capped_per_network_and_for_everyone() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig { allow: vec!["192.0.2.200".into()], ..ShieldConfig::default() };
    cfg.connections.max_open_per_ip = 2;
    cfg.connections.max_open_per_network = 5;
    cfg.connections.max_open = 8;
    let s = sim.shield(cfg);
    // a botnet in one /24, two connections each: the block may hold five
    let block: Vec<_> = (1..=10u8).flat_map(|h| [h, h]).filter_map(|h| s.open_connection(ip(&format!("198.51.100.{h}")))).collect();
    assert_eq!(block.len(), 5);
    assert!((s.connection_pressure() - 5.0 / 8.0).abs() < 1e-6);
    // other networks fill what is left for everyone
    let others: Vec<_> = (1..=10u8).filter_map(|n| s.open_connection(ip(&format!("203.0.{n}.1")))).collect();
    assert_eq!(others.len(), 3);
    assert!(s.open_connection(ip("192.0.2.1")).is_none());
    assert_eq!(s.connection_pressure(), 1.0);
    // the allow list is neither limited nor counted
    let _own = (0..20).map(|_| s.open_connection(ip("192.0.2.200")).unwrap()).collect::<Vec<_>>();
    assert_eq!(s.connection_pressure(), 1.0);
    // a refusal took nothing, and a connection that ends gives everything back
    drop(block);
    assert!((s.connection_pressure() - 3.0 / 8.0).abs() < 1e-6);
    let again: Vec<_> = (1..=3u8).filter_map(|h| s.open_connection(ip(&format!("198.51.100.{h}")))).collect();
    assert_eq!(again.len(), 3);
    drop((again, others));
    assert_eq!(s.connection_pressure(), 0.0);
}

#[test]
fn network_limits_group_neighbours() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(10.0, 10.0);
    cfg.requests.per_network = Rate::new(50.0, 50.0);
    cfg.bans.strikes = 2;
    let s = sim.shield(cfg);
    // ten neighbours in 198.51.100.0/24, five requests each: within their own limit,
    // but together they use up the network's
    let mut decisions = Vec::new();
    for host in 1..=20u8 {
        for _ in 0..5 {
            decisions.push(s.check(&get(ip(&format!("198.51.100.{host}"))), sim.at(0)));
        }
    }
    assert_eq!(decisions.iter().filter(|d| d.is_allow()).count(), 50);
    assert_eq!(reason(decisions[99]), "net-rate");
    // the next network is not affected
    assert!(s.check(&get(ip("198.51.101.1")), sim.at(0)).is_allow());
    // a second second of excess bans the whole network
    let banned = (1..=60u8).any(|h| matches!(s.check(&get(ip(&format!("198.51.100.{h}"))), sim.at(1000)), Decision::Drop { reason: Reason::NetworkBanned }));
    assert!(banned);
    let neighbour = ip("198.51.100.200");
    assert!(s.client_status(neighbour, sim.at(2000)).network_banned_for.is_some());
    // The network holds people too: the office, the carrier's shared range. Its
    // connections are still taken, and whoever has not proven itself is asked to
    assert!(s.should_accept(neighbour, sim.at(2000)));
    assert_eq!(s.check(&get(neighbour), sim.at(2000)), Decision::Challenge { reason: Reason::NetworkBanned });
    assert!(s.check(&Request { verified: true, ..get(neighbour) }, sim.at(2000)).is_allow());
    // an address in it that goes over its own limit is still throttled, struck
    // and banned for itself, proven or not
    let greedy = ip("198.51.100.201");
    let own: Vec<Decision> = (0..80).map(|n| s.check(&Request { verified: true, ..get(greedy) }, sim.at(3000 + (n / 20) * 1000))).collect();
    assert!(own.iter().any(|d| matches!(d, Decision::Throttle { reason: Reason::IpRate, .. })), "{own:?}");
    assert!(own.iter().any(|d| matches!(d, Decision::Drop { reason: Reason::Banned })), "{own:?}");
    assert!(!s.should_accept(greedy, sim.at(7000)));
    // the next network never noticed
    assert!(s.should_accept(ip("198.51.101.200"), sim.at(2000)));
    assert!(s.check(&get(ip("198.51.101.200")), sim.at(2000)).is_allow());

    // IPv6: one /48
    s.ban(ip("2001:db8:aaaa:1::1"), true, None, sim.at(0));
    assert_eq!(reason(s.check(&get(ip("2001:db8:aaaa:ffff::99")), sim.at(0))), "net-banned");
    assert!(s.check(&get(ip("2001:db8:aaab::1")), sim.at(0)).is_allow());
    assert!(s.should_accept(IpAddr::V6(Ipv6Addr::LOCALHOST), sim.at(0)));
}

#[test]
fn an_ipv6_client_is_its_64_whatever_address_it_takes() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(10.0, 10.0);
    cfg.connections.max_open_per_ip = 3;
    let s = sim.shield(cfg);
    // a host walking through its own /64, a new address for every request
    let walk = |n: u32| ip(&format!("2001:db8:1:2:{:x}:{:x}::1", n >> 16, n & 0xffff));
    let decisions: Vec<Decision> = (0..100).map(|n| s.check(&get(walk(n)), sim.at(0))).collect();
    assert_eq!(decisions.iter().filter(|d| d.is_allow()).count(), 10);
    assert_eq!(reason(decisions[99]), "ip-rate");
    // the subscriber next door has its own allowance
    assert!(s.check(&get(ip("2001:db8:1:3::1")), sim.at(0)).is_allow());
    // one entry for all those addresses, not a hundred
    assert_eq!(s.tracked().0, 2);
    // connections held open count together too
    let held: Vec<_> = (0..3).map(|n| s.open_connection(walk(1000 + n)).unwrap()).collect();
    assert!(s.open_connection(walk(2000)).is_none());
    drop(held);
    // a ban is the /64's, and that is what a firewall is told
    s.take_ban_changes();
    s.ban(walk(5), false, Some(Duration::from_secs(60)), sim.at(0));
    assert_eq!(reason(s.check(&get(walk(77777)), sim.at(1000))), "banned");
    assert!(!s.should_accept(walk(88888), sim.at(1000)));
    assert_eq!(s.take_ban_changes(), [BanChange::Imposed { addr: ip("2001:db8:1:2::"), prefix: 64, secs: 60 }]);
    // IPv4 addresses stay apart
    assert!(s.check(&get(ip("192.0.2.1")), sim.at(0)).is_allow());
    s.ban(ip("192.0.2.1"), false, Some(Duration::from_secs(60)), sim.at(0));
    assert!(s.check(&get(ip("192.0.2.2")), sim.at(1000)).is_allow());
}

/// Sends `rate` requests per second, from many addresses, for `secs` seconds, ticking
/// once per second.
fn steady(s: &Shield, sim: &Sim, from_s: u64, secs: u64, rate: u64, rng: &mut Lcg) -> Vec<Decision> {
    let mut out = Vec::new();
    for sec in from_s..from_s + secs {
        for i in 0..rate {
            let now = sim.at(sec * 1000 + i * 1000 / rate.max(1));
            out.push(s.check(&get(v4(0x6400_0000 + rng.below(1 << 20) as u32)), now));
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
    out
}

#[test]
fn attack_mode_tightens_and_challenges() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(1);
    assert!(steady(&s, &sim, 0, 700, 20, &mut rng).iter().all(|d| d.is_allow()));
    assert!(!s.under_attack(Some("example.com")));
    let st = s.status(Some("example.com")).unwrap();
    assert!((st.baseline - 20.0).abs() < 2.0, "{st:?}");
    assert_eq!(st.threshold, 100.0);

    // 400 rps from many addresses: above the floor and four times the baseline
    let during = steady(&s, &sim, 700, 10, 400, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    assert!(s.status(Some("example.com")).unwrap().attack_since.is_some());
    assert_eq!(reason(*during.last().unwrap()), "attack");

    // an unproven client is challenged thirty times, then banned
    let now = sim.at(711_000);
    let a = ip("192.0.2.77");
    let challenged = (0..300).take_while(|_| matches!(s.check(&get(a), now), Decision::Challenge { .. })).count();
    assert_eq!(challenged, 30);
    assert_eq!(reason(s.check(&get(a), now)), "banned");
    // a verified client is let through, not challenged
    let b = ip("192.0.2.78");
    assert!(s.check(&Request { verified: true, ..get(b) }, now).is_allow());
    assert_eq!(reason(s.check(&get(b), now)), "attack");

    // back to normal: the attack ends after its minimum duration and the calm period
    let after = steady(&s, &sim, 711, 120, 20, &mut rng);
    assert!(!s.under_attack(Some("example.com")));
    assert!(after.last().unwrap().is_allow());
    let st = s.status(Some("example.com")).unwrap();
    assert!(st.baseline < 25.0, "the attack leaked into the baseline: {st:?}");
}

#[test]
fn during_an_attack_whoever_keeps_being_refused_is_banned() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(3);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    steady(&s, &sim, 700, 10, 400, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    let (hammers, waits, proven) = (ip("192.0.2.90"), ip("192.0.2.91"), ip("192.0.2.92"));

    // ten requests a second, under its own limit, and never an answer to the check
    let mut banned_after = None;
    for tenth in 0..200u64 {
        let now = sim.at(711_000 + tenth * 100);
        match s.check(&get(hammers), now) {
            Decision::Challenge { .. } => {}
            Decision::Drop { reason } => {
                assert_eq!(reason, Reason::Banned);
                banned_after = Some(tenth / 10);
                break;
            }
            other => panic!("{other:?}"),
        }
        // the same pace from a client that has passed the check
        assert!(s.check(&Request { verified: true, ..get(proven) }, now).is_allow());
    }
    // thirty refusals of patience
    assert_eq!(banned_after, Some(3));
    assert!(s.client_status(hammers, sim.at(720_000)).banned_for.is_some());

    // someone who looks at the check page now and then is never struck
    for third in 0..40u64 {
        assert!(matches!(s.check(&get(waits), sim.at(711_000 + third * 3000)), Decision::Challenge { .. }));
    }
    assert_eq!(s.client_status(waits, sim.at(831_000)).strikes, 0);
}

#[test]
fn during_an_attack_a_short_burst_over_the_address_limit_is_banned() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(5);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    steady(&s, &sim, 700, 10, 400, &mut rng);
    assert!(s.under_attack(Some("example.com")));

    // 166 requests in two seconds, then on to the next address
    let burst = ip("192.0.2.93");
    let answered = (0..166u64)
        .take_while(|i| !matches!(s.check(&get(burst), sim.at(711_000 + i * 12)), Decision::Drop { .. }))
        .count();
    assert!(answered < 60, "{answered}");
    assert!(s.client_status(burst, sim.at(712_000)).banned_for.is_some());

    // one that has passed the check keeps the ordinary limit and its strikes
    let proven = ip("192.0.2.94");
    for i in 0..166u64 {
        assert!(!matches!(s.check(&Request { verified: true, ..get(proven) }, sim.at(711_000 + i * 12)), Decision::Drop { .. }));
    }
}

#[test]
fn banned_attackers_do_not_keep_the_attack_going() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(7);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    let bots: Vec<IpAddr> = (0..50).map(|n| v4(0xc633_6400 + n)).collect();
    let flood = |from_s: u64, secs: u64, rng: &mut Lcg| {
        let mut dropped = 0;
        for sec in from_s..from_s + secs {
            for i in 0..420u64 {
                let now = sim.at(sec * 1000 + i * 1000 / 420);
                let d = if i % 21 == 0 {
                    s.check(&get(v4(0x6400_0000 + rng.below(1 << 20) as u32)), now)
                } else {
                    s.check(&get(bots[i as usize % bots.len()]), now)
                };
                dropped += usize::from(matches!(d, Decision::Drop { .. }));
            }
            s.tick(sim.at((sec + 1) * 1000));
        }
        dropped
    };
    flood(700, 10, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    for bot in &bots {
        s.ban(*bot, false, Some(Duration::from_secs(3600)), sim.at(710_000));
    }
    // they keep sending, at the same rate, and are dropped for it
    let dropped = flood(710, 120, &mut rng);
    assert_eq!(dropped, 120 * 400);
    assert!(!s.under_attack(Some("example.com")), "{:?}", s.status(Some("example.com")));
}

#[test]
fn a_firewall_is_told_of_bans_once_it_asks() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    // nothing is kept before a firewall asks
    s.ban(ip("192.0.2.1"), false, Some(Duration::from_secs(60)), sim.at(0));
    assert!(s.take_ban_changes().is_empty());
    s.ban(ip("192.0.2.1"), false, Some(Duration::from_millis(60_500)), sim.at(0));
    s.ban(ip("2001:db8:1:2::9"), true, None, sim.at(0));
    s.ban(ip("2001:db8:1:2::9"), false, Some(Duration::from_secs(5)), sim.at(0));
    s.unban(ip("192.0.2.1"), false);
    // an address struck out by the shield itself
    let struck = ip("198.51.100.4");
    let mut now = 1000;
    while !matches!(s.check(&get(struck), sim.at(now)), Decision::Drop { .. }) {
        now += 1;
    }
    let changes = s.take_ban_changes();
    // the network's ban is not among them: a banned network is still served,
    // through the challenge, so it is not the firewall's to drop
    assert_eq!(
        changes[..3],
        [
            BanChange::Imposed { addr: ip("192.0.2.1"), prefix: 32, secs: 61 },
            BanChange::Imposed { addr: ip("2001:db8:1:2::"), prefix: 64, secs: 5 },
            BanChange::Lifted { addr: ip("192.0.2.1"), prefix: 32 },
        ]
    );
    assert!(matches!(changes[3], BanChange::Imposed { addr, prefix: 32, .. } if addr == struck));
    assert!(s.take_ban_changes().is_empty());
    // a firewall that stops taking them costs a bounded list
    for n in 0..(MAX_BAN_CHANGES as u32 + 10) {
        s.ban(v4(0x0a00_0000 + n), false, Some(Duration::from_secs(60)), sim.at(now));
    }
    assert_eq!(s.take_ban_changes().len(), MAX_BAN_CHANGES);
}

#[test]
fn strikes_from_outside_lead_to_a_ban_like_any_other() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig { allow: vec!["192.0.2.200".into()], ..ShieldConfig::default() });
    let slow = ip("192.0.2.9");
    // one strike a second: the fifth within the window is the ban
    let decisions: Vec<Decision> = (0..5).map(|n| s.strike(slow, Reason::SlowBody, sim.at(n * 1000))).collect();
    assert!(decisions[..4].iter().all(|d| matches!(d, Decision::Throttle { reason: Reason::SlowBody, .. })), "{decisions:?}");
    assert_eq!(reason(decisions[4]), "banned");
    assert_eq!(reason(s.check(&get(slow), sim.at(5000))), "banned");
    // a single one is forgotten, and the allow list is never struck
    assert!(matches!(s.strike(ip("192.0.2.10"), Reason::SlowBody, sim.at(0)), Decision::Throttle { .. }));
    assert!(s.check(&get(ip("192.0.2.10")), sim.at(100_000)).is_allow());
    assert!((0..20).all(|n| s.strike(ip("192.0.2.200"), Reason::SlowBody, sim.at(n * 1000)).is_allow()));
}

#[test]
fn unknown_sites_are_bounded() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.capacity.sites = 3;
    let s = sim.shield(cfg);
    for i in 0..100 {
        let name = format!("site{i}");
        assert!(s.check(&Request { site: &name, ..get(v4(i)) }, sim.at(0)).is_allow());
    }
    assert!(s.status(Some("site2")).is_some());
    assert!(s.status(Some("site3")).is_none());
}

/// Normal traffic: a few thousand visitors, a dominant browser and a long tail.
struct Crowd {
    rng: Lcg,
    pool: u32,
    offset: u32,
    /// Share of the crowd's requests over plain HTTP, without a TLS
    /// fingerprint, in percent; and whether the botnet uses plain HTTP.
    plain_percent: u64,
    plain_bots: bool,
}

const JA4S: [&str; 6] = [
    "t13d1516h2_8daaf6152771_02713d6af862",
    "t13d1715h2_5b57614c22b0_3d5424432f57",
    "t13d1517h2_8daaf6152771_b0da82dd1658",
    "t13d1311h2_e8f1e7e78f70_d339722ba4af",
    "t13d1812h2_e8a523a41297_ef7df7f74e48",
    "t12d1209h2_d34a8e72043a_b39be8c56a14",
];
const UAS: [&str; 10] = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Safari/605",
    "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Firefox/133",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5) Mobile Safari",
    "Mozilla/5.0 (Linux; Android 14) Chrome/131 Mobile",
    "Mozilla/5.0 (Windows NT 10.0) Edg/131",
    "Mozilla/5.0 (Macintosh) Chrome/130",
    "Mozilla/5.0 (Windows NT 10.0; rv:132.0) Firefox/132",
    "Mozilla/5.0 (iPad; CPU OS 17_4) Safari/604",
    "Mozilla/5.0 (Linux; Android 13) SamsungBrowser/25",
];

impl Crowd {
    fn new(seed: u64, pool: u32, offset: u32) -> Self {
        Self {
            rng: Lcg(seed),
            pool,
            offset,
            plain_percent: 0,
            plain_bots: false,
        }
    }

    fn request(&mut self, path: &mut String) -> Request<'static> {
        // 45% the leading browser, then a long tail
        let ja4 = match self.rng.below(100) {
            0..=44 => JA4S[0],
            45..=69 => JA4S[1],
            70..=84 => JA4S[2],
            85..=92 => JA4S[3],
            93..=97 => JA4S[4],
            _ => JA4S[5],
        };
        path.clear();
        match self.rng.below(10) {
            0..=2 => path.push('/'),
            n => path.push_str(&format!("/page/{}", n * 7 + self.rng.below(5))),
        }
        Request {
            // spread over many networks
            ip: v4(self.offset + (self.rng.below(self.pool as u64) as u32) * 4099),
            ja4: (self.rng.below(100) >= self.plain_percent).then_some(ja4),
            user_agent: Some(UAS[self.rng.below(UAS.len() as u64) as usize]),
            ..get(v4(0))
        }
    }
}

/// Per-second traffic: `legit` crowd requests plus `bots` botnet requests, ticking each
/// second. Returns the decisions for (crowd, botnet).
#[allow(clippy::too_many_arguments)]
fn mixed(
    s: &Shield,
    sim: &Sim,
    from_s: u64,
    secs: u64,
    crowd: &mut Crowd,
    legit: u64,
    bots: u32,
    rng: &mut Lcg,
) -> (Vec<Decision>, Vec<Decision>) {
    let (mut ok, mut bad) = (Vec::new(), Vec::new());
    let mut path = String::new();
    for sec in from_s..from_s + secs {
        let total = legit + bots as u64;
        let mut sent_legit = 0;
        for i in 0..total {
            let now = sim.at(sec * 1000 + i * 1000 / total);
            // interleave the two populations evenly over the second
            if (i + 1) * legit / total > sent_legit {
                sent_legit += 1;
                let req = crowd.request(&mut path);
                let req = Request { path: &path, ..req };
                ok.push(s.check(&req, now));
            } else {
                // 5000 addresses in 250 networks, one shared TLS stack, the User-Agents
                // of real browsers, a different path every time
                let bot = rng.below(bots as u64) as u32;
                let addr = v4(0xc000_0000 + (bot / 20) * 256 + bot % 20);
                let p = format!("/item/{}", rng.below(1_000_000));
                let req = Request {
                    ip: addr,
                    path: &p,
                    ja4: (!crowd.plain_bots).then_some("t13d1011h2_botnet000000_000000000000"),
                    user_agent: Some(UAS[rng.below(UAS.len() as u64) as usize]),
                    ..get(addr)
                };
                bad.push(s.check(&req, now));
            }
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
    (ok, bad)
}

fn count(ds: &[Decision], r: &str) -> usize {
    ds.iter().filter(|d| reason(**d) == r).count()
}

#[test]
fn a_program_carrying_what_the_flood_is_throttled_by_is_banned_sooner() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(7, 3000, 0x5000_0000);
    let mut rng = Lcg(11);
    mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    mixed(&s, &sim, 600, 30, &mut crowd, 40, 5000, &mut rng);
    assert!(s.under_attack(Some("example.com")));

    // one refusal every two seconds each, with the botnet's TLS stack
    let flagged = |ip, page| Request { ja4: Some("t13d1011h2_botnet000000_000000000000"), page, ..get(ip) };
    let refusals_until_banned = |ip, page| {
        (0..60u64)
            .take_while(|i| !matches!(s.check(&flagged(ip, page), sim.at(630_000 + i * 2000)), Decision::Drop { reason: Reason::Banned }))
            .count()
    };
    // a program, which cannot be shown the challenge, at its fifth
    assert_eq!(refusals_until_banned(ip("192.0.2.150"), false), 5);
    // a page, which a person may yet answer, keeps the patience of thirty
    assert!(refusals_until_banned(ip("192.0.2.151"), true) >= 30);
}

#[test]
fn an_attack_alone_does_not_refuse_a_declared_api() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(7, 3000, 0x5000_0000);
    let mut rng = Lcg(11);
    mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    mixed(&s, &sim, 600, 30, &mut crowd, 40, 5000, &mut rng);
    assert!(s.under_attack(Some("example.com")));

    let app = |ip, api| Request { path: "/api/items", page: false, api, ..get(ip) };
    // twice a second for a minute, longer than the patience for refusals lasts
    assert!((0..120).all(|i| s.check(&app(ip("192.0.2.160"), true), sim.at(630_000 + i * 500)).is_allow()));
    // the same program on an undeclared path is still asked to prove itself
    assert_eq!(reason(s.check(&app(ip("192.0.2.161"), false), sim.at(690_000))), "attack");
    // a declared API is no way around the rest: the botnet's TLS stack, one address's rate
    let bot = Request { ja4: Some("t13d1011h2_botnet000000_000000000000"), ..app(ip("192.0.2.162"), true) };
    let told: Vec<Decision> = (0..60).map(|i| s.check(&bot, sim.at(660_000 + i * 200))).collect();
    assert!(count(&told, "attack-ja4") > 0 && count(&told, "banned") > 0);
    let greedy: Vec<Decision> = (0..200).map(|i| s.check(&app(ip("192.0.2.163"), true), sim.at(672_000 + i * 5))).collect();
    assert!(count(&greedy, "ip-rate") > 0);
}

#[test]
fn botnet_sharing_a_fingerprint_is_throttled_by_it() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(7, 3000, 0x5000_0000);
    let mut rng = Lcg(11);

    // a normal day: the leading browser has 45% of the traffic and is left alone
    let (calm, _) = mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    assert!(calm.iter().all(|d| d.is_allow()));
    assert!(!s.under_attack(Some("example.com")));
    let top = s.heavy_hitters(Some("example.com"));
    assert!(top.iter().any(|h| h.dimension == Dimension::Ja4 && h.value == JA4S[0]));
    assert!(top.iter().all(|h| !h.throttled));

    // 5000 bots at one request per second each, under every per-address limit
    let (crowd_during, bots) = mixed(&s, &sim, 600, 60, &mut crowd, 40, 5000, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    let status = s.status(Some("example.com")).unwrap();
    assert!(
        status.throttled.iter().any(|h| h.dimension == Dimension::Ja4 && h.value.contains("botnet")),
        "{status:?}"
    );
    assert!(
        status.throttled.iter().all(|h| !JA4S.contains(&h.value.as_str())),
        "a browser fingerprint was throttled: {status:?}"
    );

    // the last 30 seconds: bots throttled by fingerprint, the crowd only challenged
    let late_bots = &bots[bots.len() / 2..];
    let throttled = count(late_bots, "attack-ja4") + count(late_bots, "banned");
    assert!(
        throttled * 100 >= late_bots.len() * 95,
        "{throttled} of {} bot requests throttled",
        late_bots.len()
    );
    assert!(crowd_during.iter().all(|d| !matches!(d, Decision::Throttle { .. } | Decision::Drop { .. })));
    assert!(count(&crowd_during[crowd_during.len() / 2..], "attack") > 0);
    // and verified visitors with the bots' fingerprint are not throttled at all
    let verified = Request {
        ja4: Some("t13d1011h2_botnet000000_000000000000"),
        verified: true,
        ..get(ip("192.0.2.200"))
    };
    assert!(s.check(&verified, sim.at(660_500)).is_allow());

    // the botnet leaves: attack and throttling end
    let (after, _) = mixed(&s, &sim, 660, 120, &mut crowd, 40, 0, &mut rng);
    assert!(!s.under_attack(Some("example.com")));
    assert!(s.status(Some("example.com")).unwrap().throttled.is_empty());
    assert!(after[after.len() - 100..].iter().all(|d| d.is_allow()));
}

#[test]
fn over_plain_http_the_missing_fingerprint_is_nobody_s_to_share() {
    // a site mostly on HTTPS; a few visitors come over plain HTTP, and so does a botnet
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(7, 3000, 0x5000_0000);
    crowd.plain_percent = 5;
    crowd.plain_bots = true;
    let mut rng = Lcg(11);
    mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    let (crowd_during, _) = mixed(&s, &sim, 600, 60, &mut crowd, 40, 5000, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    assert_eq!(count(&crowd_during, "attack-ja4"), 0, "visitors without a fingerprint were throttled as one");
    assert!(crowd_during.iter().all(|d| !matches!(d, Decision::Throttle { .. } | Decision::Drop { .. })));
}

fn handshake(ja4: &'static str, browser: bool, tool: bool) -> Handshake<'static> {
    Handshake { site: Some("example.com"), ja4, browser, tool }
}

#[test]
fn a_tool_s_handshakes_are_limited_by_fingerprint_and_browsers_never() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let go = "t13d1312h2_f57a46bbacb6_f50d94e863eb";
    let unknown = "t13d1312h2_123456789abc_f50d94e863eb";
    let chrome = "t13d1516h2_8daaf6152771_806a8c22fdea";
    // 20 000 handshakes within one second, from anywhere
    let mut dropped = [0; 3];
    for i in 0..20_000u64 {
        let now = sim.at(i / 20);
        for (n, h) in [handshake(go, false, true), handshake(unknown, false, false), handshake(chrome, true, false)].iter().enumerate() {
            if !s.check_handshake(h, now).is_allow() {
                dropped[n] += 1;
            }
        }
    }
    // the burst of 5000 and 1000 a second get through
    assert!((13_900..14_100).contains(&dropped[0]), "{dropped:?}");
    assert_eq!(reason(s.check_handshake(&handshake(go, false, true), sim.at(999))), "handshake-rate");
    assert_eq!(dropped[1..], [0, 0]);
    // the bucket refills
    assert!(s.check_handshake(&handshake(go, false, true), sim.at(10_000)).is_allow());
}

#[test]
fn during_an_attack_the_botnet_s_fingerprint_is_cut_off_at_the_handshake() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(7, 3000, 0x5000_0000);
    let mut rng = Lcg(11);
    mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    let botnet = "t13d1011h2_botnet000000_000000000000";
    assert!(s.check_handshake(&handshake(botnet, false, false), sim.at(600_000)).is_allow(), "nothing before the attack");
    mixed(&s, &sim, 600, 60, &mut crowd, 40, 5000, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    let now = sim.at(660_500);
    let dropped = (0..1000).filter(|_| !s.check_handshake(&handshake(botnet, false, false), now).is_allow()).count();
    assert!(dropped >= 950, "{dropped} of 1000 botnet handshakes dropped");
    // a stack people use is left to the requests, even when it is the botnet's
    assert!((0..1000).all(|_| s.check_handshake(&handshake(botnet, true, false), now).is_allow()));
    // and the crowd's own browsers are untouched
    for ja4 in JA4S {
        assert!((0..100).all(|_| s.check_handshake(&handshake(ja4, false, false), now).is_allow()), "{ja4}");
    }
}

#[test]
fn flash_crowd_is_challenged_but_nothing_is_singled_out() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut crowd = Crowd::new(3, 3000, 0x5000_0000);
    let mut rng = Lcg(5);
    mixed(&s, &sim, 0, 600, &mut crowd, 40, 0, &mut rng);
    // ten times the usual visitors, from many new addresses, same browsers and pages
    let mut rush = Crowd::new(4, 200_000, 0x2000_0000);
    let (during, _) = mixed(&s, &sim, 600, 60, &mut rush, 400, 0, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    assert_eq!(count(&during, "attack-ja4") + count(&during, "attack-path") + count(&during, "attack-ua"), 0);
    assert!(s.status(Some("example.com")).unwrap().throttled.is_empty());
}

#[test]
fn memory_stays_bounded() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.capacity.clients = 20_000;
    cfg.capacity.networks = 5_000;
    let s = sim.shield(cfg);
    let banned = ip("203.0.113.66");
    s.ban(banned, false, Some(Duration::from_secs(3600)), sim.at(0));
    for i in 0..2_000_000u32 {
        // a different address every time, spread over all networks
        s.should_accept(v4(i.wrapping_mul(2_654_435_761)), sim.at(i as u64 / 1000));
    }
    let (clients, networks, bans) = s.tracked();
    // quick_cache rounds each shard's share up, so the bound holds to within a couple of percent
    assert!(clients <= 20_000 * 102 / 100, "{clients}");
    assert!(networks <= 5_000 * 102 / 100, "{networks}");
    assert_eq!(bans, 1);
    let used = s.clients.memory_used();
    let per_client = (used.entries + used.map) as f64 / clients as f64
        + std::mem::size_of::<Entry>() as f64
        + 16.0;
    println!("shield: {clients} addresses held after 2M distinct, about {per_client:.0} bytes each");
    assert!(per_client < 200.0);
    // a flood of new addresses cannot evict a ban
    assert!(!s.should_accept(banned, sim.at(2_000_000)));
    // nor can it grow the site table
    for i in 0..10_000u32 {
        let name = format!("host-{i}");
        s.check(&Request { site: &name, ..get(v4(i)) }, sim.at(2_000_000));
    }
    assert_eq!(s.sites.load().len(), 256);
}

#[test]
fn config_parses_validates_and_rejects_unknown_fields() {
    assert!(ShieldConfig::default().validate().is_ok());
    let cfg: ShieldConfig = serde_json::from_str(
        r#"{"allow": ["10.0.0.0/8"], "requests": {"per_ip": {"per_sec": 20, "burst": 100}}, "attack": {"floor": 50}}"#,
    )
    .unwrap();
    assert_eq!(cfg.requests.per_ip, Rate::new(20.0, 100.0));
    assert_eq!(cfg.requests.per_network, RequestConfig::default().per_network);
    assert_eq!(cfg.attack.floor, 50.0);
    assert_eq!(cfg.attack.multiple, 4.0);
    assert!(cfg.validate().is_ok());

    assert!(serde_json::from_str::<ShieldConfig>(r#"{"requests": {"per_ipp": {}}}"#).is_err());
    assert!(serde_json::from_str::<ShieldConfig>(r#"{"bogus": 1}"#).is_err());

    let bad = |f: fn(&mut ShieldConfig)| {
        let mut c = ShieldConfig::default();
        f(&mut c);
        c.validate().is_err()
    };
    assert!(bad(|c| c.allow = vec!["10.0.0.0/40".into()]));
    assert!(bad(|c| c.ipv4_prefix = 33));
    assert!(bad(|c| c.requests.per_ip.per_sec = 0.0));
    assert!(bad(|c| c.attack.multiple = 1.0));
    assert!(bad(|c| c.attack.exit_fraction = 1.0));
    assert!(bad(|c| c.attack.ceiling = 10.0));
    assert!(bad(|c| c.bans.max_secs = 1));
    assert!(bad(|c| c.heavy_hitters.slots = 0));
    assert!(bad(|c| c.capacity.clients = 0));
    assert!(Shield::new(
        ShieldConfig {
            ipv6_prefix: 8,
            ..ShieldConfig::default()
        },
        Instant::now()
    )
    .is_err());
}

#[test]
fn concurrent_decisions_are_exact_and_fast() {
    const THREADS: usize = 8;
    let per_thread: u64 = if cfg!(debug_assertions) { 100_000 } else { 1_000_000 };
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(1e6, 1e6);
    cfg.requests.per_network = Rate::new(1e6, 1e6);
    let s = Arc::new(sim.shield(cfg));
    let t0 = sim.t0;

    // throughput: a realistic mix over 65536 shared addresses, one hot site
    let started = Instant::now();
    let threads: Vec<_> = (0..THREADS)
        .map(|t| {
            let s = s.clone();
            std::thread::spawn(move || {
                let mut rng = Lcg(t as u64 + 1);
                let paths = ["/", "/login", "/search", "/static/app.js", "/api/items"];
                let began = Instant::now();
                let mut allowed = 0u64;
                for i in 0..per_thread {
                    let r = rng.next();
                    let req = Request {
                        ip: v4(0x5000_0000 + (r as u32 & 0xffff) * 37),
                        path: paths[(r >> 16) as usize % paths.len()],
                        ja4: Some(JA4S[(r >> 20) as usize % JA4S.len()]),
                        user_agent: Some(UAS[(r >> 24) as usize % UAS.len()]),
                        ..get(v4(0))
                    };
                    let now = t0 + Duration::from_micros(i);
                    allowed += s.check(&req, now).is_allow() as u64;
                }
                (allowed, began.elapsed())
            })
        })
        .collect();
    let results: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    let wall = started.elapsed();
    for (allowed, _) in &results {
        assert_eq!(*allowed, per_thread);
    }
    let per_thread_rate: f64 =
        results.iter().map(|(_, d)| per_thread as f64 / d.as_secs_f64()).sum::<f64>() / THREADS as f64;
    println!(
        "shield: {THREADS} threads x {per_thread} decisions in {wall:?}: {:.2} M decisions/s per thread, {:.0} ns each, {:.2} M/s total",
        per_thread_rate / 1e6,
        1e9 / per_thread_rate,
        (THREADS as u64 * per_thread) as f64 / wall.as_secs_f64() / 1e6
    );

    // exactness: every thread hammers one address, whose bucket holds 1000
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_ip = Rate::new(0.001, 1000.0);
    let s = Arc::new(sim.shield(cfg));
    let threads: Vec<_> = (0..THREADS)
        .map(|_| {
            let s = s.clone();
            std::thread::spawn(move || {
                let mut allowed = 0;
                for _ in 0..2000 {
                    allowed += s.check(&get(ip("192.0.2.1")), t0).is_allow() as usize;
                    let _guard = s.open_connection(ip("192.0.2.1"));
                }
                allowed
            })
        })
        .collect();
    let allowed: usize = threads.into_iter().map(|t| t.join().unwrap()).sum();
    assert_eq!(allowed, 1000);
    let st = s.client_status(ip("192.0.2.1"), t0);
    assert_eq!(st.open_connections, 0);
    // all refusals fell in one second: one strike, no ban
    assert_eq!(st.strikes, 1);
    assert!(st.banned_for.is_none());
}

fn miss(ip: IpAddr, has_query: bool, verified: bool) -> Miss<'static> {
    Miss { ip, site: "shop", path: "/assets/site.css", has_query, verified }
}

#[test]
fn one_address_missing_the_cache_is_throttled_then_banned() {
    let c = Sim::new();
    let s = c.shield(ShieldConfig::default());
    let a = v4(1);
    // the first visit's burst of misses is fine
    for _ in 0..100 {
        assert_eq!(s.check_miss(&miss(a, false, false), c.at(0)), Decision::Allow);
    }
    assert_eq!(reason(s.check_miss(&miss(a, false, false), c.at(0))), "cache-miss-rate");
    // kept up, it strikes out like any other rate
    let mut banned = false;
    for sec in 1..20u64 {
        for _ in 0..50 {
            banned |= reason(s.check_miss(&miss(a, false, false), c.at(sec * 1000))) == "banned";
        }
    }
    assert!(banned);
    // and the ban holds where every request is checked first
    assert_eq!(reason(s.check(&get(a), c.at(20_000))), "banned");
    // other addresses are not affected
    assert_eq!(s.check_miss(&miss(v4(2), false, false), c.at(20_000)), Decision::Allow);
}

#[test]
fn a_path_busted_from_many_addresses_is_guarded() {
    let c = Sim::new();
    let s = c.shield(ShieldConfig::default());
    // each address stays far under its own limit
    for n in 0..299 {
        assert_eq!(s.check_miss(&miss(v4(100 + n), true, false), c.at(1000)), Decision::Allow);
    }
    // together they cross the path's limit: unproven clients are challenged there
    assert_eq!(reason(s.check_miss(&miss(v4(999), true, false), c.at(1000))), "cache-busting");
    assert_eq!(reason(s.check_miss(&miss(v4(1000), false, false), c.at(2000))), "cache-busting");
    // proven ones are not, nor other paths
    assert_eq!(s.check_miss(&miss(v4(1001), true, true), c.at(2000)), Decision::Allow);
    let other = Miss { path: "/other.css", ..miss(v4(1002), true, false) };
    assert_eq!(s.check_miss(&other, c.at(2000)), Decision::Allow);
    // the guard lifts after its time
    assert_eq!(s.check_miss(&miss(v4(1003), false, false), c.at(200_000)), Decision::Allow);
}

#[test]
fn misses_without_a_query_do_not_put_a_path_under_guard() {
    let c = Sim::new();
    let s = c.shield(ShieldConfig::default());
    for n in 0..1000 {
        assert_eq!(s.check_miss(&miss(v4(5000 + n), false, false), c.at(1000)), Decision::Allow);
    }
}

#[test]
fn a_banned_network_still_has_its_limit_for_the_unproven() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.requests.per_network = Rate::new(50.0, 50.0);
    let s = sim.shield(cfg);
    s.ban(ip("198.51.100.1"), true, None, sim.at(0));
    // 200 addresses, two requests each: every one within its own limit
    let decisions: Vec<Decision> = (0..400).map(|n| s.check(&get(ip(&format!("198.51.100.{}", 1 + n % 200))), sim.at(1000))).collect();
    assert_eq!(count(&decisions, "net-banned"), 50, "challenge pages are answers too");
    assert_eq!(count(&decisions, "net-rate"), 350);
    // none of it was a strike: the people in it are not banned for the flood
    assert!(s.client_status(ip("198.51.100.7"), sim.at(1000)).banned_for.is_none());
    // and whoever has proven itself is not held to what the others used up
    assert!(s.check(&Request { verified: true, ..get(ip("198.51.100.250")) }, sim.at(1000)).is_allow());
}

#[test]
fn during_an_attack_the_proven_keep_their_ordinary_limits() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(3);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    steady(&s, &sim, 700, 10, 400, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    // an office behind one address, all of it through the challenge: 40 requests
    // a second for ten seconds is within 50 a second, and over a quarter of it
    let office = ip("192.0.2.10");
    for n in 0..400u64 {
        let d = s.check(&Request { verified: true, ..get(office) }, sim.at(711_000 + n * 25));
        assert!(d.is_allow(), "request {n}: {d:?}");
    }
    assert!(s.client_status(office, sim.at(721_000)).banned_for.is_none());
}

#[test]
fn one_address_over_its_limit_is_not_an_attack() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let mut rng = Lcg(5);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    // 2000 requests a second from one address, next to the usual traffic
    let loud = ip("203.0.113.9");
    for sec in 700..706u64 {
        for i in 0..2000u64 {
            s.check(&get(loud), sim.at(sec * 1000 + i / 2));
        }
        steady(&s, &sim, sec, 1, 20, &mut rng);
    }
    assert!(s.client_status(loud, sim.at(706_000)).banned_for.is_some());
    assert!(!s.under_attack(Some("example.com")), "{:?}", s.status(Some("example.com")));
}

#[test]
fn bans_made_here_are_shared_and_bans_from_elsewhere_are_not() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    assert!(s.take_shared_bans().is_empty(), "nothing is kept before the first take");
    let banned_at = strike_until_banned(&s, &sim, v4(1), 0);
    s.ban(v4(2), true, Some(Duration::from_secs(90)), sim.at(banned_at));
    let shared = s.take_shared_bans();
    assert_eq!(shared.len(), 2);
    assert_eq!(shared[0], SharedBan { addr: v4(1), network: false, secs: 60 });
    assert!(shared[1].network && shared[1].secs == 90);

    s.take_ban_changes();
    let remote = SharedBan { addr: v4(3), network: false, secs: 120 };
    assert!(s.impose_shared(remote, sim.at(banned_at), 7));
    assert_eq!(reason(s.check(&get(v4(3)), sim.at(banned_at + 1000))), "banned");
    assert!(s.take_shared_bans().is_empty(), "a peer's ban is not sent back out");
    assert_eq!(s.take_ban_changes(), [BanChange::Imposed { addr: v4(3), prefix: 32, secs: 120 }], "but the firewall applies it");

    let (total, listed) = s.bans(0, 100, sim.at(banned_at));
    assert_eq!(total, listed.len());
    let of = |addr| listed.iter().find(|b| b.addr == addr && !b.network).unwrap();
    assert_eq!(of(v4(3)).why, Why::Fleet(7));
    assert_eq!(of(v4(3)).left, Duration::from_secs(120));
    assert!(matches!(of(v4(1)).why, Why::Strikes(_) | Why::Manual));
    assert!(listed.windows(2).all(|w| w[0].left >= w[1].left), "longest left first");
    s.unban(v4(3), false);
    assert!(!s.bans(0, 100, sim.at(banned_at)).1.iter().any(|b| b.addr == v4(3)));
}

#[test]
fn bans_are_listed_a_page_at_a_time() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    // in no order, two of each length, and some that are over
    for n in 0..100u32 {
        s.ban(v4(n), false, Some(Duration::from_secs(u64::from(n * 37 % 50) + 1)), sim.at(0));
    }
    let now = sim.at(10_000);
    let (total, all) = s.bans(0, 1000, now);
    assert_eq!((total, all.len()), (80, 80));
    assert!(all.windows(2).all(|w| w[0].left >= w[1].left), "longest left first");
    let addresses = |bans: &[BanInfo]| bans.iter().map(|b| b.addr).collect::<Vec<_>>();
    let mut paged = Vec::new();
    for skip in (0..90).step_by(30) {
        let (total, page) = s.bans(skip, 30, now);
        assert_eq!(total, 80);
        paged.extend(addresses(&page));
    }
    assert_eq!(paged, addresses(&all), "each once, in the same order");
    assert_eq!(s.bans(0, 0, now), (80, vec![]), "only counted");
    assert_eq!(s.bans(usize::MAX, 30, now), (80, vec![]));
}

#[test]
fn a_shared_ban_is_bounded() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig { allow: vec!["10.0.0.0/8".into()], ..Default::default() });
    let ban = |addr: &str, secs| SharedBan { addr: ip(addr), network: false, secs };
    assert!(!s.impose_shared(ban("10.1.2.3", 60), sim.at(0), 7), "never the allow list");
    assert!(!s.impose_shared(ban("192.0.2.9", 0), sim.at(0), 7));
    assert!(s.impose_shared(ban("192.0.2.9", u32::MAX), sim.at(0), 7));
    let held = s.active_bans(sim.at(0));
    assert_eq!(held, [ban("192.0.2.9", 6 * 3600)], "no longer than the longest ban here");
    assert!(!s.impose_shared(ban("192.0.2.9", 60), sim.at(1000), 7), "a shorter ban does not shorten it");
    assert!(s.active_bans(sim.at(6 * 3600 * 1000)).is_empty());
}

#[test]
fn the_challenge_in_an_attack_and_the_cache_guard_can_be_turned_off() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.attack.challenge = false;
    cfg.cache_misses.enabled = false;
    let s = sim.shield(cfg);
    let mut rng = Lcg(5);
    steady(&s, &sim, 0, 700, 20, &mut rng);
    let during = steady(&s, &sim, 700, 10, 400, &mut rng);
    assert!(s.under_attack(Some("example.com")));
    assert!(!during.iter().any(|d| matches!(d, Decision::Challenge { .. })));
    for n in 0..1000 {
        assert_eq!(s.check_miss(&miss(v4(100 + n % 3), true, false), sim.at(711_000)), Decision::Allow);
    }
}

/// New connections from `addrs` different addresses, spread evenly over one second each.
fn connections(s: &Shield, sim: &Sim, from_s: u64, secs: u64, per_sec: u32, first: u32) {
    for sec in from_s..from_s + secs {
        for n in 0..per_sec {
            s.should_accept(v4(first + n), sim.at(sec * 1000 + u64::from(n) * 1000 / u64::from(per_sec)));
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
}

#[test]
fn a_handshake_flood_without_requests_is_an_attack_and_its_addresses_are_banned() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let first = 0x0a00_0000;
    connections(&s, &sim, 0, 700, 20, first);
    assert!(!s.connection_status().under_attack);
    // what a browser opening a connection ahead of time looks like: nothing
    let visitor = v4(first + 1);
    for n in 0..10 {
        assert!(s.empty_connection(visitor, sim.at(700_000 + n)).is_allow());
    }
    // 3000 addresses, one connection a second each, well within their own
    // limit, and not one request: nothing for the request side to see
    let bots = 0xc000_0000;
    connections(&s, &sim, 700, 10, 3000, bots);
    assert!(s.connection_status().under_attack);
    assert!(!s.under_attack(None));
    // each of them closes its connections empty, and is banned for it
    let bot = v4(bots + 7);
    let decisions: Vec<Decision> = (0..5).map(|n| s.empty_connection(bot, sim.at(710_000 + n * 1000))).collect();
    assert_eq!(decisions.last(), Some(&Decision::Drop { reason: Reason::Banned }), "{decisions:?}");
    assert!(!s.should_accept(bot, sim.at(715_000)));
    // the visitor, with a couple of its own, is not
    s.empty_connection(visitor, sim.at(715_000));
    assert!(s.should_accept(visitor, sim.at(715_000)));
    // the flood stops; so does the attack
    connections(&s, &sim, 710, 120, 20, first);
    assert!(!s.connection_status().under_attack);
    assert!(s.empty_connection(v4(first + 2), sim.at(831_000)).is_allow());
}

#[test]
fn in_a_connection_flood_nameless_handshakes_are_banned_within_the_second() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig { allow: vec!["10.9.0.0/16".into()], ..Default::default() });
    let first = 0x0a00_0000;
    connections(&s, &sim, 0, 700, 20, first);
    // in calm a burst is one strike
    let scanner = ip("192.0.2.1");
    for n in 0..50 {
        assert!(!matches!(s.nameless_handshake(scanner, sim.at(700_000 + n)), Decision::Drop { .. }));
    }
    assert_eq!(s.client_status(scanner, sim.at(700_050)).strikes, 1);

    connections(&s, &sim, 701, 10, 3000, 0xc000_0000);
    assert!(s.connection_status().under_attack);
    let (bot, monitor, ours) = (ip("192.0.2.2"), ip("192.0.2.3"), ip("10.9.0.1"));
    let banned_at = (1..50).find(|n| s.nameless_handshake(bot, sim.at(711_000 + n)) == Decision::Drop { reason: Reason::Banned });
    assert_eq!(banned_at, Some(6), "thirty of patience, six for each");
    // a monitor that asks for the bare address twice a minute goes on doing so
    for n in 0..20 {
        assert!(!matches!(s.nameless_handshake(monitor, sim.at(711_000 + n * 30_000)), Decision::Drop { .. }));
    }
    for n in 0..50 {
        assert!(s.nameless_handshake(ours, sim.at(711_000 + n)).is_allow());
    }
}

#[test]
fn a_flood_on_one_sites_path_leaves_the_same_path_of_others_alone() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.attack.challenge = false;
    let s = sim.shield(cfg);
    let on = |site, path, n: u32| Request { site, path, ja4: None, user_agent: None, page: false, ..get(v4(n)) };
    for sec in 0..706u64 {
        let (rate, paths) = if sec < 700 { (20, 20) } else { (3000, 1) };
        for n in 0..rate {
            let path = ["/", "/a", "/b", "/c", "/d", "/e", "/f", "/g", "/h", "/i"][(n % paths) as usize % 10];
            s.check(&on("shop.test", path, 0x0a00_0000 + n * 256), sim.at(sec * 1000 + u64::from(n) * 1000 / u64::from(rate)));
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
    assert!(s.under_attack(None), "all sites together are");
    let flagged: Vec<_> = s.heavy_hitters(None).into_iter().filter(|h| h.dimension == Dimension::Path && h.throttled).map(|h| h.value).collect();
    assert_eq!(flagged, ["shop.test/"]);
    let refused = |site, first: u32| (0..200).filter(|n| !s.check(&on(site, "/", first + n * 256), sim.at(706_100)).is_allow()).count();
    assert!(refused("shop.test", 0xc000_0000) > 100);
    assert_eq!(refused("dash.test", 0xc100_0000), 0);
}

#[test]
fn what_a_rule_lets_past_is_not_limited_banned_or_counted() {
    let sim = Sim::new();
    let s = sim.shield(ShieldConfig::default());
    let friend = ip("192.0.2.1");
    let excepted = Request { excepted: true, page: false, ..get(friend) };
    s.ban(friend, false, None, sim.at(0));
    for sec in 0..700u64 {
        for n in 0..500 {
            assert!(s.check(&excepted, sim.at(sec * 1000 + n * 2)).is_allow(), "far over the limits, and banned");
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
    assert!(!s.under_attack(Some("example.com")) && !s.under_attack(None), "it is not load");
    // the flood that others make does not touch it
    for sec in 700..706u64 {
        for n in 0..3000u32 {
            s.check(&get(v4(0x0a00_0000 + n * 256)), sim.at(sec * 1000 + u64::from(n) / 3));
        }
        s.tick(sim.at((sec + 1) * 1000));
    }
    assert!(s.under_attack(Some("example.com")));
    assert!(s.check(&excepted, sim.at(706_100)).is_allow());
    assert!(!s.check(&get(v4(0xc000_0000)), sim.at(706_100)).is_allow());
    // whoever copies what the rule asks for still has a limit, and is not banned for it
    let copies = Request { excepted: true, ..get(ip("192.0.2.9")) };
    let through = (0..20_000).filter(|_| s.check(&copies, sim.at(706_200)).is_allow()).count();
    assert_eq!(through, 5000);
    assert!(s.client_status(copies.ip, sim.at(706_200)).banned_for.is_none());
}

#[test]
fn a_banned_network_keeps_its_connection_limit() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.connections.per_network = Rate::new(50.0, 50.0);
    let s = sim.shield(cfg);
    s.ban(ip("198.51.100.1"), true, None, sim.at(0));
    // 200 addresses, one connection each
    let accepted = (0..200).filter(|n| s.should_accept(ip(&format!("198.51.100.{}", 2 + n)), sim.at(1000))).count();
    assert_eq!(accepted, 50);
    // and nobody in it was struck for the others
    assert!(s.client_status(ip("198.51.100.7"), sim.at(1000)).banned_for.is_none());
}

#[test]
fn live_bans_outlast_expired_ones_in_a_full_table() {
    let sim = Sim::new();
    let mut cfg = ShieldConfig::default();
    cfg.capacity.bans = 1000;
    let s = sim.shield(cfg);
    // a first wave, banned for a minute and knocking all that time
    let first: Vec<IpAddr> = (0..900).map(|n| v4(0x0a00_0000 + n)).collect();
    for a in &first {
        s.ban(*a, false, Some(Duration::from_secs(60)), sim.at(0));
    }
    for t in 0..10 {
        for a in &first {
            s.should_accept(*a, sim.at(t * 1000));
        }
    }
    // its bans run out, and stay on record; a second wave comes
    let second: Vec<IpAddr> = (0..900).map(|n| v4(0xc000_0000 + n)).collect();
    for a in &second {
        s.ban(*a, false, Some(Duration::from_secs(3600)), sim.at(61_000));
    }
    // all but what quick_cache's shards, each with its share of the room and
    // seeded at random, round off: 857 to 891 kept over 60 runs (kept for the
    // record, the first wave's took one in five of them)
    let held = second.iter().filter(|a| !s.should_accept(**a, sim.at(62_000))).count();
    assert!(held >= 820, "{held} of 900 bans in force kept");
}
