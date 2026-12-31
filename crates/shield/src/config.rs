//! Shield configuration. Every default is sized for a medium site (tens to a few hundred
//! requests per second on a normal day) behind one proxy instance; busy sites raise the
//! absolute numbers (`floor`, `ceiling`, the network limits), not the ratios.

use crate::net::AllowList;
use serde::Deserialize;

/// A token bucket: `burst` requests may arrive at once, refilled at `per_sec`.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Rate {
    /// Sustained rate, per second.
    pub per_sec: f64,
    /// Bucket size: what a client that was quiet may send at once.
    pub burst: f64,
}

impl Rate {
    pub const fn new(per_sec: f64, burst: f64) -> Self {
        Self { per_sec, burst }
    }

    fn validate(&self, name: &str) -> Result<(), String> {
        // tokens are packed in 31 bits of thousandths
        if !(self.per_sec > 0.0 && self.per_sec <= 1e6) {
            return Err(format!("{name}.per_sec must be in (0, 1000000]"));
        }
        if !(self.burst >= 1.0 && self.burst <= 1e6) {
            return Err(format!("{name}.burst must be in [1, 1000000]"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ShieldConfig {
    /// Networks that are never limited, banned, challenged or counted: health checks,
    /// own monitoring, the load balancer in front. CIDR (`10.0.0.0/8`) or single address.
    pub allow: Vec<String>,
    /// IPv4 prefix length that makes up one "network". /24 is the smallest block routed
    /// on the internet, so one owner, while CGNAT pools rarely span more than a few.
    pub ipv4_prefix: u8,
    /// IPv6 prefix length of one "network". /48 is the usual allocation to one site;
    /// a single host can rotate through a whole /64 at will, so anything longer is useless.
    pub ipv6_prefix: u8,
    /// Open connections, and new ones per address, per network and in all.
    pub connections: ConnectionConfig,
    /// TLS handshakes, per address and per tool fingerprint.
    pub handshakes: HandshakeConfig,
    /// Requests per address and per network.
    pub requests: RequestConfig,
    /// How refusals add up to a ban, and how long it lasts.
    pub bans: BanConfig,
    /// When a site is under attack, and what changes then.
    pub attack: AttackConfig,
    /// During an attack, what carries most of it is throttled.
    pub heavy_hitters: HeavyHitterConfig,
    /// Requests made to miss the cache.
    pub cache_misses: CacheMissConfig,
    /// How many addresses, networks and bans are kept in memory at most.
    pub capacity: CapacityConfig,
}

/// Cache busting: making requests the cache cannot answer (`?x=<random>` on a
/// cached file) so that every one goes to the origin. Only requests that should
/// have been answered from the cache and were not are counted here.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CacheMissConfig {
    /// Off: misses are not watched.
    pub enabled: bool,
    /// Such misses per address. A first visit to a site misses on every file
    /// once (the burst); a person never keeps missing at this rate.
    pub per_ip: Rate,
    /// Misses with a query string on one path, within `window_secs`, from all
    /// addresses together, that put the path under guard: many addresses each
    /// staying under their own limit.
    pub path_misses: u32,
    /// Seconds over which `path_misses` are counted.
    pub window_secs: u32,
    /// How long a path stays under guard, during which a miss on it from a
    /// client that has not proven itself gets the challenge.
    pub guard_secs: u32,
}

impl Default for CacheMissConfig {
    fn default() -> Self {
        Self { enabled: true, per_ip: Rate::new(10.0, 100.0), path_misses: 300, window_secs: 10, guard_secs: 120 }
    }
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            allow: Vec::new(),
            ipv4_prefix: 24,
            ipv6_prefix: 48,
            connections: ConnectionConfig::default(),
            handshakes: HandshakeConfig::default(),
            requests: RequestConfig::default(),
            bans: BanConfig::default(),
            attack: AttackConfig::default(),
            heavy_hitters: HeavyHitterConfig::default(),
            cache_misses: CacheMissConfig::default(),
            capacity: CapacityConfig::default(),
        }
    }
}

/// New connections, checked at accept time, before TLS is spent on them.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectionConfig {
    /// New connections per address. Browsers open one HTTP/2 or about six HTTP/1.1
    /// connections per host and reuse them, so 20/s with a burst of 60 only stops
    /// reconnect loops and handshake floods.
    pub per_ip: Rate,
    /// New connections per network. Ten times the per-address limit: an office or
    /// CGNAT pool shares one network.
    pub per_network: Rate,
    /// Optional cap on all accepts, to keep TLS handshakes within what the CPU can do.
    /// Off by default: the right number depends on the machine.
    pub global: Option<Rate>,
    /// Connections one address may hold open at the same time (0 = no limit). Bounds
    /// slowloris, which holds many connections and sends almost nothing on each.
    /// Generous because a NAT gateway carries many users.
    pub max_open_per_ip: u32,
    /// The same for one network (0 = no limit): what a botnet in one block can
    /// hold together. A carrier's shared range carries thousands of people, each
    /// with a connection or a few.
    pub max_open_per_network: u32,
    /// Connections held open by everyone together (0 = no limit): what the
    /// machine has memory and file descriptors for. As this fills up, idle
    /// connections are kept for a shorter time, so that holding them costs the
    /// holder a steady stream of new ones. Left out, it is what half of the
    /// machine's memory holds at 64 KB each, at most 100,000.
    pub max_open: u32,
}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            per_ip: Rate::new(20.0, 60.0),
            per_network: Rate::new(200.0, 600.0),
            global: None,
            max_open_per_ip: 256,
            max_open_per_network: 8192,
            max_open: open_for(memory()),
        }
    }
}

const MAX_OPEN: u64 = 100_000;

/// An idle HTTP connection was measured at 41 KB; one with TLS holds more.
const CONNECTION_BYTES: u64 = 64 * 1024;

fn open_for(memory: Option<u64>) -> u32 {
    memory.map_or(MAX_OPEN, |bytes| (bytes / 2 / CONNECTION_BYTES).clamp(1000, MAX_OPEN)) as u32
}

/// Bytes this process may use: the machine's, or its container's if that is less.
fn memory() -> Option<u64> {
    let read = |path| std::fs::read_to_string(path).ok();
    let machine = read("/proc/meminfo").and_then(|text| {
        let kb: u64 = text.lines().find_map(|line| line.strip_prefix("MemTotal:"))?.split_whitespace().next()?.parse().ok()?;
        Some(kb * 1024)
    });
    let container = read("/sys/fs/cgroup/memory.max").and_then(|text| text.trim().parse().ok());
    machine.into_iter().chain(container).min()
}

/// TLS handshakes, judged when the ClientHello arrives: before the key exchange,
/// which is most of what a new connection costs. Stacks people's browsers use are
/// never judged here; neither are clients on the allow list (unknown at this point,
/// so they count like anyone else).
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HandshakeConfig {
    /// Handshakes per second of one fingerprint known not to be a browser (a
    /// library, a tool, a bot), from all addresses together: a botnet sharing one
    /// TLS stack opens connections far faster than honest programs, which keep
    /// theirs open. `null` turns it off. A quarter of it during an attack.
    pub per_tool_fingerprint: Option<Rate>,
}

impl Default for HandshakeConfig {
    fn default() -> Self {
        Self { per_tool_fingerprint: Some(Rate::new(1000.0, 5000.0)) }
    }
}

/// Requests, checked once per request before anything else runs.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RequestConfig {
    /// Requests per address. A page load fetches up to a few hundred assets at once
    /// (the burst); nobody browses at 50 pages' worth of requests per second for long.
    pub per_ip: Rate,
    /// Requests per network: ten times one address, for offices and CGNAT.
    pub per_network: Rate,
    /// Tokens a request with a method other than GET, HEAD or OPTIONS costs. Writes
    /// usually cost the backend more, and floods of POSTs to search or login forms are
    /// the cheapest way to hurt it.
    pub unsafe_method_cost: u32,
    /// Requests per address that a rule lets past the shield. All that is left to hold
    /// back someone who copies what the rule asks for; going over it is never a strike.
    pub excepted_per_ip: Rate,
}

impl Default for RequestConfig {
    fn default() -> Self {
        Self {
            per_ip: Rate::new(50.0, 250.0),
            per_network: Rate::new(500.0, 2500.0),
            unsafe_method_cost: 2,
            excepted_per_ip: Rate::new(1000.0, 5000.0),
        }
    }
}

/// Strikes and bans. A strike is one second in which an address (or network) was
/// refused for going over its rate; counting seconds rather than refused requests
/// means a single burst never bans anyone, only sustained abuse does.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct BanConfig {
    /// Strikes within `strike_window_secs` that ban the address. 5 seconds of sustained
    /// excess within a minute is not a browser.
    pub strikes: u32,
    /// Seconds within which `strikes` must come.
    pub strike_window_secs: u32,
    /// First ban length; every repeat offence within `memory_secs` doubles it.
    pub base_secs: u64,
    /// Longest ban. Addresses get reassigned, so permanent bans hurt the next owner.
    pub max_secs: u64,
    /// How long a past ban still counts as a previous offence.
    pub memory_secs: u64,
    /// Ban whole networks that collect strikes on the network limit. Network limits
    /// are ten times the per-address ones, so only an attack reaches them.
    pub ban_networks: bool,
}

impl Default for BanConfig {
    fn default() -> Self {
        Self {
            strikes: 5,
            strike_window_secs: 60,
            base_secs: 60,
            max_secs: 6 * 3600,
            memory_secs: 24 * 3600,
            ban_networks: true,
        }
    }
}

/// Attack detection: a site (and the proxy as a whole) is under attack when its
/// current rate is far above what it normally sees and above an absolute floor, or
/// above an absolute ceiling regardless of history.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AttackConfig {
    /// Time constant of the baseline (an exponentially weighted average). Ten minutes
    /// follows the daily curve but not a surge; it is frozen during an attack.
    pub baseline_secs: f64,
    /// Time constant of the current rate. A few seconds smooths out single bursts.
    pub fast_secs: f64,
    /// Current rate must exceed this multiple of the baseline.
    pub multiple: f64,
    /// ...and this many requests per second, so a quiet site does not go "under attack"
    /// because twenty people opened it at once.
    pub floor: f64,
    /// Above this rate a site is under attack whatever its history (0 = off). Raise it
    /// for a site that really serves this much.
    pub ceiling: f64,
    /// `floor` and `ceiling` for all sites together.
    pub global_floor: f64,
    /// `ceiling` for all sites together.
    pub global_ceiling: f64,
    /// `floor` for new connections per second, all sites together: a flood
    /// of connections or TLS handshakes that carry few requests, or none.
    pub connection_floor: f64,
    /// `ceiling` for new connections per second.
    pub connection_ceiling: f64,
    /// The rate must stay above the threshold this long before the attack is declared.
    pub trigger_secs: f64,
    /// Hysteresis: the attack ends only below this fraction of the threshold it started at.
    pub exit_fraction: f64,
    /// ...and only after staying there this long.
    pub calm_secs: f64,
    /// An attack lasts at least this long, so pulsing floods do not flap the state.
    pub min_duration_secs: f64,
    /// After start-up the baseline is taken from the current rate for this long and only
    /// `ceiling` can declare an attack: a restart must not mistake normal load for one.
    /// An attack in that time is not learned from; the rest of it follows afterwards.
    pub warmup_secs: f64,
    /// During an attack, per-address and per-network limits are divided by this.
    pub tighten_factor: f64,
    /// Refusals (challenges, throttles) an address may be given during an
    /// attack without proving itself. Past that, it is banned.
    pub patience: Rate,
    /// What one refusal costs of that patience when the request carries what
    /// the flood is throttled by (its JA4, User-Agent, path) and is not a page
    /// the challenge could be shown on: a program that cannot answer it. With
    /// the default patience, such a client is banned at its fifth refusal
    /// instead of its thirtieth.
    pub flagged_cost: f64,
    /// During an attack, visitors that have not proven themselves are given
    /// the challenge. Off: only the tightened limits and the throttling of
    /// what carries the surge.
    pub challenge: bool,
}

impl Default for AttackConfig {
    fn default() -> Self {
        Self {
            baseline_secs: 600.0,
            fast_secs: 5.0,
            multiple: 4.0,
            floor: 100.0,
            ceiling: 5000.0,
            global_floor: 500.0,
            global_ceiling: 20000.0,
            connection_floor: 300.0,
            connection_ceiling: 5000.0,
            trigger_secs: 3.0,
            exit_fraction: 0.7,
            calm_secs: 30.0,
            min_duration_secs: 60.0,
            warmup_secs: 60.0,
            tighten_factor: 4.0,
            patience: Rate::new(0.5, 30.0),
            flagged_cost: 6.0,
            challenge: true,
        }
    }
}

/// Heavy hitters: during an attack, the values (address, network, JA4, User-Agent, path)
/// that account for the surge get throttled. Outside an attack nothing is throttled here.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HeavyHitterConfig {
    /// Throttle what carries an attack. Off: attack mode only challenges.
    pub enabled: bool,
    /// Length of one counting window.
    pub window_secs: f64,
    /// One request in this many is counted while calm: enough to learn what normal
    /// traffic looks like, at almost no cost.
    pub calm_sample: u32,
    /// One request in this many is counted when the rate is near the threshold or above.
    pub attack_sample: u32,
    /// Values tracked per dimension and per thread stripe (Space-Saving counters).
    /// A value with more than 1/slots of the traffic is always found.
    pub slots: usize,
    /// A value is never throttled below this many requests per second.
    pub min_rate: f64,
    /// A value is throttled when its increase over normal is at least this share of the
    /// whole surge...
    pub surge_share: f64,
    /// ...and its share of traffic is at least this many times its normal share. A flash
    /// crowd raises every value in proportion and is not throttled; a botnet sharing one
    /// fingerprint raises that one alone.
    pub min_lift: f64,
    /// A throttled value is still let through at this multiple of its normal rate (at
    /// least `min_rate`), so its legitimate users are slowed, not cut off.
    pub headroom: f64,
}

impl Default for HeavyHitterConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            window_secs: 5.0,
            calm_sample: 16,
            attack_sample: 4,
            slots: 32,
            min_rate: 20.0,
            surge_share: 0.3,
            min_lift: 2.0,
            headroom: 2.0,
        }
    }
}

/// Memory bounds. Past these, the least useful entries are evicted.
#[derive(Debug, Clone, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CapacityConfig {
    /// Addresses tracked (about 100 bytes each). Evicting one only forgets its buckets
    /// and strikes, never a ban.
    pub clients: usize,
    /// Networks tracked.
    pub networks: usize,
    /// Bans, kept apart so a flood of new addresses cannot evict them.
    pub bans: usize,
    /// Sites tracked for attack detection; requests for further site names only count
    /// globally. Pass the configured site name, not the raw Host header. The
    /// proxy raises it to twice its sites and more, so every site has its own.
    pub sites: usize,
    /// Paths tracked for cache busting.
    pub paths: usize,
    /// TLS fingerprints tracked for handshake rates.
    pub fingerprints: usize,
}

impl Default for CapacityConfig {
    fn default() -> Self {
        Self {
            clients: 500_000,
            networks: 100_000,
            bans: 100_000,
            sites: 256,
            paths: 100_000,
            fingerprints: 10_000,
        }
    }
}

impl ShieldConfig {
    /// How addresses are grouped into networks.
    pub fn prefixes(&self) -> crate::Prefixes {
        crate::Prefixes { v4: self.ipv4_prefix, v6: self.ipv6_prefix }
    }

    pub fn validate(&self) -> Result<(), String> {
        self.cache_misses.per_ip.validate("cache_misses.per_ip")?;
        if self.cache_misses.path_misses == 0 || self.cache_misses.window_secs == 0 {
            return Err("cache_misses.path_misses and window_secs must be at least 1".into());
        }
        AllowList::parse(&self.allow)?;
        if !(8..=32).contains(&self.ipv4_prefix) {
            return Err("ipv4_prefix must be within 8..=32".into());
        }
        if !(16..=128).contains(&self.ipv6_prefix) {
            return Err("ipv6_prefix must be within 16..=128".into());
        }
        let c = &self.connections;
        c.per_ip.validate("connections.per_ip")?;
        c.per_network.validate("connections.per_network")?;
        if let Some(g) = &c.global {
            g.validate("connections.global")?;
        }
        if let Some(rate) = &self.handshakes.per_tool_fingerprint {
            rate.validate("handshakes.per_tool_fingerprint")?;
        }
        let r = &self.requests;
        r.per_ip.validate("requests.per_ip")?;
        r.per_network.validate("requests.per_network")?;
        r.excepted_per_ip.validate("requests.excepted_per_ip")?;
        if r.unsafe_method_cost == 0 || r.unsafe_method_cost > 1000 {
            return Err("requests.unsafe_method_cost must be within 1..=1000".into());
        }
        let b = &self.bans;
        if b.strikes == 0 || b.strikes > 0xffff {
            return Err("bans.strikes must be within 1..=65535".into());
        }
        if b.strike_window_secs == 0 {
            return Err("bans.strike_window_secs must be positive".into());
        }
        if b.base_secs == 0 || b.max_secs < b.base_secs {
            return Err("bans: base_secs must be positive and max_secs at least base_secs".into());
        }
        let a = &self.attack;
        a.patience.validate("attack.patience")?;
        if !(a.flagged_cost >= 1.0 && a.flagged_cost <= a.patience.burst) {
            return Err("attack.flagged_cost must be within 1..=attack.patience.burst".into());
        }
        let positive = [
            ("baseline_secs", a.baseline_secs),
            ("fast_secs", a.fast_secs),
            ("floor", a.floor),
            ("global_floor", a.global_floor),
            ("connection_floor", a.connection_floor),
        ];
        for (name, v) in positive {
            if !(v > 0.0 && v.is_finite()) {
                return Err(format!("attack.{name} must be positive"));
            }
        }
        let non_negative = [
            ("ceiling", a.ceiling),
            ("global_ceiling", a.global_ceiling),
            ("connection_ceiling", a.connection_ceiling),
            ("trigger_secs", a.trigger_secs),
            ("calm_secs", a.calm_secs),
            ("min_duration_secs", a.min_duration_secs),
            ("warmup_secs", a.warmup_secs),
        ];
        for (name, v) in non_negative {
            if !(v >= 0.0 && v.is_finite()) {
                return Err(format!("attack.{name} must be zero or positive"));
            }
        }
        if a.fast_secs >= a.baseline_secs {
            return Err("attack.fast_secs must be shorter than attack.baseline_secs".into());
        }
        if a.multiple.is_nan() || a.multiple <= 1.0 {
            return Err("attack.multiple must be above 1".into());
        }
        if (a.ceiling > 0.0 && a.ceiling < a.floor) || (a.global_ceiling > 0.0 && a.global_ceiling < a.global_floor)
            || (a.connection_ceiling > 0.0 && a.connection_ceiling < a.connection_floor)
        {
            return Err("attack: a ceiling must not be below its floor".into());
        }
        if !(a.exit_fraction > 0.0 && a.exit_fraction < 1.0) {
            return Err("attack.exit_fraction must be between 0 and 1".into());
        }
        if !(a.tighten_factor >= 1.0 && a.tighten_factor <= 1000.0) {
            return Err("attack.tighten_factor must be within 1..=1000".into());
        }
        let h = &self.heavy_hitters;
        if !(h.window_secs >= 1.0 && h.window_secs.is_finite()) {
            return Err("heavy_hitters.window_secs must be at least 1".into());
        }
        if h.calm_sample == 0 || h.attack_sample == 0 {
            return Err("heavy_hitters: calm_sample and attack_sample must be at least 1".into());
        }
        if !(4..=1024).contains(&h.slots) {
            return Err("heavy_hitters.slots must be within 4..=1024".into());
        }
        if h.min_rate.is_nan() || h.min_rate <= 0.0 {
            return Err("heavy_hitters.min_rate must be positive".into());
        }
        if !(h.surge_share > 0.0 && h.surge_share <= 1.0) {
            return Err("heavy_hitters.surge_share must be in (0, 1]".into());
        }
        if h.min_lift.is_nan() || h.min_lift < 1.0 || h.headroom.is_nan() || h.headroom < 1.0 {
            return Err("heavy_hitters: min_lift and headroom must be at least 1".into());
        }
        let cap = &self.capacity;
        if cap.clients == 0 || cap.networks == 0 || cap.bans == 0 || cap.sites == 0 {
            return Err("capacity: every bound must be positive".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::open_for;

    #[test]
    fn open_connections_fit_the_memory() {
        const GB: u64 = 1 << 30;
        assert_eq!(open_for(Some(4 * GB)), 32_768);
        assert_eq!(open_for(Some(32 * GB)), 100_000);
        assert_eq!(open_for(Some(GB / 64)), 1000);
        assert_eq!(open_for(None), 100_000);
    }
}
