//! Picks the backend for each request: round-robin, random or by client IP,
//! all weight-aware and skipping backends that fail health checks.

use crate::config::{LoadBalancing, UpstreamConfig};
use pingora::lb::discovery::Static;
use async_trait::async_trait;
use pingora::connectors::TransportConnector;
use pingora::lb::health_check::HealthCheck;
use pingora::upstreams::peer::BasicPeer;
use std::sync::OnceLock;
use pingora::lb::selection::{BackendIter, BackendSelection, Consistent, Random, RoundRobin};
use pingora::lb::{Backend, Backends, LoadBalancer};
use std::collections::BTreeSet;
use std::net::{IpAddr, ToSocketAddrs};
use futures_util::FutureExt;
use std::sync::Arc;

/// Above this a weight stops being a ratio and starts being a typo.
const MAX_WEIGHT: usize = 1000;

pub enum Balancer {
    RoundRobin(Arc<LoadBalancer<RoundRobin>>),
    Random(Arc<LoadBalancer<Random>>),
    /// Consistent hashing: a client keeps its backend, and adding or removing a
    /// backend only moves the clients that were on it.
    IpHash(Arc<LoadBalancer<Consistent>>),
}

impl Balancer {
    /// The balancer of a site's origins, which `check` keeps health-checked.
    pub fn new(method: LoadBalancing, upstreams: &[UpstreamConfig], check: Probe) -> Result<Arc<Self>, String> {
        let backends = resolve(upstreams)?;
        Ok(Arc::new(match method {
            LoadBalancing::RoundRobin => Self::RoundRobin(with_check(backends, check)),
            LoadBalancing::Random => Self::Random(with_check(backends, check)),
            LoadBalancing::IpHash => Self::IpHash(with_check(backends, check)),
        }))
    }

    /// Checks every origin once.
    pub async fn check(&self) {
        match self {
            Self::RoundRobin(lb) => lb.backends().run_health_check(true).await,
            Self::Random(lb) => lb.backends().run_health_check(true).await,
            Self::IpHash(lb) => lb.backends().run_health_check(true).await,
        }
    }

    /// A healthy backend if there is one, else any backend. Health checks fail
    /// under the very floods the proxy is there to absorb (a backlog of
    /// connections, a slow answer, no local port to connect from); with none
    /// healthy, trying one anyway beats refusing every request with a 502, and
    /// a backend that is really down still fails on its own.
    pub fn select(&self, client_ip: Option<IpAddr>) -> Option<Backend> {
        match self {
            Self::RoundRobin(lb) => pick(lb, b""),
            Self::Random(lb) => pick(lb, b""),
            Self::IpHash(lb) => match client_ip.map(|ip| ip.to_canonical()) {
                Some(IpAddr::V4(ip)) => pick(lb, &ip.octets()),
                Some(IpAddr::V6(ip)) => pick(lb, &ip.octets()),
                None => pick(lb, b""),
            },
        }
    }
}

impl Balancer {
    /// Each backend, its weight, and whether its health check passes.
    pub fn health(&self) -> Vec<(String, usize, bool)> {
        fn of<S: BackendSelection + 'static>(lb: &LoadBalancer<S>) -> Vec<(String, usize, bool)>
        where
            S::Iter: BackendIter,
        {
            let backends = lb.backends();
            backends.get_backend().iter().map(|b| (b.addr.to_string(), b.weight, backends.ready(b))).collect()
        }
        match self {
            Self::RoundRobin(lb) => of(lb),
            Self::Random(lb) => of(lb),
            Self::IpHash(lb) => of(lb),
        }
    }
}

fn pick<S>(lb: &LoadBalancer<S>, key: &[u8]) -> Option<Backend>
where
    S: BackendSelection + 'static,
    S::Iter: BackendIter,
{
    // how many candidates to try before giving up on finding a healthy one
    const TRIES: usize = 256;
    // one pass, so a fall-back pick still follows the weights
    let first = std::cell::OnceCell::new();
    lb.select_with(key, TRIES, |backend, healthy| {
        first.get_or_init(|| backend.clone());
        healthy
    })
    .or_else(|| first.into_inner())
}

/// Turns the configured upstreams into backends, resolving host names once at startup.
fn resolve(upstreams: &[UpstreamConfig]) -> Result<BTreeSet<Backend>, String> {
    let mut backends = BTreeSet::new();
    for upstream in upstreams {
        let (addr, weight) = (upstream.addr(), upstream.weight());
        if weight > MAX_WEIGHT {
            return Err(format!("upstream {addr}: weight {weight} is above the maximum of {MAX_WEIGHT}"));
        }
        let resolved = addr.to_socket_addrs().map_err(|e| format!("upstream {addr}: {e}"))?;
        for socket in resolved {
            let backend = Backend::new_with_weight(&socket.to_string(), weight)
                .map_err(|e| format!("upstream {addr}: {e}"))?;
            backends.insert(backend);
        }
    }
    if backends.iter().all(|b| b.weight == 0) {
        return Err("no upstream with a weight above 0".into());
    }
    Ok(backends)
}

fn build<S>(backends: BTreeSet<Backend>) -> LoadBalancer<S>
where
    S: BackendSelection + 'static,
    S::Iter: BackendIter,
{
    let lb = LoadBalancer::from_backends(Backends::new(Static::new(backends)));
    // A static list has nothing to wait for; this only moves it into the selector
    lb.update().now_or_never().expect("a static list does not wait").expect("static discovery cannot fail");
    lb
}

fn with_check<S>(backends: BTreeSet<Backend>, check: Probe) -> Arc<LoadBalancer<S>>
where
    S: BackendSelection + Send + Sync + 'static,
    S::Iter: BackendIter,
{
    let mut lb = build::<S>(backends);
    lb.set_health_check(Box::new(check));
    Arc::new(lb)
}

/// Whether an origin takes a TCP connection, and a TLS one when `peer` has a
/// name to ask for: the check Pingora's `TcpHealthCheck` makes, but through
/// one connector for every site, where each of those holds a TLS context of
/// its own (most of a megabyte).
pub struct Probe {
    pub peer: BasicPeer,
}

fn connector() -> &'static TransportConnector {
    static SHARED: OnceLock<TransportConnector> = OnceLock::new();
    SHARED.get_or_init(|| TransportConnector::new(None))
}

#[async_trait]
impl HealthCheck for Probe {
    fn health_threshold(&self, _success: bool) -> usize {
        1
    }

    async fn check(&self, target: &Backend) -> pingora::Result<()> {
        let mut peer = self.peer.clone();
        peer._address = target.addr.clone();
        connector().get_stream(&peer).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn upstreams(yaml: &str) -> Vec<UpstreamConfig> {
        serde_yaml::from_str(yaml).unwrap()
    }

    const THREE_TO_ONE: &str = r#"[{ addr: "127.0.0.1:1001", weight: 3 }, "127.0.0.1:1002"]"#;

    /// Share of requests each backend port received.
    fn spread(mut pick: impl FnMut(u32) -> Option<Backend>, requests: u32) -> HashMap<u16, u32> {
        let mut counts = HashMap::new();
        for i in 0..requests {
            let port = pick(i).unwrap().addr.as_inet().unwrap().port();
            *counts.entry(port).or_default() += 1;
        }
        counts
    }

    #[test]
    fn config_forms() {
        let ups = upstreams(r#"["10.0.0.1:80", { addr: "10.0.0.2:80", weight: 5 }, { addr: "10.0.0.3:80" }]"#);
        let got: Vec<_> = ups.iter().map(|u| (u.addr(), u.weight())).collect();
        assert_eq!(got, [("10.0.0.1:80", 1), ("10.0.0.2:80", 5), ("10.0.0.3:80", 1)]);
        assert!(serde_yaml::from_str::<Vec<UpstreamConfig>>(r#"[{ addr: "10.0.0.1:80", wieght: 2 }]"#).is_err());

        assert!(resolve(&upstreams(r#"[{ addr: "10.0.0.1:80", weight: 5000 }]"#)).is_err());
        assert!(resolve(&upstreams(r#"[{ addr: "10.0.0.1:80", weight: 0 }]"#)).is_err());
        assert!(resolve(&upstreams(r#"["no-port"]"#)).is_err());
    }

    #[test]
    fn round_robin_follows_weights_exactly() {
        let lb = build::<RoundRobin>(resolve(&upstreams(THREE_TO_ONE)).unwrap());
        let counts = spread(|_| lb.select(b"", 8), 4000);
        assert_eq!((counts[&1001], counts[&1002]), (3000, 1000));
    }

    #[test]
    fn random_follows_weights_roughly() {
        let lb = build::<Random>(resolve(&upstreams(THREE_TO_ONE)).unwrap());
        let counts = spread(|_| lb.select(b"", 8), 20_000);
        assert!((14_000..16_000).contains(&counts[&1001]), "{counts:?}");
    }

    #[test]
    fn weight_zero_gets_no_traffic() {
        let ups = upstreams(r#"[{ addr: "127.0.0.1:1001", weight: 0 }, "127.0.0.1:1002"]"#);
        for counts in [
            spread(|_| build::<RoundRobin>(resolve(&ups).unwrap()).select(b"", 8), 50),
            spread(|_| build::<Random>(resolve(&ups).unwrap()).select(b"", 8), 50),
        ] {
            assert_eq!(counts.get(&1001), None);
        }
    }

    #[test]
    fn ip_hash_is_sticky_and_spreads() {
        let balancer = Balancer::IpHash(Arc::new(build(resolve(&upstreams(THREE_TO_ONE)).unwrap())));
        let ip = |i: u32| Some(IpAddr::from(i.to_be_bytes()));
        // the same client always lands on the same backend
        for i in 0..200 {
            let first = balancer.select(ip(i)).unwrap();
            assert!((0..5).all(|_| balancer.select(ip(i)).unwrap() == first));
        }
        // and different clients are divided by weight
        let counts = spread(|i| balancer.select(ip(i * 7919)), 20_000);
        assert!((13_000..17_000).contains(&counts[&1001]), "{counts:?}");
        // IPv4-mapped IPv6 is the same client
        let v4: IpAddr = "9.9.9.9".parse().unwrap();
        let mapped: IpAddr = "::ffff:9.9.9.9".parse().unwrap();
        assert_eq!(balancer.select(Some(v4)), balancer.select(Some(mapped)));
    }

    #[test]
    fn with_none_healthy_any_backend_is_tried_and_otherwise_only_healthy_ones() {
        let lb = Arc::new(build::<RoundRobin>(resolve(&upstreams(THREE_TO_ONE)).unwrap()));
        let backends: Vec<Backend> = lb.backends().get_backend().iter().cloned().collect();
        let balancer = Balancer::RoundRobin(lb.clone());
        // what a failed health check does: the backend is no longer ready
        lb.backends().set_enable(&backends[0], false);
        let counts = spread(|_| balancer.select(None), 100);
        assert_eq!(counts.len(), 1, "only the healthy one: {counts:?}");
        lb.backends().set_enable(&backends[1], false);
        let counts = spread(|_| balancer.select(None), 400);
        assert_eq!((counts[&1001], counts[&1002]), (300, 100));
    }
}
