use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use waf_fleet::{Ban, Fleet, Host, Invite, Store};

#[derive(Default)]
struct FakeHost {
    made: Mutex<Vec<Ban>>,
    imposed: Mutex<Vec<Ban>>,
    lookups: Mutex<HashMap<IpAddr, String>>,
}

impl Host for FakeHost {
    fn take_bans(&self) -> Vec<Ban> {
        std::mem::take(&mut self.made.lock().unwrap())
    }
    fn active_bans(&self) -> Vec<Ban> {
        self.imposed.lock().unwrap().clone()
    }
    fn covers(&self, ban: Ban, addr: IpAddr) -> bool {
        ban.addr == addr
    }
    fn impose(&self, ban: Ban, _from: &str) {
        self.imposed.lock().unwrap().push(ban);
    }
    fn known(&self, ip: IpAddr) -> Option<String> {
        self.lookups.lock().unwrap().get(&ip).cloned()
    }
    fn learn(&self, ip: IpAddr, info: &str) {
        self.lookups.lock().unwrap().insert(ip, info.to_string());
    }
}

struct Server {
    store_dir: tempfile::TempDir,
    host: Arc<FakeHost>,
    port: u16,
    fleet: Option<Fleet>,
    stop: Option<watch::Sender<bool>>,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

impl Server {
    fn new() -> Self {
        Self { store_dir: tempfile::tempdir().unwrap(), host: Arc::default(), port: free_port(), fleet: None, stop: None }
    }

    fn store(&self) -> Store {
        Store::new(self.store_dir.path().join("fleet"))
    }

    fn address(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }

    fn start(&mut self) {
        let fleet = Fleet::load(self.store(), self.port, self.host.clone()).unwrap();
        let (stop, shutdown) = watch::channel(false);
        let running = fleet.clone();
        let listen = self.address();
        tokio::spawn(async move { running.run(listen, shutdown).await });
        self.fleet = Some(fleet);
        self.stop = Some(stop);
    }

    fn stop(&mut self) {
        let _ = self.stop.take().unwrap().send(true);
        self.fleet = None;
    }

    fn fleet(&self) -> &Fleet {
        self.fleet.as_ref().unwrap()
    }

    fn connected(&self) -> usize {
        self.fleet().status().members.iter().filter(|(_, up)| *up).count()
    }

    async fn join(&mut self, inviter: &Server) {
        let invite = waf_fleet::invite(&inviter.store()).unwrap();
        let invite = Invite::decode(&invite.encode()).unwrap();
        let id = waf_fleet::new_id().unwrap();
        listening(inviter.address()).await;
        let welcome = waf_fleet::join(inviter.address(), &invite, &id, self.port).await.unwrap();
        waf_fleet::settle(&self.store(), &id, &invite, inviter.address(), &welcome).unwrap();
        self.start();
    }
}

/// A server is started in the background: it may not be listening yet.
async fn listening(addr: SocketAddr) {
    for _ in 0..200 {
        if tokio::net::TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("nothing listening at {addr} in 10 s");
}

async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..200 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{what} did not happen in 10 s");
}

fn ban(last: u8) -> Ban {
    Ban { addr: IpAddr::from([192, 0, 2, last]), network: false, secs: 300 }
}

#[tokio::test(flavor = "multi_thread")]
async fn servers_join_and_share_bans_and_lookups() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let (mut b, mut c) = (Server::new(), Server::new());
    b.join(&a).await;
    c.join(&b).await;
    eventually("a full mesh", || a.connected() == 2 && b.connected() == 2 && c.connected() == 2).await;
    for server in [&a, &b, &c] {
        assert_eq!(server.fleet().status().members.len(), 2, "each other server once, and not itself");
    }

    a.host.made.lock().unwrap().push(ban(7));
    eventually("the ban reaching both others", || {
        b.host.imposed.lock().unwrap().contains(&ban(7)) && c.host.imposed.lock().unwrap().contains(&ban(7))
    })
    .await;
    assert!(!a.host.imposed.lock().unwrap().contains(&ban(7)), "nothing comes back to its maker");

    let fleet_server = Ban { addr: IpAddr::from([127, 0, 0, 1]), network: false, secs: 300 };
    a.host.made.lock().unwrap().push(fleet_server);
    a.host.made.lock().unwrap().push(ban(8));
    eventually("the next ban", || c.host.imposed.lock().unwrap().contains(&ban(8))).await;
    assert!(!c.host.imposed.lock().unwrap().contains(&fleet_server), "a fleet server is never banned");

    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    c.host.learn(ip, "0:10:DE:3320:60:60");
    assert_eq!(a.fleet().ask(vec![ip, "203.0.113.6".parse().unwrap()]).await, vec![(ip, "0:10:DE:3320:60:60".to_string())]);
    b.fleet().tell(vec![("203.0.113.9".parse().unwrap(), "0:0:US:1:0:0".into())]);
    eventually("an answer paid for once, known everywhere", || a.host.known("203.0.113.9".parse().unwrap()).is_some()).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_was_away_catches_up() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let mut b = Server::new();
    b.join(&a).await;
    eventually("the link", || a.connected() == 1).await;
    b.stop();
    eventually("the link to drop", || a.connected() == 0).await;
    a.host.imposed.lock().unwrap().push(ban(9));
    b.start();
    eventually("the ban made while it was away", || b.host.imposed.lock().unwrap().contains(&ban(9))).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_works_once_and_only_for_its_fleet() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let invite = waf_fleet::invite(&a.store()).unwrap();
    let id = waf_fleet::new_id().unwrap();
    listening(a.address()).await;
    assert!(waf_fleet::join(a.address(), &invite, &id, 1).await.is_ok());
    let again = waf_fleet::join(a.address(), &invite, &waf_fleet::new_id().unwrap(), 1).await;
    assert!(again.unwrap_err().contains("not valid"));

    let mut other = Server::new();
    waf_fleet::found(&other.store()).unwrap();
    other.start();
    let foreign = waf_fleet::invite(&other.store()).unwrap();
    let wrong_fleet = Invite { secret: foreign.secret, authority: invite.authority };
    listening(other.address()).await;
    let refused = waf_fleet::join(other.address(), &wrong_fleet, &waf_fleet::new_id().unwrap(), 1).await;
    assert!(refused.unwrap_err().contains("not the fleet"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_leaves_is_dropped_everywhere() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let (mut b, mut c) = (Server::new(), Server::new());
    b.join(&a).await;
    c.join(&a).await;
    eventually("a full mesh", || a.connected() == 2 && b.connected() == 2).await;
    c.fleet().leave().unwrap();
    eventually("the others to let it go", || a.connected() == 1 && b.connected() == 1).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(a.connected(), 1, "and not to dial it again");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_instance_takes_over_while_the_old_one_still_runs() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let mut b = Server::new();
    b.join(&a).await;
    eventually("the link", || a.connected() == 1).await;
    let old = b.stop.take().unwrap();
    b.host.imposed.lock().unwrap().clear();
    a.host.imposed.lock().unwrap().push(ban(10));
    b.start();
    let _ = old.send(true);
    eventually("the new instance to connect and catch up", || b.host.imposed.lock().unwrap().contains(&ban(10))).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_only_speaks_for_its_own_server() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let mut b = Server::new();
    b.join(&a).await;
    eventually("the link", || a.connected() == 1).await;

    let mut rogue = Server::new();
    std::fs::create_dir_all(rogue.store().dir()).unwrap();
    for file in ["authority.pem", "authority.key", "node.pem", "node.key", "members.json"] {
        std::fs::copy(b.store().dir().join(file), rogue.store().dir().join(file)).unwrap();
    }
    rogue.store().save_node(&waf_fleet::Node { id: "0000000000000000".into() }).unwrap();
    rogue.start();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(rogue.connected(), 0, "b's certificate does not let it in as another server");
    assert_eq!(a.connected(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_server_is_kept_out() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let (mut b, mut c) = (Server::new(), Server::new());
    b.join(&a).await;
    c.join(&a).await;
    eventually("a full mesh", || a.connected() == 2 && b.connected() == 2 && c.connected() == 2).await;
    let c_id = c.store().node().unwrap().id;
    a.fleet().remove(&c_id).unwrap();
    eventually("a to drop it", || a.connected() == 1).await;
    assert_eq!(b.connected(), 2, "a's word alone does not take c out of b's fleet");
    b.fleet().remove(&c_id).unwrap();
    eventually("both others to drop it", || a.connected() == 1 && b.connected() == 1).await;
    eventually("its connections to be closed", || c.connected() == 0).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!((a.connected(), b.connected(), c.connected()), (1, 1, 0), "it is not let back in");
    c.host.made.lock().unwrap().push(ban(11));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!a.host.imposed.lock().unwrap().contains(&ban(11)), "and its bans are not taken");
    assert!(a.fleet().remove("ffffffffffffffff").is_err());

    let forged = waf_fleet::invite(&c.store()).unwrap();
    let read = |file: &str| std::fs::read_to_string(c.store().dir().join(file)).unwrap();
    let welcome = waf_fleet::Welcome { inviter: a.store().node().unwrap().id, authority_cert: read("authority.pem"), authority_key: read("authority.key"), members: Vec::new(), env: Vec::new() };
    let mut rogue = Server::new();
    waf_fleet::settle(&rogue.store(), "0000000000000001", &forged, a.address(), &welcome).unwrap();
    rogue.start();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!((rogue.connected(), a.connected()), (0, 1), "a certificate it signs itself for a fresh id does not bring it back");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_cannot_take_another_out() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let (mut b, mut c) = (Server::new(), Server::new());
    b.join(&a).await;
    c.join(&a).await;
    eventually("a full mesh", || a.connected() == 2 && b.connected() == 2 && c.connected() == 2).await;
    c.fleet().remove(&b.store().node().unwrap().id).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(a.connected(), 2, "c's word does not take b out of a's fleet");
    assert!(a.fleet().status().members.iter().all(|(m, _)| !m.left));
}

#[tokio::test(flavor = "multi_thread")]
async fn what_the_fleet_does_is_counted() {
    let mut a = Server::new();
    waf_fleet::found(&a.store()).unwrap();
    a.start();
    let mut b = Server::new();
    b.join(&a).await;
    eventually("the link", || a.connected() == 1).await;
    a.host.made.lock().unwrap().extend([ban(1), ban(2)]);
    eventually("the bans", || b.fleet().status().counts.bans_received == 2).await;
    assert_eq!(a.fleet().status().counts.bans_sent, 2);
    let ip: IpAddr = "203.0.113.5".parse().unwrap();
    b.host.learn(ip, "0:0:DE:1:0:0");
    a.fleet().ask(vec![ip, "203.0.113.6".parse().unwrap()]).await;
    let counts = a.fleet().status().counts;
    assert_eq!((counts.lookups_asked, counts.lookups_answered), (2, 1));
}
