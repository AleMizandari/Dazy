//! `dazy fleet`: servers that share bans and IP lookups. The first server
//! founds the fleet; every other joins with a one-time invitation from any
//! server already in it.

use crate::host::Host;
use crate::agent::Ask;
use crate::{admin, cmd, install, paths, service, settings};
use std::net::{SocketAddr, ToSocketAddrs};
use waf_fleet::{Invite, Store};

const SECTION: &str = "fleet";
pub const DIR: &str = "/var/lib/dazy/fleet";

fn store() -> Store {
    Store::new(DIR)
}

fn require_running() -> Result<(), String> {
    match service::serving() {
        Some(_) => Ok(()),
        None => Err("Dazy is not running: `dazy install` first".into()),
    }
}

fn require_member(store: &Store) -> Result<(), String> {
    match store.is_set_up() {
        true => Ok(()),
        false => Err("this server is in no fleet: `dazy fleet init`, or `dazy fleet join`".into()),
    }
}

fn hand_to_service() -> Result<(), String> {
    cmd::run("chown", &["-R", &format!("{0}:{0}", paths::USER), DIR])
}

/// Opens the port where a host firewall would close it.
fn open_port(port: u16) {
    if cmd::output("ufw", &["status"]).is_ok_and(|status| status.starts_with("Status: active")) {
        let _ = cmd::run("ufw", &["allow", &format!("{port}/tcp")]);
    }
}

fn enable(port: u16) -> Result<(), String> {
    let section = format!("  dir: {DIR}\n  listen: \"0.0.0.0:{port}\"\n");
    settings::write(paths::CONFIG, &settings::with_section(&settings::config()?, SECTION, &section))?;
    open_port(port);
    open_port(port + 1);
    install::reload()
}

fn print_invitation(store: &Store, port: u16) -> Result<(), String> {
    let invite = waf_fleet::invite(store)?;
    hand_to_service()?;
    let address = Host::read().public_address.map_or("THIS_SERVER".into(), |ip| ip.to_string());
    println!("On the server to add, after `dazy install`:\n");
    println!("  dazy fleet join {address}:{port} {}\n", invite.encode());
    println!("The invitation works once, within an hour.");
    Ok(())
}

fn port_of_config() -> Result<u16, String> {
    let listen = settings::listen_of(&settings::config()?, SECTION).ok_or("no fleet section in the configuration")?;
    listen.parse::<SocketAddr>().map(|a| a.port()).map_err(|e| format!("fleet listen {listen}: {e}"))
}

pub fn init(port: u16) -> Result<(), String> {
    require_running()?;
    let store = store();
    if store.is_set_up() {
        return Err("this server is in a fleet already: `dazy fleet invite` adds another".into());
    }
    let node = waf_fleet::found(&store)?;
    hand_to_service()?;
    enable(port)?;
    println!("A fleet is founded; this server is {}.\n", node.id);
    start_configuration();
    print_invitation(&store, port)
}

pub fn invite() -> Result<(), String> {
    let store = store();
    require_member(&store)?;
    print_invitation(&store, port_of_config()?)
}

fn inviter_address(address: &str) -> Result<SocketAddr, String> {
    let with_port = if address.parse::<SocketAddr>().is_ok() || address.rsplit_once(':').is_some_and(|(host, _)| !host.contains(':')) {
        address.to_string()
    } else {
        format!("{address}:{}", waf_fleet::DEFAULT_PORT)
    };
    with_port.to_socket_addrs().map_err(|e| format!("{address}: {e}"))?.next().ok_or(format!("{address}: no address"))
}

pub fn join(address: &str, token: &str, port: u16) -> Result<(), String> {
    require_running()?;
    let store = store();
    if store.is_set_up() {
        return Err("this server is in a fleet already: `dazy fleet leave` first".into());
    }
    let invite = Invite::decode(token)?;
    let inviter = inviter_address(address)?;
    let id = waf_fleet::new_id()?;
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    let welcome = runtime.block_on(waf_fleet::join(inviter, &invite, &id, port))?;
    waf_fleet::settle(&store, &id, &invite, inviter, &welcome)?;
    hand_to_service()?;
    let secrets = settings::read(paths::ENV)?;
    settings::write(paths::ENV, &settings::with_secrets(&secrets, &welcome.env))?;
    enable(port)?;
    println!("This server ({id}) joined a fleet of {} other server(s).", welcome.members.iter().filter(|m| !m.left).count() + 1);
    Ok(())
}

pub fn status() -> Result<(), String> {
    let store = store();
    require_member(&store)?;
    let body = admin::request("GET", "/fleet")?;
    let status: serde_json::Value = serde_json::from_str(&body).map_err(|e| format!("the proxy's answer: {e}"))?;
    println!("this server  {}", status["id"].as_str().unwrap_or("?"));
    for member in status["members"].as_array().into_iter().flatten().filter(|m| m["left"] != true) {
        let state = if member["connected"] == true { "connected" } else { "not connected" };
        println!("{}  {:<24} {state}", member["id"].as_str().unwrap_or("?"), member["address"].as_str().unwrap_or("?"));
    }
    let counts = &status["counts"];
    let count = |name: &str| counts[name].as_u64().unwrap_or(0);
    println!("\nsince this server started:");
    println!("  bans       {} sent, {} received, {} over the limit", count("bans_sent"), count("bans_received"), count("bans_over_limit"));
    println!("  lookups    {} asked of the others, {} answered by them", count("lookups_asked"), count("lookups_answered"));
    if count("messages_dropped") > 0 {
        println!("  dropped    {} messages to servers that did not keep up", count("messages_dropped"));
    }
    Ok(())
}

/// Whether this server's fleet still has `id`: itself, or a member not removed.
pub fn has_member(id: &str) -> bool {
    let store = store();
    store.node().is_ok_and(|n| n.id == id) || store.members().is_ok_and(|m| m.iter().any(|m| m.id == id && !m.left))
}

/// Through the control plane: no server takes another's word that a third left.
pub fn remove(id: &str) -> Result<(), String> {
    require_member(&store())?;
    if !has_member(id) {
        return Err(format!("no server {id} in this fleet"));
    }
    crate::agent::ask(&Ask::RemoveServer { id: id.into() })?;
    println!("Server {id} is out of the fleet; the others refuse it from now on.");
    Ok(())
}

pub fn leave() -> Result<(), String> {
    let store = store();
    require_member(&store)?;
    if let Err(e) = crate::agent::ask(&Ask::RemoveServer { id: store.node()?.id }) {
        println!("The shared configuration could not be told ({e}); servers not connected to this one will keep trying to reach it.");
    }
    if let Err(e) = admin::request("POST", "/fleet/leave") {
        println!("The other servers could not be told ({e}); they will keep trying to reach this one.");
    }
    settings::write(paths::CONFIG, &settings::without_section(&settings::config()?, SECTION))?;
    install::reload()?;
    std::fs::remove_dir_all(DIR).map_err(|e| format!("{DIR}: {e}"))?;
    println!("This server has left the fleet.");
    Ok(())
}

/// The fleet's shared configuration starts from this server's, once its agent is up.
fn start_configuration() {
    for _ in 0..30 {
        if std::path::Path::new(paths::AGENT_SOCK).exists() && crate::agent::ask(&crate::agent::Ask::Status).is_ok() {
            match crate::conf::init() {
                Ok(()) => return println!(),
                Err(e) => return println!("The shared configuration did not start ({e}): `dazy config init` starts it.\n"),
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    println!("The agent did not answer: `dazy config init` starts the shared configuration.\n");
}

/// For uninstalling: tells the others, if there is anyone to tell.
pub fn leave_quietly() {
    if store().is_set_up() {
        let _ = admin::request("POST", "/fleet/leave");
    }
}
