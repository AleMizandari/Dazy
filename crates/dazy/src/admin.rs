//! Asks the running proxy, through its admin listener.

use crate::{paths, settings};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const TOKEN: &str = "WAF_ADMIN_TOKEN";

fn token() -> Result<String, String> {
    // the agent is given it by systemd, from the file only root reads
    if let Some(token) = std::env::var(TOKEN).ok().filter(|t| !t.is_empty()) {
        return Ok(token);
    }
    let secrets = crate::setup::secrets()?;
    secrets.into_iter().find(|(name, _)| name == TOKEN).map(|(_, value)| value).ok_or(format!("no {TOKEN} in {}", paths::ENV))
}

/// The answer's body, if the proxy said yes.
pub fn request(method: &str, path: &str) -> Result<String, String> {
    send(method, path, "")
}

pub fn send(method: &str, path: &str, body: &str) -> Result<String, String> {
    let address = settings::listen_of(&settings::config()?, "admin").ok_or(format!("no admin listener in {}", paths::CONFIG))?;
    let mut stream = TcpStream::connect(&address).map_err(|e| format!("the proxy's admin listener at {address}: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|e| e.to_string())?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        token()?,
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| e.to_string())?;
    let (head, body) = response.split_once("\r\n\r\n").ok_or("no answer from the proxy")?;
    match head.split(' ').nth(1) {
        Some("200") => Ok(body.to_string()),
        status => Err(format!("the proxy answered {}: {}", status.unwrap_or("nothing"), body.trim())),
    }
}
