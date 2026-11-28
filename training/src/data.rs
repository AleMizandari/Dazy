//! The recorded requests, and which of them are held out.
//!
//! A file is a JSON list of `{"method", "url", "headers": {..}, "data"}`, the
//! format of open-appsec's WAF comparison project; a binary body can be given
//! as `"data_hex"` in place of `"data"`.

use std::path::{Path, PathBuf};

/// One part in this many is held out.
const HOLD_OUT: u64 = 5;

pub struct Request {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// A file of requests that are all attacks, or all ordinary.
pub struct Source {
    pub path: PathBuf,
    pub attacks: bool,
}

/// The request files in `path`, a file or a folder searched to any depth.
pub fn sources(path: &Path, attacks: bool, out: &mut Vec<Source>) {
    if path.is_dir() {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(path)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        entries
            .iter()
            .for_each(|entry| sources(entry, attacks, out));
    } else if path.extension().is_some_and(|e| e == "json") {
        out.push(Source {
            path: path.to_path_buf(),
            attacks,
        });
    }
}

fn fnv(bytes: &[u8], seed: u64) -> u64 {
    bytes.iter().fold(0xcbf29ce484222325 ^ seed, |hash, b| {
        (hash ^ u64::from(*b)).wrapping_mul(0x100000001b3)
    })
}

impl Source {
    pub fn name(&self) -> String {
        self.path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    }

    /// The name with its folder's before it, to tell files of different sets apart.
    pub fn label(&self) -> String {
        let folder = self
            .path
            .parent()
            .and_then(|p| p.file_name())
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase();
        format!("{folder}/{}", self.name())
    }

    pub fn read(&self) -> Result<Vec<Request>, String> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        let list: Vec<serde_json::Value> =
            serde_json::from_str(&text).map_err(|e| format!("{}: {e}", self.path.display()))?;
        Ok(list
            .iter()
            .map(|request| Request {
                url: request["url"].as_str().unwrap_or("/").to_string(),
                headers: request["headers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_string())))
                    .collect(),
                body: match request["data_hex"].as_str() {
                    Some(hex) => from_hex(hex),
                    None => request["data"].as_str().unwrap_or("").as_bytes().to_vec(),
                },
            })
            .collect())
    }

    /// For each of this file's requests, whether it is held out.
    ///
    /// Ordinary traffic is held out a whole site (file) at a time, so a held-out
    /// request comes from a site nothing was fitted to. An attack is held out
    /// together with the other request carrying its payload: the comparison
    /// project sends every payload by GET and then by POST, in the same order.
    pub fn held_out(&self, requests: &[Request]) -> Vec<bool> {
        let name = fnv(self.name().as_bytes(), 0);
        if !self.attacks {
            return vec![name.is_multiple_of(HOLD_OUT); requests.len()];
        }
        let half = requests.len() / 2;
        let paired = requests.len().is_multiple_of(2)
            && half > 0
            && requests[..half].iter().all(|r| r.body.is_empty())
            && requests[half..].iter().all(|r| !r.body.is_empty());
        (0..requests.len())
            .map(|index| {
                let payload = if paired { index % half } else { index };
                fnv(&payload.to_le_bytes(), name).is_multiple_of(HOLD_OUT)
            })
            .collect()
    }
}

fn from_hex(text: &str) -> Vec<u8> {
    let digit = |c: u8| (c as char).to_digit(16).unwrap_or(0) as u8;
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[high, low]| digit(*high) << 4 | digit(*low))
        .collect()
}
