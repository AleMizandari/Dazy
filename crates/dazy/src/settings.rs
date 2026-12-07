//! Changes the installer makes to the configuration and the secrets file,
//! line by line, so that the user's comments and layout stay as they are.

use crate::paths;
use std::fs;

/// The configuration with a top-level section added, or put in place of the one there.
pub fn with_section(config: &str, name: &str, body: &str) -> String {
    let mut out = without_section(config, name);
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push_str(if out.ends_with('\n') { "\n" } else { "\n\n" });
    }
    out.push_str(&format!("{name}:\n{body}"));
    out
}

pub fn without_section(config: &str, name: &str) -> String {
    let header = format!("{name}:");
    let mut out = String::new();
    let mut inside = false;
    for line in config.split_inclusive('\n') {
        let top_level = !line.starts_with([' ', '\t', '#', '\n', '\r']);
        if top_level {
            inside = line.trim_end() == header || line.starts_with(&format!("{header} "));
        }
        if !inside {
            out.push_str(line);
        }
    }
    let trimmed = out.trim_end_matches('\n').len();
    out.truncate(trimmed);
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// The value of `listen` in a top-level section.
pub fn listen_of(config: &str, name: &str) -> Option<String> {
    let header = format!("{name}:");
    let mut inside = false;
    for line in config.lines() {
        if !line.starts_with([' ', '\t', '#']) && !line.is_empty() {
            inside = line.trim_end() == header;
        } else if inside {
            if let Some(value) = line.trim().strip_prefix("listen:") {
                return Some(value.split('#').next()?.trim().trim_matches('"').to_string());
            }
        }
    }
    None
}

/// The secrets file with these names set.
pub fn with_secrets(file: &str, secrets: &[(String, String)]) -> String {
    let mut out: Vec<String> = file
        .lines()
        .filter(|line| !secrets.iter().any(|(name, _)| line.split_once('=').is_some_and(|(n, _)| n.trim() == name)))
        .map(str::to_string)
        .collect();
    out.extend(secrets.iter().map(|(name, value)| format!("{name}={value}")));
    out.join("\n") + "\n"
}

pub fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
}

pub fn write(path: &str, content: &str) -> Result<(), String> {
    let fresh = format!("{path}.new");
    fs::copy(path, &fresh)
        .and_then(|_| fs::write(&fresh, content))
        .and_then(|()| fs::rename(&fresh, path))
        .map_err(|e| format!("{path}: {e}"))
}

pub fn config() -> Result<String, String> {
    read(paths::CONFIG)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONFIG: &str = "# Dazy\nserver:\n  threads: 0\n\nfleet:\n  dir: /old\n  # a note\n\nadmin:\n  listen: \"127.0.0.1:9900\"   # private\n";

    #[test]
    fn a_section_is_replaced_and_the_rest_kept() {
        let changed = with_section(CONFIG, "fleet", "  dir: /new\n");
        assert_eq!(changed, "# Dazy\nserver:\n  threads: 0\n\nadmin:\n  listen: \"127.0.0.1:9900\"   # private\n\nfleet:\n  dir: /new\n");
        assert_eq!(without_section(&changed, "fleet"), "# Dazy\nserver:\n  threads: 0\n\nadmin:\n  listen: \"127.0.0.1:9900\"   # private\n");
        assert_eq!(with_section("", "fleet", "  dir: /new\n"), "fleet:\n  dir: /new\n");
    }

    #[test]
    fn the_admin_address_is_found() {
        assert_eq!(listen_of(CONFIG, "admin").as_deref(), Some("127.0.0.1:9900"));
        assert_eq!(listen_of(CONFIG, "fleet"), None);
    }

    #[test]
    fn secrets_are_set_once() {
        let file = "WAF_ADMIN_TOKEN=a\nWAF_SENSOR_SECRET=old\n";
        let secrets = [("WAF_SENSOR_SECRET".to_string(), "new".to_string()), ("IPGEO_API_KEY".to_string(), "k".to_string())];
        assert_eq!(with_secrets(file, &secrets), "WAF_ADMIN_TOKEN=a\nWAF_SENSOR_SECRET=new\nIPGEO_API_KEY=k\n");
    }
}
