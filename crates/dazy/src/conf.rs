//! `dazy config`: the fleet's shared settings, through this server's agent.

use crate::agent::{ask, Ask};
use crate::{paths, settings, shared};
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use waf_control::Doc;

fn when(time: u64) -> String {
    crate::cmd::output("date", &["-u", "-d", &format!("@{time}"), "+%Y-%m-%d %H:%M UTC"]).unwrap_or_else(|_| time.to_string())
}

fn current(rules: bool) -> Result<(u64, String), String> {
    let shown = ask(&Ask::Show { version: None })?;
    let text = shown[if rules { "rules" } else { "settings" }].as_str().unwrap_or_default().to_string();
    Ok((shown["version"].as_u64().unwrap_or(0), text))
}

fn propose(base: u64, rules: bool, text: String, files: BTreeMap<String, Option<Vec<u8>>>, message: &str) -> Result<u64, String> {
    let (settings, rules) = match rules {
        true => (None, Some(text)),
        false => (Some(text), None),
    };
    let saved = ask(&Ask::Propose { base, settings, rules, files, message: message.to_string() })?;
    let version = saved["version"].as_u64().unwrap_or(0);
    println!("Saved as version {version}: every server of the fleet puts it in place now. `dazy config status` shows them.");
    Ok(version)
}

/// Makes this server's settings the fleet's first version.
pub fn init() -> Result<(), String> {
    let config = settings::config()?;
    if shared::is_localized(&config) {
        return Err(format!("{} takes its settings from the fleet already", paths::CONFIG));
    }
    let parsed: serde_yaml::Value = serde_yaml::from_str(&config).map_err(|e| format!("{}: {e}", paths::CONFIG))?;
    let rules = match parsed["rules"]["path"].as_str() {
        Some(path) => fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?,
        None => "rules: []\n".to_string(),
    };
    let mut yaml = shared::shared_part(&config);
    let mut files = BTreeMap::new();
    let tls = parsed["sites"].as_sequence().into_iter().flatten().map(|site| &site["tls"]);
    for path in tls.flat_map(|t| [t["cert"].as_str(), t["key"].as_str()]).flatten().filter(|p| !p.starts_with("file:")) {
        let path = Path::new(path);
        let folder = path.parent().and_then(Path::file_name).map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let base = path.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        let name: String = format!("{folder}-{base}").chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '-' }).collect();
        let body = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        yaml = yaml.replace(&*path.to_string_lossy(), &format!("file:{name}"));
        files.insert(name.trim_start_matches(['.', '-']).to_string(), body.into());
    }
    let saved = ask(&Ask::Init { doc: Doc { yaml, rules, files } })?;
    println!("The fleet's configuration starts at version {} with this server's settings.", saved["version"]);
    println!("From now on change them with `dazy config edit` on any server; {} keeps what is this server's own.", paths::CONFIG);
    Ok(())
}

/// The first line of what `show` prints: `apply` takes the version it names as its base.
fn header(version: u64) -> String {
    format!("# dazy config version {version}\n")
}

fn split_header(text: &str) -> (Option<u64>, &str) {
    match text.split_once('\n') {
        Some((first, rest)) => match first.strip_prefix("# dazy config version ").and_then(|v| v.trim().parse().ok()) {
            Some(version) => (Some(version), rest),
            None => (None, text),
        },
        None => (None, text),
    }
}

pub fn show(version: Option<u64>, rules: bool) -> Result<(), String> {
    let shown = ask(&Ask::Show { version })?;
    print!("{}{}", header(shown["version"].as_u64().unwrap_or(0)), shown[if rules { "rules" } else { "settings" }].as_str().unwrap_or_default());
    Ok(())
}

pub fn files() -> Result<(), String> {
    let shown = ask(&Ask::Show { version: None })?;
    for (name, file) in shown["files"].as_object().into_iter().flatten() {
        println!("{name}  {} bytes  sha256 {}", file["size"], file["sha256"].as_str().unwrap_or_default());
    }
    Ok(())
}

fn scratch(kind: &str, text: &str) -> Result<PathBuf, String> {
    let path = std::env::temp_dir().join(format!("dazy-{kind}-{}.yaml", std::process::id()));
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(path)
}

pub fn edit(rules: bool, message: &str) -> Result<(), String> {
    let (base, text) = current(rules)?;
    let path = scratch(if rules { "rules" } else { "settings" }, &(header(base) + &text))?;
    let editor = std::env::var("VISUAL").or_else(|_| std::env::var("EDITOR")).unwrap_or_else(|_| "vi".into());
    let edited = Command::new("sh").arg("-c").arg(format!("{editor} \"$1\"")).arg("sh").arg(&path).status().map_err(|e| format!("{editor}: {e}"))?;
    let after = fs::read_to_string(&path).map_err(|e| e.to_string())?;
    let after = split_header(&after).1.to_string();
    if !edited.success() || after == text {
        let _ = fs::remove_file(&path);
        println!("Nothing changed.");
        return Ok(());
    }
    match propose(base, rules, after, BTreeMap::new(), message) {
        Ok(_) => {
            let _ = fs::remove_file(&path);
            Ok(())
        }
        Err(e) => Err(format!("{e}\nyour edit is kept in {}: `dazy config apply{} {0}` once it is right", path.display(), if rules { " --rules" } else { "" })),
    }
}

pub fn apply(file: &Path, base: Option<u64>, rules: bool, message: &str) -> Result<(), String> {
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let (named, text) = split_header(&text);
    let base = base.or(named).ok_or(format!(
        "{} does not say which version it was made from: start from `dazy config show{}`, or give --base",
        file.display(),
        if rules { " --rules" } else { "" }
    ))?;
    propose(base, rules, text.to_string(), BTreeMap::new(), message).map(drop)
}

pub fn set_file(name: &str, from: Option<&Path>, message: &str) -> Result<(), String> {
    let body = from.map(|path| fs::read(path).map_err(|e| format!("{}: {e}", path.display()))).transpose()?;
    let shown = ask(&Ask::Show { version: None })?;
    let base = shown["version"].as_u64().unwrap_or(0);
    let saved = ask(&Ask::Propose { base, settings: None, rules: None, files: BTreeMap::from([(name.to_string(), body)]), message: message.to_string() })?;
    println!("Saved as version {}; the settings name it as \"file:{name}\".", saved["version"]);
    Ok(())
}

pub fn history() -> Result<(), String> {
    let versions = ask(&Ask::History)?;
    for v in versions.as_array().into_iter().flatten() {
        let message = v["message"].as_str().filter(|m| !m.is_empty()).map(|m| format!("  {m}")).unwrap_or_default();
        println!("{:>6}  {}  {}{message}", v["version"], when(v["time"].as_u64().unwrap_or(0)), v["author"].as_str().unwrap_or("?"));
    }
    Ok(())
}

pub fn diff(from: u64, to: Option<u64>) -> Result<(), String> {
    let (a, b) = (ask(&Ask::Show { version: Some(from) })?, ask(&Ask::Show { version: to })?);
    let render = |v: &serde_json::Value| format!("{}\n# rules\n{}\n# files\n{}\n", v["settings"].as_str().unwrap_or_default(), v["rules"].as_str().unwrap_or_default(), v["files"]);
    let (left, right) = (scratch(&format!("v{from}"), &render(&a))?, scratch(&format!("v{}", b["version"]), &render(&b))?);
    let out = Command::new("diff").arg("-u").arg(&left).arg(&right).output().map_err(|e| format!("diff: {e}"))?;
    let _ = (fs::remove_file(&left), fs::remove_file(&right));
    let text = String::from_utf8_lossy(&out.stdout);
    match text.is_empty() {
        true => println!("Versions {from} and {} are the same.", b["version"]),
        false => print!("{text}"),
    }
    Ok(())
}

pub fn rollback(version: u64) -> Result<(), String> {
    let saved = ask(&Ask::Rollback { version })?;
    println!("Version {version} is current again, as version {}.", saved["version"]);
    Ok(())
}

pub fn status() -> Result<(), String> {
    let s = ask(&Ask::Status)?;
    let me = s["id"].as_str().unwrap_or("?");
    let leader = s["leader"].as_str();
    println!("version   {} (this server runs {})", s["version"], s["applied"]);
    println!("leader    {}", leader.map_or("none: fewer than half of the servers can be reached".into(), |l| if l == me { format!("{l} (this server)") } else { l.to_string() }));
    println!("voters    {}", s["voters"].as_array().map(|v| v.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" ")).unwrap_or_default());
    println!("\n{me}  this server  release {}", s["release"].as_str().unwrap_or("?"));
    for peer in s["others"].as_array().into_iter().flatten() {
        let id = peer["id"].as_str().unwrap_or("?");
        match peer["unreachable"].as_str() {
            Some(e) => println!("{id}  not reachable: {e}"),
            None => {
                let error = peer["error"].as_str().map(|e| format!("\n                  not running version {}: {e}", s["version"])).unwrap_or_default();
                println!("{id}  runs version {}  release {}{error}", peer["applied"], peer["release"].as_str().unwrap_or("?"));
            }
        }
    }
    Ok(())
}

fn confirm(what: &str) -> Result<(), String> {
    print!("{what}\nType yes to go on: ");
    std::io::stdout().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
    match line.trim() {
        "yes" => Ok(()),
        _ => Err("nothing was done".into()),
    }
}

pub fn force() -> Result<(), String> {
    confirm("This server goes on alone with the configuration it holds. The others are left out until `dazy config reset` on each of them.")?;
    let done = ask(&Ask::Force)?;
    println!("This server starts again alone at version {}. On each other server, once it is back: dazy config reset", done["version"]);
    Ok(())
}

pub fn reset() -> Result<(), String> {
    confirm("This server forgets its copy of the configuration and takes the fleet's again.")?;
    ask(&Ask::Reset)?;
    println!("Done: the fleet's leader adds this server again within seconds. `dazy config status` shows it.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_show_prints_names_its_version() {
        assert_eq!(split_header(&(header(7) + "sites: []\n")), (Some(7), "sites: []\n"));
        assert_eq!(split_header("# a comment\nsites: []\n"), (None, "# a comment\nsites: []\n"));
    }
}
