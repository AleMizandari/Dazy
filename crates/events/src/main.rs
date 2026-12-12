//! Prints events from the files the proxy writes, one JSON object per line.

use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use waf_events::{Reader, Record};

const USAGE: &str = "usage: waf-events DIR [options]

Prints the events in DIR, oldest first, one JSON object per line.

  --site NAME      only this site
  --ip ADDRESS     only this client
  --action NAME    only this action (passed, blocked, challenged, ...)
  --bot NAME       only this bot (Googlebot, GPTBot, ...)
  --bot-category NAME  only bots of this category (search-engine, ai-crawler, ...)
  --status CODE    only this response status
  --path PREFIX    only paths that begin so
  --acted          only requests the WAF did something with
  --since TIME     only the last 30s, 10m, 2h or 1d
  --limit N        stop after N events
  --follow         wait for new events at the end
  --count          print how many requests matched, not the events";

#[derive(Default)]
struct Filter {
    site: Option<String>,
    ip: Option<IpAddr>,
    action: Option<String>,
    bot: Option<String>,
    bot_category: Option<String>,
    status: Option<u16>,
    path: Option<String>,
    acted: bool,
    /// Milliseconds since 1970.
    since: u64,
}

impl Filter {
    fn takes(&self, r: &Record) -> bool {
        r.time >= self.since
            && self.site.as_ref().is_none_or(|s| *s == r.site)
            && self.ip.is_none_or(|ip| Some(ip) == r.ip)
            && self.action.as_ref().is_none_or(|a| *a == r.action)
            && self.bot.as_ref().is_none_or(|b| b.eq_ignore_ascii_case(&r.bot_name))
            && self.bot_category.as_ref().is_none_or(|c| *c == r.bot_category)
            && self.status.is_none_or(|s| s == r.status)
            && self.path.as_ref().is_none_or(|p| r.path.starts_with(p.as_str()))
            && (!self.acted || r.action != "passed")
    }
}

/// "90s", "10m", "2h", "1d".
fn duration(s: &str) -> Option<Duration> {
    let unit = match s.chars().last()? {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    Some(Duration::from_secs(s[..s.len() - 1].parse::<u64>().ok()?.checked_mul(unit)?))
}

struct Options {
    dir: PathBuf,
    filter: Filter,
    limit: u64,
    follow: bool,
    count: bool,
}

fn options() -> Result<Options, String> {
    let mut args = std::env::args().skip(1);
    let mut o = Options { dir: PathBuf::new(), filter: Filter::default(), limit: u64::MAX, follow: false, count: false };
    while let Some(arg) = args.next() {
        let mut value = || args.next().ok_or(format!("{arg} needs a value"));
        let bad = |what: &str| format!("{arg}: not {what}");
        match arg.as_str() {
            "--site" => o.filter.site = Some(value()?),
            "--ip" => o.filter.ip = Some(value()?.parse::<IpAddr>().map_err(|_| bad("an address"))?.to_canonical()),
            "--action" => o.filter.action = Some(value()?),
            "--bot" => o.filter.bot = Some(value()?),
            "--bot-category" => o.filter.bot_category = Some(value()?),
            "--status" => o.filter.status = Some(value()?.parse().map_err(|_| bad("a status"))?),
            "--path" => o.filter.path = Some(value()?),
            "--acted" => o.filter.acted = true,
            "--since" => {
                let ago = duration(&value()?).ok_or(bad("a time like 30s, 10m, 2h or 1d"))?;
                let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
                o.filter.since = now.saturating_sub(ago).as_millis() as u64;
            }
            "--limit" => o.limit = value()?.parse().map_err(|_| bad("a number"))?,
            "--follow" => o.follow = true,
            "--count" => o.count = true,
            "-h" | "--help" => return Err(String::new()),
            dir if !dir.starts_with('-') && o.dir.as_os_str().is_empty() => o.dir = dir.into(),
            other => return Err(format!("{other}: not understood")),
        }
    }
    if o.dir.as_os_str().is_empty() {
        return Err("which folder?".into());
    }
    Ok(o)
}

/// Milliseconds since 1970 in a file's name: no event in it is older.
fn began(path: &Path) -> u64 {
    let name = path.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    name.strip_prefix("events-").and_then(|at| at.parse().ok()).unwrap_or(0)
}

fn run(o: &Options) -> std::io::Result<()> {
    let mut files = waf_events::files(&o.dir)?;
    // a file that ends before `since` began has nothing to give: the next one's
    // name says when it ended
    let first = files.iter().rposition(|f| began(f) <= o.filter.since).unwrap_or(0);
    files.drain(..first);
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let (mut printed, mut matched) = (0u64, 0u64);
    let mut last = None;
    'files: loop {
        for path in files.drain(..) {
            let mut reader = match Reader::open(&path) {
                Ok(reader) => reader,
                // begun this instant, its first bytes not written yet
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => continue,
                Err(e) => return Err(std::io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
            };
            loop {
                match reader.read()? {
                    Some(record) if o.filter.takes(&record) => {
                        matched += u64::from(record.weight);
                        if !o.count {
                            serde_json::to_writer(&mut out, &record)?;
                            out.write_all(b"\n")?;
                        }
                        printed += 1;
                        if printed >= o.limit {
                            break 'files;
                        }
                    }
                    Some(_) => {}
                    None => break,
                }
            }
            last = Some((path, reader));
        }
        if !o.follow {
            break;
        }
        out.flush()?;
        std::thread::sleep(Duration::from_millis(500));
        // more in the file read last, then the files begun since
        let Some((path, mut reader)) = last.take() else {
            files = waf_events::files(&o.dir)?;
            continue;
        };
        while let Some(record) = reader.read()? {
            if o.filter.takes(&record) {
                serde_json::to_writer(&mut out, &record)?;
                out.write_all(b"\n")?;
            }
        }
        files = waf_events::files(&o.dir)?.into_iter().filter(|f| *f > path).collect();
        last = Some((path, reader));
    }
    if o.count {
        writeln!(out, "{matched}")?;
    }
    out.flush()
}

fn main() {
    let o = match options() {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("waf-events: {e}\n");
            }
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    match run(&o) {
        Ok(()) => {}
        // the reader of our output went away
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => {
            eprintln!("waf-events: {e}");
            std::process::exit(1);
        }
    }
}
