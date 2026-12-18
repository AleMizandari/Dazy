//! The event log searched: the events of a stretch of time that match some
//! conditions, newest first, a page at a time, with how many there were in
//! each step of the stretch.

use crate::{files, Reader, Record};
use serde::Serialize;
use std::io;
use std::path::{Path, PathBuf};

/// Records looked at in one search at most; past it the answer says it is partial.
const MAX_SCANNED: u64 = 5_000_000;

/// A condition on one of a record's fields: it is, or is not, `value`.
#[derive(Debug, Clone, PartialEq)]
pub struct Filter {
    pub field: String,
    pub not: bool,
    pub value: String,
}

/// The fields a filter can name.
pub const FIELDS: [&str; 17] =
    ["action", "host", "path", "method", "status", "ip", "country", "asn", "visitor", "bot_name", "bot_category", "attack", "rule", "client", "ja4", "cache", "shield"];

impl Filter {
    /// `field:value`, or `field:!value` for "is not".
    pub fn parse(text: &str) -> Result<Filter, String> {
        let (field, value) = text.split_once(':').ok_or_else(|| format!("{text}: a filter is field:value"))?;
        if !FIELDS.contains(&field) {
            return Err(format!("{field}: not a field to filter on ({})", FIELDS.join(", ")));
        }
        let (not, value) = match value.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, value),
        };
        Ok(Filter { field: field.to_string(), not, value: value.to_string() })
    }

    fn holds(&self, r: &Record) -> bool {
        let v = self.value.as_str();
        let is = match self.field.as_str() {
            "action" => r.action == v,
            "host" => r.host == v,
            // a path, or everything under it when it ends in '*'
            "path" => v.strip_suffix('*').map_or(r.path == v, |prefix| r.path.starts_with(prefix)),
            "method" => r.method.eq_ignore_ascii_case(v),
            "status" => r.status.to_string() == v,
            "ip" => r.ip.is_some_and(|ip| ip.to_string() == v),
            "country" => r.country.eq_ignore_ascii_case(v),
            "asn" => r.asn.to_string() == v.trim_start_matches("AS"),
            "visitor" => r.visitor == v,
            "bot_name" => r.bot_name == v,
            "bot_category" => r.bot_category == v,
            "attack" => r.attacks.split(',').any(|a| a.split(':').next() == Some(v)),
            "rule" => r.rules.split(',').any(|id| id == v),
            "client" => r.client == v,
            "ja4" => r.ja4 == v,
            // why the shield refused it; `shield:` is what it did not refuse
            "shield" => r.shield == v,
            "cache" => r.cache == v,
            _ => false,
        };
        is != self.not
    }
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    /// A site's name; every site when `None`.
    pub site: Option<String>,
    /// Milliseconds since 1970: the stretch searched.
    pub from: u64,
    pub to: u64,
    /// Only events before this go on the page: where the last page ended.
    pub before: Option<u64>,
    pub filters: Vec<Filter>,
    pub limit: usize,
    /// The length of each step the events are counted in, in milliseconds.
    pub step: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Page {
    /// Newest first.
    pub events: Vec<Record>,
    /// The requests the matching events stand for, in all and step by step.
    pub total: u64,
    pub steps: Vec<u64>,
    /// More events than the page holds are older than its last one.
    pub more: bool,
    /// The search stopped before reading all there was.
    pub partial: bool,
}

/// The files that may hold events of the stretch: one begins where the one
/// before ends, and the names say when each began, in milliseconds.
fn covering(dir: &Path, from: u64, to: u64) -> io::Result<Vec<PathBuf>> {
    let all = files(dir)?;
    let began = |path: &PathBuf| -> Option<u64> { path.file_stem()?.to_str()?.strip_prefix("events-")?.parse().ok() };
    let mut out = Vec::new();
    for (i, path) in all.iter().enumerate() {
        let ends = all.get(i + 1).and_then(began).unwrap_or(u64::MAX);
        let starts = began(path).unwrap_or(0);
        if ends > from && starts < to {
            out.push(path.clone());
        }
    }
    Ok(out)
}

pub fn search(dir: &Path, q: &Query) -> io::Result<Page> {
    let step = q.step.max(1000);
    let span = q.to.saturating_sub(q.from);
    let mut page = Page { steps: vec![0; span.div_ceil(step) as usize], ..Page::default() };
    let before = q.before.unwrap_or(u64::MAX);
    let limit = q.limit.max(1);
    let mut kept: Vec<Record> = Vec::new();
    let mut scanned = 0u64;
    'files: for path in covering(dir, q.from, q.to)? {
        let mut reader = match Reader::open(&path) {
            Ok(reader) => reader,
            // removed meanwhile, or still being begun
            Err(_) => continue,
        };
        while let Some(record) = reader.read()? {
            scanned += 1;
            if scanned > MAX_SCANNED {
                page.partial = true;
                break 'files;
            }
            if record.time < q.from || record.time >= q.to || q.site.as_ref().is_some_and(|s| *s != record.site) || !q.filters.iter().all(|f| f.holds(&record)) {
                continue;
            }
            let weight = u64::from(record.weight.max(1));
            page.total += weight;
            if let Some(n) = page.steps.get_mut(((record.time - q.from) / step) as usize) {
                *n += weight;
            }
            if record.time < before {
                kept.push(record);
                // the newest are what is kept; trimmed now and then, not at every record
                if kept.len() >= 4 * limit {
                    newest(&mut kept, limit + 1);
                }
            }
        }
    }
    newest(&mut kept, limit + 1);
    page.more = kept.len() > limit;
    kept.truncate(limit);
    page.events = kept;
    Ok(page)
}

fn newest(records: &mut Vec<Record>, n: usize) {
    records.sort_unstable_by_key(|r| std::cmp::Reverse(r.time));
    records.truncate(n);
}
