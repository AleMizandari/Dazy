//! Regular expressions the way the engine uses them. Port of Waf2Regex.cc.
//!
//! The signatures are written for PCRE, so PCRE2 runs them, on bytes. A signature
//! list is not merged into one big expression: each signature stays its own
//! regex, and a cheap literal scan (see `preconditions`) decides which of them
//! are worth running on a value.

use crate::preconditions::{Preconditions, WordSet, EMPTY_WORD};
use pcre2::bytes::{Regex, RegexBuilder};

/// One capture group of a match. Unnamed groups have an empty name.
#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: String,
    pub value: Vec<u8>,
}

/// The groups that took part in one match, without group 0.
#[derive(Debug, Clone, PartialEq)]
pub struct Match {
    pub groups: Vec<Group>,
}

pub struct Single {
    re: Regex,
    /// Group number to name; empty for unnamed groups.
    names: Vec<String>,
    /// Set when the literal scan alone proves the match: the regex is not run and
    /// this group name and text are reported instead.
    literal: Option<(String, Vec<u8>)>,
}

impl Single {
    pub fn new(pattern: &str) -> Result<Self, String> {
        let re = RegexBuilder::new()
            .jit_if_available(true)
            .build(pattern)
            .map_err(|e| format!("regex '{pattern}': {e}"))?;
        let names = re.capture_names().iter().map(|n| n.clone().unwrap_or_default()).collect();
        Ok(Self { re, names, literal: None })
    }

    /// Whether the expression matches. One that could not be run to the end (a
    /// resource limit, usually) counts as a match: in the original it counts as
    /// none, and so a value padded to exhaust the limit hides what it holds.
    pub fn has_match(&self, subject: &[u8]) -> bool {
        self.re.is_match(subject).unwrap_or(true)
    }

    /// Whether the expression surely matches, for one whose match clears a
    /// value: there, one that could not be run to the end must not.
    pub fn has_sure_match(&self, subject: &[u8]) -> bool {
        self.re.is_match(subject).unwrap_or(false)
    }

    /// Appends up to `max` matches, each starting where the previous one ended.
    /// `Err` holds the count when the expression could not be run to the end.
    pub fn find_all(&self, subject: &[u8], matches: &mut Vec<Match>, max: usize) -> Result<usize, usize> {
        if let Some((name, value)) = &self.literal {
            matches.push(Match {
                groups: vec![
                    Group { name: String::new(), value: value.clone() },
                    Group { name: name.clone(), value: value.clone() },
                ],
            });
            return Ok(1);
        }
        // Most values hold no match: a plain test, with match data the crate
        // keeps for reuse, saves making a set of capture locations each time.
        if let Ok(false) = self.re.is_match(subject) {
            return Ok(0);
        }
        let mut locations = self.re.capture_locations();
        let mut start = 0;
        let mut count = 0;
        while count < max && start <= subject.len() {
            let whole = match self.re.captures_read_at(&mut locations, subject, start) {
                Ok(Some(whole)) => whole,
                Ok(None) => break,
                Err(_) => return Err(count),
            };
            let groups = (1..locations.len())
                .filter_map(|i| {
                    let (from, to) = locations.get(i)?;
                    Some(Group { name: self.names[i].clone(), value: subject[from..to].to_vec() })
                })
                .collect();
            matches.push(Match { groups });
            count += 1;
            // An empty match would be found again at the same place for ever
            start = if whole.end() > whole.start() { whole.end() } else { whole.end() + 1 };
        }
        Ok(count)
    }

    /// Start and end of every match.
    pub fn find_ranges(&self, subject: &[u8]) -> Vec<(usize, usize)> {
        let mut ranges = Vec::new();
        let mut start = 0;
        while start <= subject.len() {
            let Ok(Some(found)) = self.re.find_at(subject, start) else {
                break;
            };
            ranges.push((found.start(), found.end()));
            start = if found.end() > found.start() { found.end() } else { found.end() + 1 };
        }
        ranges
    }

    /// The subject with every match replaced.
    pub fn sub(&self, subject: &[u8], replacement: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(subject.len());
        let mut copied = 0;
        for (from, to) in self.find_ranges(subject) {
            out.extend_from_slice(&subject[copied..from]);
            out.extend_from_slice(replacement);
            copied = to;
        }
        out.extend_from_slice(&subject[copied..]);
        out
    }
}

/// A list of signatures, each run only when its precondition was seen.
pub struct Set {
    singles: Vec<Single>,
    /// Per precondition word, the signatures it enables.
    by_word: Vec<Vec<usize>>,
}

impl Set {
    pub fn new(patterns: &[String], preconditions: &Preconditions) -> Result<Self, String> {
        let mut singles = Vec::with_capacity(patterns.len());
        let mut by_word: Vec<Vec<usize>> = vec![Vec::new(); preconditions.word_count()];
        for pattern in patterns {
            let word = preconditions.word_of_regex(pattern);
            // Wrapped so that group 1 is always the whole match
            let mut single = Single::new(&format!("({pattern})"))?;
            if preconditions.is_literal(pattern) {
                // `(?P<name>text)`: only the name is needed, the text is the word itself
                let name = pattern
                    .strip_prefix("(?P<")
                    .and_then(|rest| rest.split_once('>'))
                    .map(|(name, _)| name.to_string())
                    .ok_or_else(|| format!("literal signature '{pattern}' has no named group"))?;
                single.literal = Some((name, preconditions.base_word(word).as_bytes().to_vec()));
            }
            by_word[word].push(singles.len());
            singles.push(single);
        }
        Ok(Self { singles, by_word })
    }

    /// Matches of every signature whose precondition is in `words`, at most `max`
    /// per signature, and whether any signature could not be run to the end.
    pub fn find_all(&self, subject: &[u8], words: &WordSet, max: usize) -> (Vec<Match>, bool) {
        let mut enabled: Vec<usize> = words.iter().filter_map(|word| self.by_word.get(word)).flatten().copied().collect();
        // The original walks a hash set here; any fixed order is as good
        enabled.sort_unstable();
        enabled.dedup();
        let mut matches = Vec::new();
        let mut unfinished = false;
        for index in enabled {
            unfinished |= self.singles[index].find_all(subject, &mut matches, max).is_err();
        }
        (matches, unfinished)
    }

    /// Matches of the signatures that are real regexes: all of them, or with
    /// `words` only the enabled ones.
    #[cfg(test)]
    pub(crate) fn find_all_regexes(&self, subject: &[u8], words: Option<&WordSet>, max: usize) -> Vec<Match> {
        let enabled = |index: &usize| {
            words.is_none_or(|words| self.by_word.iter().enumerate().any(|(word, list)| words.contains(&word) && list.contains(index)))
        };
        let mut matches = Vec::new();
        for index in (0..self.singles.len()).filter(enabled) {
            if self.singles[index].literal.is_none() {
                let _ = self.singles[index].find_all(subject, &mut matches, max);
            }
        }
        matches
    }

    pub fn len(&self) -> usize {
        self.singles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.singles.is_empty()
    }
}

/// A set that needs no preconditions: every signature is always enabled.
pub fn unconditional(patterns: &[String]) -> Result<Set, String> {
    let mut singles = Vec::with_capacity(patterns.len());
    for pattern in patterns {
        singles.push(Single::new(&format!("({pattern})"))?);
    }
    let mut by_word = vec![Vec::new(); EMPTY_WORD + 1];
    by_word[EMPTY_WORD] = (0..singles.len()).collect();
    Ok(Set { singles, by_word })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(matches: &[Match]) -> Vec<Vec<(String, String)>> {
        matches
            .iter()
            .map(|m| m.groups.iter().map(|g| (g.name.clone(), String::from_utf8_lossy(&g.value).into_owned())).collect())
            .collect()
    }

    #[test]
    fn groups_and_limits() {
        let re = Single::new(r"((?P<word>(?<!\w)select(?!\w)))").unwrap();
        let mut matches = Vec::new();
        assert_eq!(re.find_all(b"select a, select b; selected select", &mut matches, 5), Ok(3));
        assert_eq!(values(&matches)[0], [("".to_string(), "select".to_string()), ("word".to_string(), "select".to_string())]);

        let mut matches = Vec::new();
        assert_eq!(re.find_all(b"select select select", &mut matches, 2), Ok(2));

        // groups that did not take part are left out
        let re = Single::new(r"((?P<a>x)|(?P<b>y))").unwrap();
        let mut matches = Vec::new();
        re.find_all(b"y", &mut matches, 5).unwrap();
        assert_eq!(values(&matches), [[("".to_string(), "y".to_string()), ("b".to_string(), "y".to_string())]]);
    }

    #[test]
    fn bytes_not_text() {
        let re = Single::new(r"(\xff+)").unwrap();
        assert_eq!(re.find_ranges(b"a\xff\xffb\xff"), [(1, 3), (4, 5)]);
        assert!(!re.has_match(b"abc"));
    }

    #[test]
    fn substitution() {
        let quotes = Single::new(r#"\"|\'|\*"#).unwrap();
        assert_eq!(quotes.sub(b"se'le\"ct *", b""), b"select ");
        assert_eq!(quotes.sub(b"a'b", b" "), b"a b");
        assert_eq!(quotes.sub(b"plain", b""), b"plain");
        // an expression that can match nothing still terminates
        let empty = Single::new("x*").unwrap();
        assert_eq!(empty.sub(b"axxb", b"-"), b"-a--b-");
    }

    #[test]
    fn an_expression_that_cannot_finish_counts_as_a_match() {
        let re = Single::new(r#"(('|")+\s*(or|and)\s+\d)"#).unwrap();
        let mut matches = Vec::new();
        assert_eq!(re.find_all(br#"x" or 1"#, &mut matches, 5), Ok(1));
        assert!(!re.has_match(br#"x" ok"#));

        let padded = [&[b'"'; 20_000][..], b"x"].concat();
        assert!(re.has_match(&padded));
        assert!(!re.has_sure_match(&padded));
        assert_eq!(re.find_all(&padded, &mut matches, 5), Err(0));
    }
}
