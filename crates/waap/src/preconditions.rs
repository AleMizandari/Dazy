//! Decides which signatures are worth running on a value. Port of
//! WaapRegexPreconditions.cc.
//!
//! The model lists, for most signatures, a literal that must be present for the
//! signature to have any chance of matching. One pass over the value with a
//! multi-pattern matcher finds those literals; only the signatures they enable
//! are then run. Some literals only count when not glued to a word character on
//! one side or the other, which the model expresses as extra entries with a
//! `_napre`, `_napost` or `_napost_napre` suffix.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// The word of signatures that have no precondition: always present.
pub const EMPTY_WORD: usize = 0;
/// Occurrences of one literal that are looked at; the last one stands for all the rest.
const MAX_OCCURRENCES: u8 = 3;

/// The words found in a value: one bit per word, walked in the words' order.
#[derive(Clone, Debug, PartialEq)]
pub struct WordSet {
    bits: Vec<u64>,
}

impl WordSet {
    fn new(words: usize) -> Self {
        Self { bits: vec![0; words.div_ceil(64)] }
    }

    fn insert(&mut self, word: usize) {
        self.bits[word / 64] |= 1 << (word % 64);
    }

    pub fn contains(&self, word: &usize) -> bool {
        self.bits.get(word / 64).is_some_and(|bits| bits & (1 << (word % 64)) != 0)
    }

    pub fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.bits.iter().enumerate().flat_map(|(i, &bits)| {
            let mut left = bits;
            std::iter::from_fn(move || {
                (left != 0).then(|| {
                    let bit = left.trailing_zeros() as usize;
                    left &= left - 1;
                    i * 64 + bit
                })
            })
        })
    }
}

#[derive(Default)]
struct Word {
    text: String,
    /// Variants of this word that also require a non-word neighbour.
    napre: Option<usize>,
    napost: Option<usize>,
    napost_napre: Option<usize>,
    /// For a variant: the word it is a variant of.
    base: Option<usize>,
    /// The word alone proves its signature; no regex needs to run.
    literal: bool,
}

struct Literal {
    word: usize,
    len: usize,
    literal: bool,
}

pub struct Preconditions {
    words: Vec<Word>,
    regex_to_word: HashMap<String, usize>,
    literal_regexes: HashSet<String>,
    /// Per word, the words it implies.
    implied: Vec<Vec<usize>>,
    /// Per word, the groups it is in: (group, how many different words it needs).
    groups: Vec<Vec<(usize, usize)>>,
    matcher: AhoCorasick,
    literals: Vec<Literal>,
}

fn is_word_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

fn per_word<T>(mut map: HashMap<usize, Vec<T>>, words: usize) -> Vec<Vec<T>> {
    (0..words).map(|word| map.remove(&word).unwrap_or_default()).collect()
}

impl Preconditions {
    /// Reads `preconditions` and `precondition_keys` from the model's signatures.
    pub fn new(signatures: &Value) -> Result<Self, String> {
        let rules = signatures["preconditions"].as_object().ok_or("model has no preconditions")?;
        let keys = signatures["precondition_keys"].as_array().ok_or("model has no precondition_keys")?;

        let mut words: Vec<Word> = Vec::new();
        let mut index: HashMap<String, usize> = HashMap::new();
        let mut register = |words: &mut Vec<Word>, text: &str| -> usize {
            *index.entry(text.to_string()).or_insert_with(|| {
                words.push(Word { text: text.to_string(), ..Default::default() });
                words.len() - 1
            })
        };
        register(&mut words, "");

        let mut regex_to_word = HashMap::new();
        let mut literal_regexes = HashSet::new();
        let mut implied: HashMap<usize, Vec<usize>> = HashMap::new();
        let mut groups: HashMap<usize, Vec<(usize, usize)>> = HashMap::new();

        for (text, actions) in rules {
            if text.is_empty() {
                continue;
            }
            let word = register(&mut words, text);
            if let Some(base) = text.strip_suffix("_napost_napre") {
                let base = register(&mut words, base);
                words[base].napost_napre = Some(word);
                words[word].base = Some(base);
            } else if let Some(base) = text.strip_suffix("_napost") {
                let base = register(&mut words, base);
                words[base].napost = Some(word);
                words[word].base = Some(base);
            } else if let Some(base) = text.strip_suffix("_napre") {
                let base = register(&mut words, base);
                words[base].napre = Some(word);
                words[word].base = Some(base);
            }

            for action in actions.as_array().into_iter().flatten() {
                let part = |i: usize| action[i].as_str();
                match (part(0), part(1), part(2)) {
                    (Some("regex"), Some(pattern), Some(flags)) => {
                        if regex_to_word.get(pattern).is_some_and(|known| *known != word) {
                            return Err(format!("signature '{pattern}' has two preconditions"));
                        }
                        if flags == "_noregex" {
                            literal_regexes.insert(pattern.to_string());
                            words[word].literal = true;
                        }
                        regex_to_word.insert(pattern.to_string(), word);
                    }
                    (Some("set"), Some(other), _) => {
                        let other = register(&mut words, other);
                        let list = implied.entry(word).or_default();
                        if !list.contains(&other) {
                            list.push(other);
                        }
                    }
                    (Some("and_condition"), Some(group), _) => {
                        // the group's name starts with how many of its words are needed
                        let digits: String = group.chars().take_while(char::is_ascii_digit).collect();
                        let needed: usize = digits.parse().map_err(|_| format!("and_condition '{group}' has no count"))?;
                        let entry = (register(&mut words, group), needed);
                        let list = groups.entry(word).or_default();
                        if !list.contains(&entry) {
                            list.push(entry);
                        }
                    }
                    _ => {}
                }
            }
        }

        let mut seen = HashSet::new();
        let mut literals = Vec::new();
        let mut patterns = Vec::new();
        for key in keys.iter().filter_map(Value::as_str).filter(|k| !k.is_empty()) {
            if !seen.insert(key) {
                continue;
            }
            let word = register(&mut words, key);
            let variant_is_literal = |v: Option<usize>| v.is_some_and(|v| words[v].literal);
            let w = &words[word];
            let literal = variant_is_literal(w.napre) || variant_is_literal(w.napost) || variant_is_literal(w.napost_napre);
            literals.push(Literal { word, len: key.len(), literal });
            patterns.push(key);
        }
        // A full DFA: more memory, but one table step per byte, and this scan
        // runs over every value
        let matcher = AhoCorasickBuilder::new()
            .kind(Some(aho_corasick::AhoCorasickKind::DFA))
            .ascii_case_insensitive(true)
            .build(&patterns)
            .map_err(|e| format!("precondition matcher: {e}"))?;

        let (implied, groups) = (per_word(implied, words.len()), per_word(groups, words.len()));
        Ok(Self { words, regex_to_word, literal_regexes, implied, groups, matcher, literals })
    }

    pub fn word_of_regex(&self, pattern: &str) -> usize {
        self.regex_to_word.get(pattern).copied().unwrap_or(EMPTY_WORD)
    }

    pub fn is_literal(&self, pattern: &str) -> bool {
        self.literal_regexes.contains(pattern)
    }

    /// The word's text, without a variant suffix.
    pub fn base_word(&self, word: usize) -> &str {
        &self.words[self.words[word].base.unwrap_or(word)].text
    }

    #[cfg(test)]
    fn word(&self, text: &str) -> usize {
        self.words.iter().position(|w| w.text == text).unwrap()
    }

    /// How many words there are, variants included.
    pub fn word_count(&self) -> usize {
        self.words.len()
    }

    fn add(&self, set: &mut WordSet, word: usize) {
        self.implied[word].iter().for_each(|implied| set.insert(*implied));
        set.insert(word);
    }

    /// The words present in a value, including everything they imply.
    pub fn scan(&self, value: &[u8]) -> WordSet {
        let mut set = WordSet::new(self.words.len());
        let mut seen = vec![0u8; self.literals.len()];

        for found in self.matcher.find_overlapping_iter(value) {
            let id = found.pattern().as_usize();
            let literal = &self.literals[id];
            if !literal.literal && seen[id] >= MAX_OCCURRENCES {
                continue;
            }
            // For the last occurrence looked at, and for single characters, the
            // neighbours are not examined: every variant is assumed present.
            let all = !literal.literal && (seen[id] == MAX_OCCURRENCES - 1 || literal.len == 1);
            seen[id] = if all { MAX_OCCURRENCES } else { seen[id].saturating_add(1) };

            let before = !all && found.start() > 0 && is_word_char(value[found.start() - 1]);
            let after = !all && found.end() < value.len() && is_word_char(value[found.end()]);
            let word = &self.words[literal.word];
            self.add(&mut set, literal.word);
            let mut add = |variant: Option<usize>| {
                if let Some(variant) = variant {
                    self.add(&mut set, variant);
                }
            };
            match (before, after) {
                (false, true) => add(word.napre),
                (true, false) => add(word.napost),
                (false, false) => {
                    add(word.napre);
                    add(word.napost);
                    add(word.napost_napre);
                }
                (true, true) => {}
            }
        }

        // Groups: implied once enough of their different words were found
        // a word is in a group at most once, so counting words counts different ones
        let mut members: Vec<(usize, usize)> = Vec::new();
        let mut complete = Vec::new();
        for word in set.iter() {
            for (group, needed) in &self.groups[word] {
                let found = match members.iter().position(|(g, _)| g == group) {
                    Some(at) => at,
                    None => {
                        members.push((*group, 0));
                        members.len() - 1
                    }
                };
                members[found].1 += 1;
                if members[found].1 == *needed {
                    complete.push(*group);
                }
            }
        }
        complete.into_iter().for_each(|group| set.insert(group));
        set.insert(EMPTY_WORD);
        set
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn model() -> Preconditions {
        Preconditions::new(&json!({
            "preconditions": {
                "": [["regex", "(?P<always>x+)", ""]],
                "select": [["regex", "(?P<kw>select\\s)", ""]],
                "union_napre": [["regex", "(?P<u>(?<!\\w)union)", ""]],
                "or_napost_napre": [["regex", "(?P<lit>or)", "_noregex"]],
                "sleep(": [["set", "fn_call"], ["and_condition", "2_timing"]],
                "benchmark(": [["and_condition", "2_timing"]],
                "fn_call": [["regex", "(?P<f>\\w+\\()", ""]],
                "2_timing": [["regex", "(?P<t>sleep|benchmark)", ""]],
            },
            "precondition_keys": ["select", "union", "or", "sleep(", "benchmark(", "select"],
        }))
        .unwrap()
    }

    fn found(p: &Preconditions, value: &str) -> Vec<String> {
        p.scan(value.as_bytes()).iter().map(|w| p.words[w].text.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect()
    }

    #[test]
    fn literals_enable_words() {
        let p = model();
        assert_eq!(found(&p, "nothing here"), [""]);
        assert_eq!(found(&p, "SeLeCt 1"), ["", "select"]);
        assert_eq!(p.word_of_regex("(?P<kw>select\\s)"), p.word("select"));
        assert_eq!(p.word_of_regex("(?P<always>x+)"), EMPTY_WORD);
        assert_eq!(p.word_of_regex("unknown"), EMPTY_WORD);
    }

    #[test]
    fn neighbours_decide_variants() {
        let p = model();
        // free on the left
        assert_eq!(found(&p, "1 union select"), ["", "select", "union", "union_napre"]);
        // glued to a word on the left
        assert_eq!(found(&p, "reunion"), ["", "union"]);
        // free on both sides
        assert!(found(&p, "1 or 1").contains(&"or_napost_napre".to_string()));
        assert!(!found(&p, "word").contains(&"or_napost_napre".to_string()));
        assert!(p.is_literal("(?P<lit>or)"));
        assert_eq!(p.base_word(p.word("or_napost_napre")), "or");
    }

    #[test]
    fn third_occurrence_stands_for_all() {
        let p = model();
        // glued every time, but from the third occurrence on nobody looks
        assert_eq!(found(&p, "reunion reunion"), ["", "union"]);
        assert_eq!(found(&p, "reunion reunion reunion"), ["", "union", "union_napre"]);
    }

    #[test]
    fn implied_words_and_groups() {
        let p = model();
        assert_eq!(found(&p, "sleep(5)"), ["", "fn_call", "sleep("]);
        assert_eq!(found(&p, "sleep(5) benchmark(1)"), ["", "2_timing", "benchmark(", "fn_call", "sleep("]);
    }
}
