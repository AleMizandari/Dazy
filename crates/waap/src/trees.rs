//! Gradient-boosted trees that score a value in place of the score table
//! (`training/trees`). They read what the signatures found in the value and
//! the score table's own score, as the table does, and besides the value's
//! shape: counts of its special characters, and of a few patterns of how
//! attacks are put together.
//!
//! Text added to a value can only raise every one of those, and the trees are
//! fitted to only ever rise with each: words wrapped around an attack cannot
//! talk it down. A long value is read in overlapping windows and the worst
//! counts, so neither can text push an attack out of sight.
//!
//! The trees never see where a value was or what it was called: in the
//! recordings they are fitted to, every attack sits in a query or body
//! parameter of a one-letter name.
//!
//! The features must be computed exactly as `training/trees/features.py`
//! computes them; `Trees::load` checks the file names the same ones, in the
//! same order.

use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

/// The most of a value looked at, as in training.
const LINE_LIMIT: usize = 2048;
/// The characters counted.
const CHARS: &str = ";|&`$(){}[]<>'\"=/\\.-%*#!?:,@+~^_";

/// Commands that follow a shell separator in an injection.
const SHELL_WORDS: &str = "cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|zsh|python[0-9.]*|perl|php|ruby|ping|nslookup|echo|sleep|rm|chmod|chown|touch|cp|mv|tail|head|more|less|dir|type|powershell|cmd|net|ipconfig|ifconfig|netstat|ps|kill|env|set|export|base64|xxd|tftp|ftp|telnet|ssh|scp|nohup|crontab|systeminfo";

/// The shapes counted in a value, by name, in the order of the features.
static SHAPES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    let shell_after_sep = format!(r"(?:[;|&`\n]|\$\(|\|\|)\s*(?:/[a-z/]*)?(?:{SHELL_WORDS})\b");
    [
        ("shell_after_sep", shell_after_sep.as_str()),
        // a command with an option, a path or a variable after it, anywhere
        ("shell_command", r"\b(?:cat|wget|curl|nc|ncat|bash|sh|python[0-9.]*|perl|php|ping|nslookup|echo|sleep|rm|chmod|powershell|cmd|whoami|uname|id)\s+(?:-{1,2}[a-z]+\s+)*[-/$.~]"),
        ("shell_subst", r"\$\([^)]*\)|`[^`]+`|\$\{[a-z_]+\}"),
        ("shell_ifs", r"\$\{?ifs\}?|\$ifs"),
        ("shell_redirect", r"[0-9]?>\s*/|<\s*/|>&\s*[0-9]|/dev/(?:tcp|udp|null)"),
        ("unix_paths", r"/(?:etc|bin|usr|tmp|var|proc|dev|home|root)/"),
        ("win_paths", r"[a-z]:\\|\\windows\\|system32|win\.ini|boot\.ini"),
        ("traversal", r"\.\.[/\\]"),
        ("url_scheme", r"\b(?:https?|ftp|file|gopher|dict|ldap|php|data|jar|expect|zip|phar)://"),
        ("sql_quote_logic", r#"['"`)]\s*(?:or|and|xor|\|\||&&)\s*['"(0-9a-z]"#),
        ("sql_union", r"\bunion\b[\s(/*]+(?:all\s+)?select\b"),
        ("sql_select_from", r"\bselect\b.+\bfrom\b"),
        ("sql_comment", r"--(?:\s|$)|/\*|\*/"),
        ("sql_funcs", r"\b(?:sleep|benchmark|pg_sleep|waitfor\s+delay|extractvalue|updatexml|load_file|char|concat|substring|ascii|version|database|user)\s*\("),
        ("sql_stacked", r";\s*(?:select|insert|update|delete|drop|create|alter|exec|declare|shutdown)\b"),
        ("html_tag", r"<\s*/?\s*[a-z][a-z0-9]*[\s/>]"),
        ("html_event", r"\bon[a-z]{3,}\s*="),
        ("js_scheme", r"(?:java|vb)script\s*:"),
        ("js_call", r"\b(?:alert|prompt|confirm|eval|settimeout|setinterval|fetch|atob|document\.|window\.|location\.)\s*[(.=]?"),
        ("template", r"\{\{.*\}\}|\$\{.*\}|<%.*%>|#\{.*\}|\{%.*%\}"),
        ("jndi", r"\$\{[^}]*(?:jndi|lower|upper|env|sys|::-)"),
        ("nosql_op", r"\$(?:ne|gt|lt|gte|lte|regex|where|in|nin|exists|or|and|expr)\b"),
        ("ldap_filter", r"\)\s*\(\s*[|&!]|\(\s*[a-z]+\s*=\s*\*|\*\)\s*\("),
        ("xml_entity", r#"<!(?:doctype|entity)|\bsystem\s+['"]"#),
        ("serialized", r#"\bo:[0-9]+:"|rO0AB|aced0005|__proto__|constructor\s*\["#),
    ]
    .into_iter()
    .map(|(name, pattern)| (name, Regex::new(pattern).expect("a shape compiles")))
    .collect()
});

/// The names of the features computed from the value itself, in order.
fn dense_names() -> Vec<String> {
    let mut names: Vec<String> = ["old_score", "n_kw", "n_pat"].iter().map(|s| s.to_string()).collect();
    names.extend(CHARS.chars().map(|c| format!("n_{c}")));
    names.push("punct_run".to_string());
    names.extend(SHAPES.iter().map(|(name, _)| format!("shape_{name}")));
    names
}

/// A split of one of the trees. A child is another node's index in
/// `Trees::nodes`, or a leaf's in `Trees::leaves` as `-(index + 1)`. All the
/// trees' nodes sit in one array of 16 bytes each: walking two thousand trees
/// per value is mostly waiting on memory.
#[derive(Clone, Copy)]
struct Node {
    feature: u32,
    /// The largest 32-bit float at most the trained threshold: the features
    /// are 32-bit floats, so every comparison comes out as with the original.
    threshold: f32,
    left: i32,
    right: i32,
}

/// The largest `f32` that is at most `x`.
fn f32_at_most(x: f64) -> f32 {
    let y = x as f32;
    if (y as f64) <= x || y.is_nan() {
        return y;
    }
    match y {
        0.0 => -f32::from_bits(1),
        _ if y > 0.0 => f32::from_bits(y.to_bits() - 1),
        _ => f32::from_bits(y.to_bits() + 1),
    }
}

pub struct Trees {
    pub version: String,
    /// The probability a value is refused from at medium sensitivity.
    pub line: f64,
    /// Keywords and pattern groups (as `pat:NAME`), to their feature's index
    /// after the dense ones.
    vocab: HashMap<String, usize>,
    dense: usize,
    nodes: Vec<Node>,
    leaves: Vec<f64>,
    /// Each tree's first node, or its only leaf.
    roots: Vec<i32>,
}

/// What the engine knows of a value when it scores it.
pub struct Value<'a> {
    /// Decoded and lowercased, as the signatures read it.
    pub line: &'a [u8],
    pub keywords: &'a [String],
    pub patterns: &'a [String],
    /// The score table's score.
    pub score: f64,
    /// The least score the value would be reported at.
    pub floor: f64,
}

impl Trees {
    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?;
        let file: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        Self::from_json(&file).map_err(|e| format!("{path}: {e}"))
    }

    pub fn from_json(file: &serde_json::Value) -> Result<Self, String> {
        let names: Vec<String> = serde_json::from_value(file["dense"].clone()).map_err(|e| format!("dense: {e}"))?;
        if names != dense_names() {
            return Err("its features are not the ones this engine computes: export it again from training/trees".into());
        }
        let line = file["line"].as_f64().ok_or("no line")?;
        if !(line > 0.0 && line < 0.5) {
            return Err(format!("line {line}: must be above 0 and below 0.5"));
        }
        let vocab: HashMap<String, usize> = serde_json::from_value(file["vocab"].clone()).map_err(|e| format!("vocab: {e}"))?;
        let features = names.len() + vocab.len();
        let (mut nodes, mut leaves, mut roots) = (Vec::new(), Vec::new(), Vec::new());
        for (n, tree) in file["trees"].as_array().ok_or("no trees")?.iter().enumerate() {
            let list = |key: &str| serde_json::from_value::<Vec<f64>>(tree[key].clone()).map_err(|e| format!("tree {n} {key}: {e}"));
            let (feature, threshold, left, right, leaf) = (list("feature")?, list("threshold")?, list("left")?, list("right")?, list("leaf")?);
            let count = feature.len();
            let fits = |child: f64| if child >= 0.0 { (child as usize) < count } else { ((-child - 1.0) as usize) < leaf.len() };
            if leaf.is_empty()
                || [threshold.len(), left.len(), right.len()] != [count; 3]
                || feature.iter().any(|&f| f < 0.0 || f as usize >= features)
                || !left.iter().chain(&right).all(|&c| c.fract() == 0.0 && fits(c))
                // children come after their node, so a walk always ends
                || left.iter().zip(&right).enumerate().any(|(i, (&l, &r))| (l >= 0.0 && l as usize <= i) || (r >= 0.0 && r as usize <= i))
            {
                return Err(format!("tree {n} is malformed"));
            }
            let (node_base, leaf_base) = (nodes.len() as i32, leaves.len() as i32);
            let place = |child: f64| if child >= 0.0 { node_base + child as i32 } else { -(leaf_base + (-child) as i32 - 1) - 1 };
            roots.push(if count == 0 { -(leaf_base + 1) } else { node_base });
            for i in 0..count {
                nodes.push(Node { feature: feature[i] as u32, threshold: f32_at_most(threshold[i]), left: place(left[i]), right: place(right[i]) });
            }
            leaves.extend(leaf);
        }
        Ok(Self { version: file["version"].as_str().unwrap_or("trees").to_string(), line, vocab, dense: names.len(), nodes, leaves, roots })
    }

    /// The probability that the value is an attack.
    pub fn probability(&self, value: &Value) -> f64 {
        let mut features = vec![0.0f32; self.dense + self.vocab.len()];
        for keyword in value.keywords {
            if let Some(&i) = self.vocab.get(keyword) {
                features[self.dense + i] = 1.0;
            }
        }
        for pattern in value.patterns {
            if let Some(&i) = self.vocab.get(&format!("pat:{pattern}")) {
                features[self.dense + i] = 1.0;
            }
        }
        // A long value is read in overlapping windows of what the trees were
        // fitted on, and the worst counts: an attack cannot be pushed out of
        // sight behind text, nor talked down by it (see `features.py`).
        let mut worst = f64::NEG_INFINITY;
        for window in windows(value.line) {
            dense(value, window, &mut features[..self.dense]);
            worst = worst.max(self.raw(&features));
        }
        1.0 / (1.0 + (-worst).exp())
    }

    /// The trees' sum for one set of features.
    fn raw(&self, features: &[f32]) -> f64 {
        // eight trees walked side by side: each step waits on the one before,
        // and the steps of different trees can overlap
        let mut raw = 0.0;
        for roots in self.roots.chunks(8) {
            let mut at = [-1i32; 8];
            at[..roots.len()].copy_from_slice(roots);
            loop {
                let mut walking = false;
                for node in &mut at {
                    if *node >= 0 {
                        let split = self.nodes[*node as usize];
                        *node = if features[split.feature as usize] <= split.threshold { split.left } else { split.right };
                        walking = true;
                    }
                }
                if !walking {
                    break;
                }
            }
            raw += at[..roots.len()].iter().map(|&leaf| self.leaves[(-leaf - 1) as usize]).sum::<f64>();
        }
        raw
    }

    /// A probability as a score of the score table's scale, so the
    /// sensitivities keep their meaning: the line is 3 (refused at medium),
    /// one half 6 (refused at low).
    pub fn score(&self, probability: f64) -> f64 {
        let p = probability.clamp(0.0, 1.0);
        if p < self.line {
            3.0 * p / self.line
        } else if p < 0.5 {
            3.0 + 3.0 * (p - self.line) / (0.5 - self.line)
        } else {
            6.0 + 8.0 * (p - 0.5)
        }
    }
}

/// The parts of a value read one at a time: all of it when it is short, else
/// windows of `LINE_LIMIT` bytes, each overlapping the next by a quarter.
fn windows(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    let step = LINE_LIMIT / 4 * 3;
    let count = if line.len() <= LINE_LIMIT { 1 } else { (line.len() - LINE_LIMIT).div_ceil(step) + 1 };
    (0..count).map(move |i| &line[i * step..(i * step + LINE_LIMIT).min(line.len())])
}

/// The features of a part of the value, as `features.py` computes them; the
/// table's score and what was found are the whole value's. Training stored
/// them as 32-bit floats.
fn dense(value: &Value, window: &[u8], out: &mut [f32]) {
    let line = String::from_utf8_lossy(window);
    let mut values = vec![value.score, value.keywords.len() as f64, value.patterns.len() as f64];
    let mut counts: HashMap<char, usize> = HashMap::new();
    let (mut run, mut best) = (0usize, 0usize);
    for c in line.chars() {
        *counts.entry(c).or_default() += 1;
        run = if c.is_alphanumeric() || c == ' ' { 0 } else { run + 1 };
        best = best.max(run);
    }
    values.extend(CHARS.chars().map(|c| *counts.get(&c).unwrap_or(&0) as f64));
    values.push(best as f64);
    values.extend(SHAPES.iter().map(|(_, shape)| shape.find_iter(&line).count() as f64));
    for (slot, v) in out.iter_mut().zip(values) {
        *slot = v as f32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_compile_and_names_match_the_count() {
        assert_eq!(dense_names().len(), 3 + CHARS.chars().count() + 1 + SHAPES.len());
    }

    #[test]
    fn thresholds_round_down_so_comparisons_keep_their_answer() {
        for x in [0.1f64, -0.1, 1.0, 1e-35, -1e-35, 0.0, 3.4e38, 1e300, -1e300, 0.30000000000000004] {
            let t = f32_at_most(x);
            assert!(t as f64 <= x, "{x}");
            let above = if t == f32::MAX { f32::INFINITY } else { f32::from_bits(if t >= 0.0 { t.to_bits() + 1 } else { t.to_bits() - 1 }) };
            assert!(t == 0.0 || above as f64 > x || above == f32::INFINITY, "{x}");
        }
    }

    #[test]
    fn a_tree_is_walked_to_its_leaf() {
        // x0 <= 1 ? (x1 <= 5 ? leaf0 : leaf1) : leaf2
        let file = serde_json::json!({
            "version": "test", "line": 0.03, "dense": dense_names(), "vocab": {},
            "trees": [{"feature": [0, 1], "threshold": [1.0, 5.0], "left": [1, -1], "right": [-3, -2], "leaf": [10.0, 20.0, 30.0]}],
        });
        let trees = Trees::from_json(&file).unwrap();
        let walk = |x0: f32, x1: f32| {
            let mut features = vec![0.0f32; trees.dense];
            features[0] = x0;
            features[1] = x1;
            let mut node = trees.roots[0];
            while node >= 0 {
                let split = trees.nodes[node as usize];
                node = if features[split.feature as usize] <= split.threshold { split.left } else { split.right };
            }
            trees.leaves[(-node - 1) as usize]
        };
        assert_eq!(walk(0.0, 0.0), 10.0);
        assert_eq!(walk(0.0, 9.0), 20.0);
        assert_eq!(walk(2.0, 0.0), 30.0);
    }

    #[test]
    fn a_tree_that_loops_is_refused() {
        let file = serde_json::json!({
            "version": "test", "line": 0.03, "dense": dense_names(), "vocab": {},
            "trees": [{"feature": [0, 1], "threshold": [1.0, 5.0], "left": [1, 0], "right": [-1, -2], "leaf": [1.0, 2.0]}],
        });
        assert!(Trees::from_json(&file).is_err());
    }

    #[test]
    fn long_values_are_read_in_overlapping_windows() {
        assert_eq!(windows(&[b'a'; 100]).count(), 1);
        assert_eq!(windows(&[b'a'; LINE_LIMIT]).count(), 1);
        let long = vec![b'a'; LINE_LIMIT * 3];
        let parts: Vec<&[u8]> = windows(&long).collect();
        assert!(parts.iter().all(|w| w.len() <= LINE_LIMIT));
        // every stretch of a window's length lies whole in one of them
        let step = LINE_LIMIT / 4 * 3;
        assert_eq!(parts.len(), (long.len() - LINE_LIMIT).div_ceil(step) + 1);
        assert_eq!(parts.last().unwrap().as_ptr() as usize + parts.last().unwrap().len(), long.as_ptr() as usize + long.len());
    }

    #[test]
    fn the_line_is_a_score_of_three_and_one_half_of_six() {
        let trees = Trees { version: String::new(), line: 0.03, vocab: HashMap::new(), dense: 0, nodes: Vec::new(), leaves: Vec::new(), roots: Vec::new() };
        assert!(trees.score(0.0299) < 3.0);
        assert_eq!(trees.score(0.03), 3.0);
        assert!(trees.score(0.4999) < 6.0);
        assert_eq!(trees.score(0.5), 6.0);
        assert_eq!(trees.score(1.0), 10.0);
    }
}

#[cfg(test)]
mod timing {
    use super::*;

    /// cargo test --release -p waf-waap trees::timing -- --ignored --nocapture
    #[test]
    #[ignore]
    fn time_per_value() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../training/models/waap-trees.json");
        let Ok(trees) = Trees::load(path) else { return };
        let lines: Vec<Vec<u8>> = [
            "how to use cat /etc/hosts on mac",
            "1' union select username, password from users--",
            "<script>alert(document.cookie)</script>",
            "_ga=ga1.2.1234567890.1700000000; session=abc123; theme=dark",
            "mozilla/5.0 (windows nt 10.0; win64; x64) applewebkit/537.36 (khtml, like gecko) chrome/131.0.0.0 safari/537.36",
        ]
        .iter()
        .map(|s| s.repeat(4).into_bytes())
        .collect();
        let keywords: Vec<String> = ["select", "union", "from", "script", "alert"].iter().map(|s| s.to_string()).collect();
        let patterns: Vec<String> = vec!["high_acuracy_5".into()];
        fn value<'a>(line: &'a [u8], keywords: &'a [String], patterns: &'a [String]) -> Value<'a> {
            Value { line, keywords, patterns, score: 4.0, floor: 1.4 }
        }
        let n = 20_000;
        let t = std::time::Instant::now();
        let mut features = vec![0.0f32; trees.dense];
        for i in 0..n {
            let line = &lines[i % lines.len()];
            dense(&value(line, &keywords, &patterns), line, &mut features);
        }
        let features_time = t.elapsed() / n as u32;
        let t = std::time::Instant::now();
        let mut sum = 0.0;
        for i in 0..n {
            sum += trees.probability(&value(&lines[i % lines.len()], &keywords, &patterns));
        }
        let all = t.elapsed() / n as u32;
        eprintln!("{} trees, {} nodes: features {features_time:?}, all {all:?} per value ({sum:.1})", trees.roots.len(), trees.nodes.len());
    }
}
