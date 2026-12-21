//! Learns the score table.
//!
//! The engine scores a value from the keywords the signatures found in it. With
//! a linear table (`waap_clib/WaapScores.cc`, `calcLogisticRegressionScore`) the
//! score is ten times the logistic function of
//!
//!     intercept + log_nnz_coef * ln(terms + 1) + sum of the terms' coefficients
//!
//! where the terms are the keywords and, the keywords being sorted, each pair of
//! neighbours. A keyword the table does not list counts 0.3 and a pair 0.8.
//!
//! The coefficients are fitted so that values of ordinary requests land below
//! the score a request is refused at on medium sensitivity, and the value that
//! carries an attack lands above the one it is refused at on low sensitivity.
//! Which value of an attack request carries the attack is not recorded: it is
//! taken to be the one the current table scores highest, and chosen again each
//! round.
//!
//! The recordings hold a few kinds of attack. A keyword they never show keeps
//! what the base model knows about it: its coefficient starts from the base
//! model's score, on the scale found by comparing the two where there is
//! evidence for both, and is moved from there only by evidence.
//!
//! Two switches in the environment are for experiments. `WITHOUT=file` fits as
//! if that file of attacks had not been recorded, which shows what is left of
//! the detection of a kind of attack nobody recorded. `TRY=a:k,a:k` fits once
//! for each pair of `ATTACK_WEIGHT` and `KIND_WEIGHT` and reports each.
//!
//! No coefficient is negative. A keyword that made a value look more ordinary
//! could be added to an attack to get it through.

use crate::data::Source;
use crate::{each_source, inspect};
use serde_json::{json, Value};
use std::collections::HashMap;
use waf_waap::model::Model;
use waf_waap::scores::{self, KeywordType};

/// Scores are refused from 3 on medium sensitivity and from 6 on low: as the
/// sum inside the logistic function, ln(0.3/0.7) and ln(0.6/0.4).
const ORDINARY_BELOW: f64 = -0.8473;
const ATTACK_ABOVE: f64 = 0.4055;
/// How far past those a value should land before it stops mattering.
const MARGIN: f64 = 1.0;
/// A pair gets a coefficient of its own when it was seen this often.
const PAIR_SUPPORT: f64 = 3.0;
const ROUNDS: usize = 4;
/// What a missed attack costs, in ordinary values wrongly refused.
const ATTACK_WEIGHT: f64 = 10.0;
/// The most a rare kind of attack is counted up, and a common one down.
const KIND_WEIGHT: f64 = 2.0;
const STEPS: usize = 600;
const SHRINK: f64 = 1e-4;

/// A distinct set of keywords, as found in some value.
struct Example {
    keywords: Vec<String>,
    /// The least score a value with these keywords was ever reported at.
    floor: f64,
    /// Score by the base model.
    base_score: f64,
    /// Values of ordinary requests with these keywords.
    ordinary: f64,
    /// Attack requests this is the carrying value of, this round.
    attack: f64,
    /// Indices of the fitted coefficients among its terms.
    terms: Vec<usize>,
    /// What its other terms add: pairs too rare to have their own coefficient.
    fixed: f64,
}

impl Example {
    fn count(&self) -> f64 {
        (self.keywords.len() * 2).saturating_sub(1) as f64
    }
}

/// The pairs the engine forms: neighbours among the sorted keywords.
fn pairs(keywords: &[String]) -> impl Iterator<Item = String> + '_ {
    keywords
        .windows(2)
        .map(|pair| format!("{} {}", pair[0], pair[1]))
}

struct Table {
    /// Keywords and pairs with a coefficient, and whether each is a pair.
    names: Vec<(String, bool)>,
    coef: Vec<f64>,
    /// What each coefficient is without evidence.
    prior: Vec<f64>,
    intercept: f64,
    nnz: f64,
}

impl Table {
    fn sum(&self, example: &Example) -> f64 {
        self.intercept
            + self.nnz * (example.count() + 1.0).ln()
            + example.fixed
            + example.terms.iter().map(|t| self.coef[*t]).sum::<f64>()
    }
}

fn logistic(x: f64) -> f64 {
    1.0 / (1.0 + (-x).exp())
}

/// What the engine found in the requests that are fitted to.
struct Extracted {
    examples: Vec<Example>,
    /// The requests fitted to, and the held-out ones.
    parts: [Part; 2],
}

#[derive(Default)]
struct Part {
    attacks: Vec<Attack>,
    /// Per ordinary request with any scored value: its examples.
    ordinary: Vec<Vec<usize>>,
    ordinary_requests: usize,
}

struct Attack {
    /// The examples its values are.
    values: Vec<usize>,
    /// The score of a detection outside the score table, or 0.
    certain: f64,
    /// How much it counts: kinds of attack with few recordings count more each.
    weight: f64,
    /// Index of the file it is from.
    kind: usize,
}

fn extract(model: &Model, sources: &[Source]) -> Result<Extracted, String> {
    let tuning = crate::tuning();
    // per source, per request: the scored values, the certain score, held out or not
    let found = each_source(sources, |source| {
        let requests = source.read()?;
        let held_out = source.held_out(&requests);
        Ok(requests
            .iter()
            .zip(held_out)
            .map(|(request, held)| (inspect(model, &tuning, request, true), held))
            .map(|(seen, held)| (seen.scored, seen.certain, held))
            .collect::<Vec<_>>())
    })?;

    let mut out = Extracted {
        examples: Vec::new(),
        parts: Default::default(),
    };
    let mut index: HashMap<Vec<String>, usize> = HashMap::new();
    for (kind, (source, requests)) in sources.iter().zip(found).enumerate() {
        for (scored, certain, held) in requests {
            let mut ids = Vec::with_capacity(scored.len());
            for value in scored {
                let id = *index.entry(value.keywords.clone()).or_insert_with(|| {
                    out.examples.push(Example {
                        keywords: value.keywords,
                        floor: value.floor,
                        base_score: value.score,
                        ordinary: 0.0,
                        attack: 0.0,
                        terms: Vec::new(),
                        fixed: 0.0,
                    });
                    out.examples.len() - 1
                });
                let example = &mut out.examples[id];
                example.floor = example.floor.min(value.floor);
                if !source.attacks && !held {
                    example.ordinary += 1.0;
                }
                ids.push(id);
            }
            let part = &mut out.parts[usize::from(held)];
            if source.attacks {
                part.attacks.push(Attack {
                    values: ids,
                    certain,
                    weight: 1.0,
                    kind,
                });
            } else {
                part.ordinary_requests += 1;
                if !ids.is_empty() || certain > 0.0 {
                    part.ordinary.push(ids);
                }
            }
        }
    }

    Ok(out)
}

/// Sets what each attack counts. Every kind counts the same in total, within
/// bounds: the recordings hold a hundred times more of one kind than of another.
fn weigh(attacks: &mut [Attack], attack_weight: f64, kind_weight: f64) {
    let mut of_kind: HashMap<usize, f64> = HashMap::new();
    attacks
        .iter()
        .for_each(|a| *of_kind.entry(a.kind).or_default() += 1.0);
    let even = attacks.len() as f64 / of_kind.len().max(1) as f64;
    attacks
        .iter_mut()
        .for_each(|a| a.weight = (even / of_kind[&a.kind]).clamp(1.0 / kind_weight, kind_weight));
    let total: f64 = attacks.iter().map(|a| a.weight).sum();
    let scale = attack_weight * attacks.len() as f64 / total;
    attacks.iter_mut().for_each(|a| a.weight *= scale);
}

/// Gives every keyword, and every pair seen often enough, a coefficient; and
/// every keyword and pair of the base model, seen or not. Returns their names,
/// and whether each is a pair.
fn lay_out(
    examples: &mut [Example],
    attacks: &[Attack],
    base: &HashMap<String, (f64, bool)>,
) -> Vec<(String, bool)> {
    // an attack request counts for each of its values here: any may carry it
    let mut seen = vec![0.0; examples.len()];
    for attack in attacks {
        attack.values.iter().for_each(|id| seen[*id] += 1.0);
    }
    let mut support: HashMap<String, f64> = HashMap::new();
    for (example, in_attacks) in examples.iter().zip(&seen) {
        for pair in pairs(&example.keywords) {
            *support.entry(pair).or_default() += example.ordinary + in_attacks;
        }
    }
    let mut names = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for example in examples.iter_mut() {
        example.terms.clear();
        example.fixed = 0.0;
        let singles = example.keywords.iter().map(|k| (k.clone(), false));
        let doubles: Vec<String> = pairs(&example.keywords).collect();
        for (name, pair) in singles.chain(doubles.into_iter().map(|p| (p, true))) {
            if pair && support[&name] < PAIR_SUPPORT && !base.contains_key(&name) {
                example.fixed += scores::DEFAULT_COMBI_COEF;
                continue;
            }
            let term = *index.entry(name.clone()).or_insert_with(|| {
                names.push((name, pair));
                names.len() - 1
            });
            example.terms.push(term);
        }
    }
    let mut unseen: Vec<(String, bool)> = base
        .iter()
        .filter(|(name, _)| !index.contains_key(*name))
        .map(|(name, (_, pair))| (name.clone(), *pair))
        .collect();
    unseen.sort();
    names.extend(unseen);
    names
}

/// The line through (base score, fitted coefficient) over the terms attacks
/// gave evidence for: what a base score is worth as a coefficient.
fn scale(table: &Table, examples: &[Example], base: &HashMap<String, (f64, bool)>) -> (f64, f64) {
    let mut evidence = vec![0.0; table.names.len()];
    for example in examples {
        example
            .terms
            .iter()
            .for_each(|t| evidence[*t] += example.attack);
    }
    let (mut n, mut sx, mut sy, mut sxx, mut sxy) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for (i, (name, _)) in table.names.iter().enumerate() {
        let Some((score, _)) = base.get(name) else {
            continue;
        };
        if evidence[i] < 5.0 {
            continue;
        }
        let w = evidence[i].min(100.0);
        let (x, y) = (*score, table.coef[i]);
        n += w;
        sx += w * x;
        sy += w * y;
        sxx += w * x * x;
        sxy += w * x * y;
    }
    let spread = n * sxx - sx * sx;
    if spread <= 0.0 {
        return (0.0, scores::DEFAULT_KEYWORD_COEF);
    }
    let slope = ((n * sxy - sx * sy) / spread).max(0.0);
    (slope, (sy - slope * sx) / n)
}

/// Fits a table to the examples and these attacks.
fn train(
    examples: &mut [Example],
    attacks: &[Attack],
    base: &HashMap<String, (f64, bool)>,
) -> Table {
    let names = lay_out(examples, attacks, base);
    let flat = vec![scores::DEFAULT_KEYWORD_COEF; names.len()];
    let mut table = Table {
        coef: flat.clone(),
        prior: flat,
        names,
        intercept: -3.0,
        nnz: 0.0,
    };
    // first without the base model's knowledge, to find its scale; then with it
    for with_base in [false, true] {
        if with_base {
            let (slope, offset) = scale(&table, examples, base);
            eprintln!("  a base score s is worth a coefficient of {slope:.3} s {offset:+.3}");
            for (i, (name, _)) in table.names.iter().enumerate() {
                if let Some((score, _)) = base.get(name) {
                    table.prior[i] = (slope * score + offset).max(0.0);
                }
            }
            table.coef.clone_from(&table.prior);
        }
        for round in 0..ROUNDS {
            choose_carriers(
                (with_base || round > 0).then_some(&table),
                examples,
                attacks,
            );
            descend(&mut table, examples);
        }
    }
    table
}

/// Marks, for each attack request, the value the table scores highest.
fn choose_carriers(table: Option<&Table>, examples: &mut [Example], attacks: &[Attack]) {
    examples.iter_mut().for_each(|e| e.attack = 0.0);
    // one a detection outside the table catches anyway needs nothing from it
    for attack in attacks.iter().filter(|a| a.certain < 6.0) {
        let score = |id: &usize| table.map_or(examples[*id].base_score, |t| t.sum(&examples[*id]));
        if let Some(best) = attack
            .values
            .iter()
            .max_by(|a, b| score(a).total_cmp(&score(b)))
        {
            examples[*best].attack += attack.weight;
        }
    }
}

/// Fits the coefficients to the examples as they are marked now.
fn descend(table: &mut Table, examples: &[Example]) {
    let weight: f64 = examples.iter().map(|e| e.ordinary + e.attack).sum();
    // Adam, on everything at once: the examples are few once equal ones are merged
    let size = table.coef.len() + 2;
    let (mut mean, mut spread) = (vec![0.0; size], vec![0.0; size]);
    for step in 1..=STEPS {
        let mut slope = vec![0.0; size];
        for example in examples {
            let sum = table.sum(example);
            // pushed down while above the ordinary mark, up while below the attack mark
            let push = example.ordinary * logistic(sum - ORDINARY_BELOW + MARGIN)
                - example.attack * logistic(ATTACK_ABOVE + MARGIN - sum);
            if push == 0.0 {
                continue;
            }
            example.terms.iter().for_each(|t| slope[*t] += push);
            slope[size - 2] += push;
            slope[size - 1] += push * (example.count() + 1.0).ln();
        }
        let rate = 0.05;
        for i in 0..size {
            let shrink = if i < table.coef.len() {
                SHRINK * (table.coef[i] - table.prior[i])
            } else {
                0.0
            };
            let g = slope[i] / weight + shrink;
            mean[i] = 0.9 * mean[i] + 0.1 * g;
            spread[i] = 0.999 * spread[i] + 0.001 * g * g;
            let change = rate * (mean[i] / (1.0 - 0.9f64.powi(step as i32)))
                / ((spread[i] / (1.0 - 0.999f64.powi(step as i32))).sqrt() + 1e-8);
            match i {
                i if i < table.coef.len() => table.coef[i] = (table.coef[i] - change).max(0.0),
                i if i == size - 2 => table.intercept -= change,
                _ => table.nnz = (table.nnz - change).max(0.0),
            }
        }
    }
}

/// Requests refused at low, medium and high sensitivity, going by the table.
fn refused(
    table: &Table,
    examples: &[Example],
    requests: impl Iterator<Item = (impl AsRef<[usize]>, f64)>,
) -> [usize; 3] {
    let mut refused = [0; 3];
    for (ids, certain) in requests {
        let worst = ids
            .as_ref()
            .iter()
            .map(|id| {
                (
                    10.0 * logistic(table.sum(&examples[*id])),
                    examples[*id].floor,
                )
            })
            .filter(|(score, floor)| score >= floor)
            .map(|(score, _)| score)
            .fold(certain, f64::max);
        for (i, needed) in [6.0, 3.0, 1.0].into_iter().enumerate() {
            refused[i] += usize::from(worst >= needed);
        }
    }
    refused
}

/// The base model with its score table replaced.
fn write(base: &Value, table: &Table, examples: &[Example]) -> Value {
    let (mut ordinary, mut attack) = (vec![0u64; table.names.len()], vec![0u64; table.names.len()]);
    for example in examples {
        for term in &example.terms {
            ordinary[*term] += example.ordinary as u64;
            attack[*term] += example.attack as u64;
        }
    }
    let alone = |coef: f64| 10.0 * logistic(table.intercept + table.nnz * 2f64.ln() + coef);
    let mut entries: Vec<Value> = (0..table.names.len())
        .map(|i| {
            let (name, pair) = &table.names[i];
            json!({"key": name, "value": {
                "false_positives": ordinary[i],
                "true_positives": attack[i],
                // what the keyword scores by itself; never 0, which for a pair
                // would read as "not listed"
                "score": alone(table.coef[i]).max(0.01),
                "new_score": alone(table.coef[i]).max(0.01),
                "coef": table.coef[i],
                "type": if *pair { 2 } else { 1 },
            }})
        })
        .collect();
    entries.sort_by(|a, b| a["key"].as_str().cmp(&b["key"].as_str()));
    let stats = json!({
        "false_positives": examples.iter().map(|e| e.ordinary as u64).sum::<u64>(),
        "true_positives": examples.iter().map(|e| e.attack as u64).sum::<u64>(),
        "intercept": table.intercept,
        "log_nnz_coef": table.nnz,
    });
    let mut model = base.clone();
    let from = base["model_version"].as_str().unwrap_or("unknown");
    model["model_version"] = json!(format!("own-1 (signatures of open-appsec {from})"));
    model["notice"] = json!(
        "The signatures in this file are those of the open-appsec model named above: Copyright (C) 2022 Check Point Software Technologies Ltd., \
         licensed under the Apache License, Version 2.0. The scores were fitted to recorded traffic by waf-train; the file was changed in that."
    );
    model["waap_scores"] = json!({"version": 1, "scorePools": [
        {"key": scores::KEYWORDS_SCORE_POOL_BASE, "value": {"keyword_data": entries, "keyword_stats": stats}},
    ]});
    model
}

/// The score the engine gives these keywords with the written model.
fn engine_score(model: &Model, keywords: &[String]) -> f64 {
    let pool = scores::KEYWORDS_SCORE_POOL_BASE;
    let (mut score_array, mut coef_array, mut combinations) = (Vec::new(), Vec::new(), Vec::new());
    scores::calc_individual_keywords(
        &model.scores,
        pool,
        keywords,
        &mut score_array,
        &mut coef_array,
    );
    scores::calc_combinations(
        &model.scores,
        pool,
        keywords,
        &mut score_array,
        &mut coef_array,
        &mut combinations,
    );
    let stats = model.scores.get_snapshot_stats(pool);
    scores::calc_logistic_regression_score(
        &coef_array,
        stats.lin_model_intercept,
        stats.lin_model_nnz_coef,
    )
}

pub fn fit(base_path: &str, out_path: &str, sources: &[Source]) -> Result<(), String> {
    let text = std::fs::read_to_string(base_path).map_err(|e| format!("read {base_path}: {e}"))?;
    let mut base: Value = serde_json::from_str(&text).map_err(|e| format!("{base_path}: {e}"))?;
    crate::patch::apply(&mut base)?;
    let base_model = Model::from_json(&base).map_err(|e| format!("{base_path}: {e}"))?;

    let Extracted {
        mut examples,
        mut parts,
    } = extract(&base_model, sources)?;
    let base_scores: HashMap<String, (f64, bool)> = base_model
        .scores
        .entries(scores::KEYWORDS_SCORE_POOL_BASE)
        .filter(|(_, _, kind)| matches!(kind, KeywordType::Keyword | KeywordType::Combination))
        .filter_map(|(key, score, kind)| {
            Some((
                String::from_utf8(key.to_vec()).ok()?,
                (score, kind == KeywordType::Combination),
            ))
        })
        .collect();
    let silent = parts[0]
        .attacks
        .iter()
        .filter(|a| a.values.is_empty() && a.certain < 3.0)
        .count();
    eprintln!(
        "fitting to {} attack and {} ordinary requests: {} distinct keyword sets",
        parts[0].attacks.len(),
        parts[0].ordinary_requests,
        examples.len()
    );
    eprintln!("  {silent} attacks have no value the signatures find anything in: no score table can catch those");

    if let Ok(without) = std::env::var("WITHOUT") {
        let kept: Vec<Attack> = std::mem::take(&mut parts[0].attacks)
            .into_iter()
            .filter(|a| sources[a.kind].label() != without)
            .collect();
        parts[0].attacks = kept;
    }
    let tries: Vec<(f64, f64)> = match std::env::var("TRY") {
        Ok(list) => list
            .split(',')
            .filter_map(|t| t.split_once(':'))
            .filter_map(|(a, k)| Some((a.parse().ok()?, k.parse().ok()?)))
            .collect(),
        Err(_) => vec![(ATTACK_WEIGHT, KIND_WEIGHT)],
    };
    let mut table = None;
    for (attack_weight, kind_weight) in tries {
        eprintln!("attack weight {attack_weight}, kind weight {kind_weight}");
        weigh(&mut parts[0].attacks, attack_weight, kind_weight);
        let fitted = train(&mut examples, &parts[0].attacks, &base_scores);
        let table = table.insert(fitted);
        for (label, part) in [("fitted", &parts[0]), ("held out", &parts[1])] {
            let caught = refused(
                table,
                &examples,
                part.attacks.iter().map(|a| (&a.values, a.certain)),
            );
            let alarms = refused(
                table,
                &examples,
                part.ordinary.iter().map(|ids| (ids, 0.0)),
            );
            let share =
                |n: usize, of: usize| format!("{:.2}%", 100.0 * n as f64 / of.max(1) as f64);
            let (a, o) = (part.attacks.len(), part.ordinary_requests);
            eprintln!(
            "  {label:>8}: attacks caught {} / {} / {}, ordinary refused {} / {} / {} (low / medium / high sensitivity)",
            share(caught[0], a),
            share(caught[1], a),
            share(caught[2], a),
            share(alarms[0], o),
            share(alarms[1], o),
            share(alarms[2], o),
        );
            let mut kinds: std::collections::BTreeMap<usize, (usize, usize)> = Default::default();
            for attack in &part.attacks {
                let kind = kinds.entry(attack.kind).or_default();
                kind.0 += 1;
                kind.1 += refused(
                    table,
                    &examples,
                    std::iter::once((&attack.values, attack.certain)),
                )[1];
            }
            let kinds: Vec<String> = kinds
                .iter()
                .map(|(k, (n, caught))| {
                    format!(
                        "{} {:.1}%",
                        sources[*k].label(),
                        100.0 * *caught as f64 / *n as f64
                    )
                })
                .collect();
            eprintln!("            at medium, by kind: {}", kinds.join(", "));
        }
    }
    let table = table.ok_or("TRY: nothing to try")?;

    let written = write(&base, &table, &examples);
    // the engine must compute from the file what was computed here
    let model = Model::from_json(&written)?;
    for example in &examples {
        let (ours, engine) = (
            10.0 * logistic(table.sum(example)),
            engine_score(&model, &example.keywords),
        );
        if (ours - engine).abs() > 1e-6 {
            return Err(format!(
                "the engine scores {:?} {engine}, the fit {ours}",
                example.keywords
            ));
        }
    }
    let text = serde_json::to_string(&written).map_err(|e| e.to_string())?;
    std::fs::write(out_path, text).map_err(|e| format!("write {out_path}: {e}"))?;
    eprintln!(
        "wrote {out_path}: {} keywords and {} pairs, intercept {:.3}, log_nnz_coef {:.3}",
        table.names.iter().filter(|(_, pair)| !pair).count(),
        table.names.iter().filter(|(_, pair)| *pair).count(),
        table.intercept,
        table.nnz
    );
    Ok(())
}
