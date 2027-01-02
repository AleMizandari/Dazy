//! Corrections to the base model's signatures: places where an expression
//! matches something that cannot be the attack it is named for, or takes far
//! too long to find that it does not match. Each is
//! applied to every copy of the expression in the model, and it is an error
//! if one no longer applies: the base model has changed and the correction
//! needs another look.

use serde_json::Value;

/// (name of the group, text in its expression, what to put in its place)
const CORRECTIONS: [(&str, &str, &str); 3] = [
    // `;id=5` assigns a variable and `|id:` is a label: a command's name
    // directly followed by `=` or `:` runs nothing.
    ("os_cmd_high_acuracy_fast_reg_9", "(?!\\w)))", "(?![\\w=:])))"),
    ("os_cmd_high_acuracy_fast_regd6e8", "(vol|id|ls|dir)(?!\\w)|", "(vol|id|ls|dir)(?![\\w=:])|"),
    // `\w+` after `.*` finds nothing `\w` does not, and tries every length of
    // every word for it: 128 KB of letters after a brace took half a second.
    ("ssti_fast_reg_2", "{.*\\w+\\s*(", "{.*\\w\\s*("),
];

fn correct(value: &mut Value, group: &str, from: &str, to: &str, applied: &mut usize) {
    match value {
        Value::String(text) if text.contains(&format!("(?P<{group}>")) && text.contains(from) => {
            *text = text.replace(from, to);
            *applied += 1;
        }
        Value::Array(items) => items.iter_mut().for_each(|item| correct(item, group, from, to, applied)),
        Value::Object(fields) => fields.values_mut().for_each(|field| correct(field, group, from, to, applied)),
        _ => {}
    }
}

/// Applies the corrections to a model's signatures.
pub fn apply(model: &mut Value) -> Result<(), String> {
    for (group, from, to) in CORRECTIONS {
        let mut applied = 0;
        correct(&mut model["waap_signatures"], group, from, to, &mut applied);
        if applied == 0 {
            return Err(format!("the correction to {group} does not apply to this model"));
        }
    }
    Ok(())
}
