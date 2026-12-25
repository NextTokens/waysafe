//! Checks a tool's input against the same schema that the model was given. The messages
//! go back to the model.

use serde_json::{Map, Value, json};
use waysafe_core::util::number;

/// Up to here a 64-bit float holds every whole number.
const LARGEST_EXACT: f64 = 9_007_199_254_740_991.0;

/// The input with defaults filled in, or everything that is wrong with it.
pub fn check(schema: &Value, input: &Value) -> Result<Value, String> {
    let mut issues = vec![];
    let checked = value(schema, Some(input), &mut issues);
    if issues.is_empty() { Ok(checked) } else { Err(issues.join("; ")) }
}

fn value(schema: &Value, input: Option<&Value>, issues: &mut Vec<String>) -> Value {
    let input = input.or(schema.get("default"));
    if let Some(options) = schema["enum"].as_array() {
        if let Some(input) = input.filter(|i| options.contains(i)) {
            return input.clone();
        }
        let options: Vec<String> = options.iter().map(Value::to_string).collect();
        issues.push(format!("needs one of {}", options.join(", ")));
        return Value::Null;
    }
    let expected = schema["type"].as_str().unwrap_or_default();
    match (expected, input) {
        ("string", Some(Value::String(text))) => {
            check_size(
                text.chars().count() as f64,
                schema,
                ["minLength", "maxLength"],
                Size::Characters,
                issues,
            );
            // The only pattern there is.
            if schema.get("pattern").is_some_and(|p| p == r"^\d+$")
                && (text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()))
            {
                issues.push("cursor must be the nextCursor value from a previous call".to_owned());
            }
            json!(text)
        }
        ("boolean", Some(Value::Bool(flag))) => json!(flag),
        ("number", Some(Value::Number(n))) => {
            let n = n.as_f64().unwrap_or_default();
            check_size(n, schema, ["minimum", "maximum"], Size::Number, issues);
            json!(n)
        }
        ("integer", Some(Value::Number(n))) => {
            let n = n.as_f64().unwrap_or_default();
            if n.fract() != 0.0 {
                issues.push("needs a whole number, got a fraction".to_owned());
                return Value::Null;
            }
            let safe = json!({ "minimum": -LARGEST_EXACT, "maximum": LARGEST_EXACT });
            check_size(n, &safe, ["minimum", "maximum"], Size::WholeNumber, issues);
            if n.abs() <= LARGEST_EXACT || schema["maximum"] != json!(LARGEST_EXACT as u64) {
                check_size(n, schema, ["minimum", "maximum"], Size::Number, issues);
            }
            json!(n as i64)
        }
        ("array", Some(Value::Array(items))) => {
            let checked: Vec<Value> =
                items.iter().map(|item| value(&schema["items"], Some(item), issues)).collect();
            check_size(items.len() as f64, schema, ["minItems", "maxItems"], Size::Items, issues);
            json!(checked)
        }
        ("object", Some(Value::Object(fields))) => object(schema, fields, issues),
        (_, other) => {
            let needed = match expected {
                "array" => "an array",
                "object" => "an object",
                "boolean" => "a boolean",
                "string" => "a string",
                _ => "a number",
            };
            issues.push(format!("needs {needed}, got {}", kind(other)));
            Value::Null
        }
    }
}

fn object(schema: &Value, fields: &Map<String, Value>, issues: &mut Vec<String>) -> Value {
    let empty = Map::new();
    let known = schema["properties"].as_object().unwrap_or(&empty);
    let is_required = |name: &str| schema["required"].as_array().is_some_and(|r| r.iter().any(|n| n == name));
    let mut out = Map::new();
    for (name, schema) in known {
        let input = fields.get(name);
        if input.is_some() || schema.get("default").is_some() || is_required(name) {
            out.insert(name.clone(), value(schema, input, issues));
        }
    }
    let unknown: Vec<String> =
        fields.keys().filter(|name| !known.contains_key(*name)).map(|name| json!(name).to_string()).collect();
    if !unknown.is_empty() {
        let plural = if unknown.len() > 1 { "s" } else { "" };
        issues.push(format!("unknown field{plural}: {}", unknown.join(", ")));
    }
    Value::Object(out)
}

enum Size {
    Characters,
    Items,
    Number,
    WholeNumber,
}

fn check_size(size: f64, schema: &Value, [min, max]: [&str; 2], of: Size, issues: &mut Vec<String>) {
    let needs = |limit: f64, bound: &str| {
        let (plural, limit) = (if limit == 1.0 { "" } else { "s" }, number::to_string(limit));
        match of {
            Size::Characters => format!("needs {bound} {limit} character{plural}"),
            Size::Items => format!("needs {bound} {limit} item{plural}"),
            Size::Number => format!("needs a number of {bound} {limit}"),
            Size::WholeNumber => format!("needs a whole number of {bound} {limit}"),
        }
    };
    if let Some(min) = schema[min].as_f64().filter(|min| size < *min) {
        issues.push(needs(min, "at least"));
    }
    if let Some(max) = schema[max].as_f64().filter(|max| size > *max) {
        issues.push(needs(max, "at most"));
    }
}

/// What a value is, in words.
pub fn kind(input: Option<&Value>) -> &'static str {
    match input {
        None => "nothing",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "a boolean",
        Some(Value::Number(_)) => "a number",
        Some(Value::String(_)) => "a string",
        Some(Value::Array(_)) => "an array",
        Some(Value::Object(_)) => "an object",
    }
}
