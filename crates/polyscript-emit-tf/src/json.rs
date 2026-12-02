//! Canonical JSON helpers shared by the per-cloud emitters.
//!
//! Every object is rebuilt with lexicographically sorted keys so the rendered
//! bytes are identical regardless of whether `serde_json`'s `preserve_order`
//! feature is enabled anywhere in the dependency graph.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// Ordered map used to assemble Terraform JSON objects.
pub(crate) type Obj = BTreeMap<String, Value>;

/// Converts an ordered builder map into a canonical JSON object.
pub(crate) fn object(map: Obj) -> Value {
    let mut out = Map::new();
    for (key, value) in map {
        out.insert(key, canonical(&value));
    }
    Value::Object(out)
}

/// Recursively rebuilds `value` with every object's keys in sorted order.
pub(crate) fn canonical(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            let mut out = Map::new();
            for (key, inner) in sorted {
                out.insert(key.clone(), canonical(inner));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical).collect()),
        scalar => scalar.clone(),
    }
}

/// Compact canonical JSON string, used for Terraform attributes that take an
/// embedded JSON document (`policy_rule`, `parameters`, `parameter_values`).
pub(crate) fn compact_string(value: &Value) -> String {
    canonical(value).to_string()
}

/// Compact canonical JSON string for a parameter map.
pub(crate) fn map_string(map: &BTreeMap<String, Value>) -> String {
    let mut out = Map::new();
    for (key, value) in map {
        out.insert(key.clone(), canonical(value));
    }
    Value::Object(out).to_string()
}

/// Pretty-printed canonical document terminated by a single newline.
pub(crate) fn render(root: &Value) -> String {
    let mut text = format!("{:#}", canonical(root));
    text.push('\n');
    text
}

/// Builds `{ "<resource_type>": { "<logical_id>": body } }` keeping only
/// resource types that have at least one instance.
pub(crate) fn resource_block(types: Vec<(&str, Obj)>) -> Value {
    let mut resources = Obj::new();
    for (resource_type, instances) in types {
        if !instances.is_empty() {
            resources.insert(resource_type.to_string(), object(instances));
        }
    }
    object(resources)
}

/// `terraform { required_providers { <name> = { source, version } } }`.
pub(crate) fn required_provider(name: &str, source: &str, version: &str) -> Value {
    let mut provider = Obj::new();
    provider.insert("source".into(), Value::from(source));
    provider.insert("version".into(), Value::from(version));
    let mut required = Obj::new();
    required.insert(name.into(), object(provider));
    let mut terraform = Obj::new();
    terraform.insert("required_providers".into(), object(required));
    object(terraform)
}

/// `"${<resource_type>.<logical_id>.<attribute>}"` interpolation.
pub(crate) fn reference(resource_type: &str, logical_id: &str, attribute: &str) -> Value {
    Value::from(format!("${{{resource_type}.{logical_id}.{attribute}}}"))
}

/// JSON array of strings.
pub(crate) fn strings(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::from).collect())
}
