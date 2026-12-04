//! Canonical JSON helpers shared by the per-cloud emitters.
//!
//! Every object is rebuilt with lexicographically sorted keys so the rendered
//! bytes are identical regardless of whether `serde_json`'s `preserve_order`
//! feature is enabled anywhere in the dependency graph.
//!
//! HCL template safety: Terraform evaluates every JSON string value (and
//! map-attribute key) as an HCL string template, so a literal `${...}` or
//! `%{...}` in policy text (e.g. the IAM policy variable `${aws:username}`)
//! would be interpolated or break `tofu validate`. [`render`] therefore escapes
//! EVERY string and key in the finished document. The only unescaped `${...}`
//! sequences are emitter-owned resource references, which [`reference`] builds
//! out-of-band (a marker object, never a string) so no literal can spoof one.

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

/// Pretty-printed canonical document terminated by a single newline, with all
/// literal strings HCL-template-escaped and references materialized.
pub(crate) fn render(root: &Value) -> String {
    let mut text = format!("{:#}", canonical(&escape_literals(root)));
    text.push('\n');
    text
}

/// Escapes HCL template introducers so `s` is a literal in Terraform JSON:
/// `${` -> `$${` and `%{` -> `%%{`. A single left-to-right pass is exact,
/// because HCL only treats `$${` / `%%{` as escapes: `$${x}` becomes `$$$${x}`
/// (a literal `$` followed by an escaped `${`), rendering back to `$${x}`.
pub(crate) fn escape_hcl_template(s: &str) -> String {
    s.replace("${", "$${").replace("%{", "%%{")
}

/// Private-use key marking an emitter-built resource reference. Only
/// [`reference`] creates it; it never appears as a string value.
const REFERENCE_KEY: &str = "\u{E000}poly_hcl_reference";

/// Walks the finished document: references become `${address}`, every other
/// string and object key is escaped with [`escape_hcl_template`].
fn escape_literals(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            if let Some(address) = reference_address(map) {
                return Value::from(format!("${{{address}}}"));
            }
            let mut out = Map::new();
            for (key, inner) in map {
                out.insert(escape_hcl_template(key), escape_literals(inner));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(escape_literals).collect()),
        Value::String(s) => Value::from(escape_hcl_template(s)),
        scalar => scalar.clone(),
    }
}

/// Returns the address of a reference marker, but only when it is exactly
/// `<name>.<name>.<name>` of valid Terraform names; anything else (e.g. an
/// unvalidated logical id containing `}`) falls through and is escaped as data.
fn reference_address(map: &Map<String, Value>) -> Option<&str> {
    if map.len() != 1 {
        return None;
    }
    let address = map.get(REFERENCE_KEY)?.as_str()?;
    let mut parts = 0_usize;
    for part in address.split('.') {
        if !crate::is_valid_terraform_name(part) {
            return None;
        }
        parts += 1;
    }
    (parts == 3).then_some(address)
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
///
/// Returned as an out-of-band marker object that [`render`] turns into the
/// unescaped interpolation string; all other strings are escaped as literals.
pub(crate) fn reference(resource_type: &str, logical_id: &str, attribute: &str) -> Value {
    let mut marker = Map::new();
    marker.insert(
        REFERENCE_KEY.to_owned(),
        Value::from(format!("{resource_type}.{logical_id}.{attribute}")),
    );
    Value::Object(marker)
}

/// JSON array of strings.
pub(crate) fn strings(values: &[String]) -> Value {
    Value::Array(values.iter().cloned().map(Value::from).collect())
}
