//! Sticky, lockfile-aware AWS SCP/RCP packer (ADR 0005).
//!
//! Three deterministic passes per AWS target (root / OU / account):
//! 1. **Coalescing** — statements with identical `(Effect, Resource, Condition, …)` and the
//!    `Action` form merge into one statement with a sorted, de-duplicated `Action` array.
//!    `NotAction` statements only merge when byte-identical (a `NotAction` union would widen
//!    the deny).
//! 2. **Canonical minification** — recursively sorted keys, zero whitespace.
//! 3. **Sticky bin-packing** — statements stay in their `Lockfile` slot while they fit;
//!    new statements fill existing headroom first-fit-decreasing, then new slots.
//!
//! **Balanced packing** (`--balance`) keeps a sticky placement only while every slot stays at or
//! below [`BALANCE_TARGET_PCT`]; otherwise it re-places statements longest-first onto the
//! least-loaded slot, growing the slot count (up to `max_slots`) until every slot is under the
//! target. The default (unbalanced) path is unchanged first-fit-decreasing.
//!
//! Budget overflow is an operating error (`E_AWS_SCP_BUDGET_EXCEEDED`), never a panic.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use poly_ir::{
    AwsPolicyAttachment, AwsPolicyDoc, AwsPolicyType, AwsScpSlotLock, Cloud, Diagnostic,
    DiagnosticCode, DiagnosticSeverity,
};
use serde_json::{Map, Value};

const DOC_PREFIX: &str = "{\"Statement\":[";
const DOC_SUFFIX: &str = "],\"Version\":\"2012-10-17\"}";

/// One IAM statement awaiting packing. `body` holds every field except `Sid`.
#[derive(Clone, Debug, PartialEq)]
pub struct PackStatement {
    pub sid: String,
    pub body: Map<String, Value>,
    pub source_policy_ids: BTreeSet<String>,
}

impl PackStatement {
    /// Canonical minified JSON of this statement including its `Sid`.
    pub fn to_canonical_json(&self) -> String {
        let mut obj = self.body.clone();
        obj.insert("Sid".to_owned(), Value::String(self.sid.clone()));
        canonical_json(&Value::Object(obj))
    }
}

/// Packing request for one AWS policy type across all targets.
#[derive(Debug)]
pub struct PackRequest<'a> {
    pub policy_type: AwsPolicyType,
    /// AWS target ID -> statements in deterministic generation order.
    pub targets: &'a BTreeMap<String, Vec<PackStatement>>,
    /// Previously locked slots for this policy type (`Lockfile.aws_scp_slots` / `aws_rcp_slots`).
    pub locks: &'a BTreeMap<String, Vec<AwsScpSlotLock>>,
    /// Ignore `locks` and rebalance from scratch (`--repack`).
    pub repack: bool,
    /// Spread statements evenly across slots (`--balance`) instead of filling slot 0 first.
    pub balance: bool,
    pub max_bytes: usize,
    pub max_slots: usize,
}

/// One packed policy document together with its attachment edge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedDoc {
    pub target_id: String,
    pub slot_index: usize,
    pub doc: AwsPolicyDoc,
    pub attachment: AwsPolicyAttachment,
}

/// Result of packing one AWS policy type.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackOutput {
    /// Packed documents ordered by `(target_id, slot_index)`.
    pub docs: Vec<PackedDoc>,
    /// Updated lockfile slots for this policy type.
    pub slots: BTreeMap<String, Vec<AwsScpSlotLock>>,
    /// `E_AWS_SCP_BUDGET_EXCEEDED` diagnostics (one per overflowing target).
    pub diagnostics: Vec<Diagnostic>,
}

// ---------------------------------------------------------------------------
// Canonical JSON
// ---------------------------------------------------------------------------

/// Deterministic minified JSON: object keys sorted bytewise, arrays in order, no whitespace.
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(key, out);
                out.push(':');
                if let Some(v) = map.get(key) {
                    write_canonical(v, out);
                }
            }
            out.push('}');
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Naming helpers
// ---------------------------------------------------------------------------

/// `restrict-regions-global` -> `RestrictRegionsGlobal` (IAM `Sid`s are alphanumeric).
pub fn pascal_case(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for segment in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut chars = segment.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    out
}

/// `ou-ab12-prod0001` -> `ou_ab12_prod0001`.
pub fn sanitize_target_id(target_id: &str) -> String {
    target_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

const fn kind_slug(policy_type: AwsPolicyType) -> &'static str {
    match policy_type {
        AwsPolicyType::ServiceControlPolicy => "scp",
        AwsPolicyType::ResourceControlPolicy => "rcp",
    }
}

const fn kind_label(policy_type: AwsPolicyType) -> &'static str {
    match policy_type {
        AwsPolicyType::ServiceControlPolicy => "SCP",
        AwsPolicyType::ResourceControlPolicy => "RCP",
    }
}

/// Stable slot logical ID prefix, e.g. `aws_scp_ou_ab12_prod0001_slot_`.
pub fn slot_id_prefix(policy_type: AwsPolicyType, target_id: &str) -> String {
    format!(
        "aws_{}_{}_slot_",
        kind_slug(policy_type),
        sanitize_target_id(target_id)
    )
}

// ---------------------------------------------------------------------------
// Coalescing
// ---------------------------------------------------------------------------

fn string_set(value: &Value) -> Option<BTreeSet<String>> {
    match value {
        Value::String(s) => Some(BTreeSet::from([s.clone()])),
        Value::Array(items) => items
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

fn action_array(actions: BTreeSet<String>) -> Value {
    if actions.contains("*") {
        return Value::Array(vec![Value::String("*".to_owned())]);
    }
    Value::Array(actions.into_iter().map(Value::String).collect())
}

/// Sort and de-duplicate `Action` / `NotAction` string lists in place.
pub fn normalize_action_lists(body: &mut Map<String, Value>) {
    for field in ["Action", "NotAction"] {
        let normalized = body.get(field).and_then(string_set);
        if let Some(set) = normalized
            && !set.is_empty()
        {
            let value = if field == "Action" {
                action_array(set)
            } else {
                Value::Array(set.into_iter().map(Value::String).collect())
            };
            body.insert(field.to_owned(), value);
        }
    }
}

/// Coalescing key: `Some` when the statement may merge with an equal-keyed statement.
fn merge_key(body: &Map<String, Value>) -> Option<String> {
    match (body.get("Action"), body.get("NotAction")) {
        (Some(action), None) => {
            string_set(action)?;
            let mut rest = body.clone();
            rest.remove("Action");
            Some(format!("A|{}", canonical_json(&Value::Object(rest))))
        }
        (None, Some(_)) => Some(format!(
            "N|{}",
            canonical_json(&Value::Object(body.clone()))
        )),
        _ => None,
    }
}

/// Merge statements with identical `(Effect, Resource, Condition, Principal, …)`.
///
/// `Action` statements merge by unioning (sorted, de-duplicated) action arrays; `NotAction`
/// statements merge only when byte-identical. The surviving statement keeps the first `Sid`
/// and the union of source policy IDs. Output preserves first-occurrence order.
pub fn coalesce_statements(statements: Vec<PackStatement>) -> Vec<PackStatement> {
    let input_len = statements.len();
    let mut out: Vec<PackStatement> = Vec::with_capacity(input_len);
    let mut index_by_key: BTreeMap<String, usize> = BTreeMap::new();

    for mut stmt in statements {
        normalize_action_lists(&mut stmt.body);
        let key = merge_key(&stmt.body);
        let existing = key.as_ref().and_then(|k| index_by_key.get(k).copied());
        match existing {
            Some(i) => {
                let target = &mut out[i];
                let mut actions = target
                    .body
                    .get("Action")
                    .and_then(string_set)
                    .unwrap_or_default();
                if let Some(extra) = stmt.body.get("Action").and_then(string_set) {
                    actions.extend(extra);
                }
                if target.body.contains_key("Action") {
                    target
                        .body
                        .insert("Action".to_owned(), action_array(actions));
                }
                target.source_policy_ids.extend(stmt.source_policy_ids);
            }
            None => {
                if let Some(k) = key {
                    index_by_key.insert(k, out.len());
                }
                out.push(stmt);
            }
        }
    }

    assert!(
        out.len() <= input_len,
        "coalescing never increases the statement count"
    );
    out
}

/// Ensure every `Sid` is unique within one target (IAM requires unique `Sid`s per document,
/// and the `Lockfile` keys slot membership by `Sid`).
fn assign_unique_sids(statements: &mut [PackStatement]) {
    let mut used: BTreeSet<String> = BTreeSet::new();
    for stmt in statements.iter_mut() {
        if used.contains(&stmt.sid) {
            let suffix = stmt
                .source_policy_ids
                .iter()
                .next()
                .map(|p| pascal_case(p))
                .unwrap_or_default();
            let base = format!("{}{suffix}", stmt.sid);
            let mut candidate = base.clone();
            let mut n = 2usize;
            while used.contains(&candidate) {
                candidate = format!("{base}{n}");
                n += 1;
            }
            stmt.sid = candidate;
        }
        used.insert(stmt.sid.clone());
    }
    assert!(
        used.len() == statements.len(),
        "every statement Sid is unique within its target"
    );
}

// ---------------------------------------------------------------------------
// Bin-packing
// ---------------------------------------------------------------------------

const fn doc_overhead() -> usize {
    DOC_PREFIX.len() + DOC_SUFFIX.len()
}

#[derive(Clone, Debug)]
struct Slot {
    index: usize,
    members: Vec<usize>,
    /// Number of leading `members` pinned by the lockfile (kept in locked order).
    locked_len: usize,
    /// Exact byte length of the rendered document.
    bytes: usize,
}

impl Slot {
    const fn new(index: usize) -> Self {
        Self {
            index,
            members: Vec::new(),
            locked_len: 0,
            bytes: doc_overhead(),
        }
    }

    const fn added_bytes(&self, size: usize) -> usize {
        if self.members.is_empty() {
            size
        } else {
            size + 1
        }
    }

    const fn fits(&self, size: usize, max_bytes: usize) -> bool {
        self.bytes + self.added_bytes(size) <= max_bytes
    }

    fn push(&mut self, member: usize, size: usize) {
        self.bytes += self.added_bytes(size);
        self.members.push(member);
    }
}

struct TargetPlan<'a> {
    policy_type: AwsPolicyType,
    target_id: &'a str,
    statements: &'a [PackStatement],
    sizes: &'a [usize],
    max_bytes: usize,
    max_slots: usize,
}

fn smallest_unused_index(slots: &[Slot]) -> usize {
    let used: BTreeSet<usize> = slots.iter().map(|s| s.index).collect();
    (0..=slots.len())
        .find(|i| !used.contains(i))
        .unwrap_or(slots.len())
}

/// Place statements into slots. Returns slots sorted by index (may exceed `max_slots`).
fn place(plan: &TargetPlan<'_>, locks: Option<&[AwsScpSlotLock]>) -> Vec<Slot> {
    let count = plan.statements.len();
    let mut placed = vec![false; count];
    let mut slots: Vec<Slot> = Vec::new();

    if let Some(locks) = locks {
        let prefix = slot_id_prefix(plan.policy_type, plan.target_id);
        let by_sid: BTreeMap<&str, usize> = plan
            .statements
            .iter()
            .enumerate()
            .map(|(i, s)| (s.sid.as_str(), i))
            .collect();
        for lock in locks {
            let Some(index) = lock
                .slot_id
                .strip_prefix(&prefix)
                .and_then(|raw| raw.parse::<usize>().ok())
            else {
                continue; // Foreign or malformed slot ID: treat its statements as unlocked.
            };
            if slots.iter().any(|s| s.index == index) {
                continue;
            }
            let mut slot = Slot::new(index);
            for sid in &lock.statement_ids {
                let Some(&i) = by_sid.get(sid.as_str()) else {
                    continue; // Statement removed since the last compile.
                };
                if !placed[i] && slot.fits(plan.sizes[i], plan.max_bytes) {
                    slot.push(i, plan.sizes[i]);
                    placed[i] = true;
                }
            }
            slot.locked_len = slot.members.len();
            if !slot.members.is_empty() {
                slots.push(slot);
            }
        }
    }

    // First-fit-decreasing for every unlocked (new, grown, or evicted) statement.
    let mut pending: Vec<usize> = (0..count).filter(|&i| !placed[i]).collect();
    pending.sort_by(|&a, &b| plan.sizes[b].cmp(&plan.sizes[a]).then(a.cmp(&b)));
    for i in pending {
        slots.sort_by_key(|s| s.index);
        let size = plan.sizes[i];
        if let Some(slot) = slots.iter_mut().find(|s| s.fits(size, plan.max_bytes)) {
            slot.push(i, size);
        } else {
            let mut slot = Slot::new(smallest_unused_index(&slots));
            slot.push(i, size);
            slots.push(slot);
        }
        placed[i] = true;
    }

    // Locked members keep their locked order; newly placed members follow in generation order.
    for slot in &mut slots {
        let locked_len = slot.locked_len;
        slot.members[locked_len..].sort_unstable();
    }
    slots.sort_by_key(|s| s.index);

    assert!(
        placed.iter().all(|&p| p),
        "every statement is placed into exactly one slot"
    );
    assert!(
        slots.iter().map(|s| s.members.len()).sum::<usize>() == count,
        "slot membership partitions the target's statements"
    );
    slots
}

/// Balanced packing aims to keep every slot at or below this share of `max_bytes`.
pub const BALANCE_TARGET_PCT: usize = 80;

fn within_balance_target(slots: &[Slot], max_bytes: usize) -> bool {
    slots
        .iter()
        .all(|s| s.bytes * 100 <= max_bytes * BALANCE_TARGET_PCT)
}

/// Longest-processing-time-first onto exactly `k` slots: statements in descending size (ties by
/// `Sid`) each go to the least-loaded slot that still fits. `None` when a statement fits nowhere.
fn place_lpt(plan: &TargetPlan<'_>, k: usize) -> Option<Vec<Slot>> {
    assert!(k >= 1, "balanced packing uses at least one slot");
    let count = plan.statements.len();
    let mut order: Vec<usize> = (0..count).collect();
    order.sort_by(|&a, &b| {
        plan.sizes[b]
            .cmp(&plan.sizes[a])
            .then_with(|| plan.statements[a].sid.cmp(&plan.statements[b].sid))
    });
    let mut slots: Vec<Slot> = (0..k).map(Slot::new).collect();
    for i in order {
        let size = plan.sizes[i];
        let slot = slots
            .iter_mut()
            .filter(|s| s.fits(size, plan.max_bytes))
            .min_by_key(|s| (s.bytes, s.index))?;
        slot.push(i, size);
    }
    slots.retain(|s| !s.members.is_empty());
    for (index, slot) in slots.iter_mut().enumerate() {
        slot.index = index;
        slot.members.sort_unstable();
    }
    assert!(
        slots.iter().map(|s| s.members.len()).sum::<usize>() == count,
        "balanced slot membership partitions the target's statements"
    );
    Some(slots)
}

/// Balanced placement: the smallest slot count whose LPT packing keeps every slot within
/// [`BALANCE_TARGET_PCT`], else the best feasible packing at `max_slots`.
/// `None` when even first-fit-decreasing needs more than `max_slots` slots.
fn place_balanced(plan: &TargetPlan<'_>) -> Option<Vec<Slot>> {
    let k_min = place(plan, None).len();
    let k_max = plan.max_slots.min(plan.statements.len());
    if k_min > plan.max_slots {
        return None;
    }
    let mut best: Option<Vec<Slot>> = None;
    for k in k_min..=k_max.max(k_min) {
        let Some(slots) = place_lpt(plan, k) else {
            continue;
        };
        if within_balance_target(&slots, plan.max_bytes) {
            return Some(slots);
        }
        best = Some(slots);
    }
    best.or_else(|| Some(place(plan, None)))
}

/// Balanced packing honouring locks while the sticky placement already meets the target.
fn place_for_balance(plan: &TargetPlan<'_>, locks: Option<&[AwsScpSlotLock]>) -> Vec<Slot> {
    if locks.is_some() {
        let sticky = place(plan, locks);
        if sticky.len() <= plan.max_slots && within_balance_target(&sticky, plan.max_bytes) {
            return sticky;
        }
    }
    place_balanced(plan).unwrap_or_else(|| place(plan, locks))
}

fn budget_diagnostic(plan: &TargetPlan<'_>, reason: &str, remediation: String) -> Diagnostic {
    let kind = kind_label(plan.policy_type);
    let mut breakdown = String::new();
    let mut total = 0usize;
    for (stmt, size) in plan.statements.iter().zip(plan.sizes) {
        total += size;
        let policies: Vec<&str> = stmt.source_policy_ids.iter().map(String::as_str).collect();
        let _ = write!(
            breakdown,
            "\n  - `{}` ({}): {size} bytes",
            stmt.sid,
            policies.join(", ")
        );
    }
    let policy_ids: BTreeSet<&String> = plan
        .statements
        .iter()
        .flat_map(|s| s.source_policy_ids.iter())
        .collect();
    let policy_id = if policy_ids.len() == 1 {
        policy_ids.into_iter().next().cloned()
    } else {
        None
    };
    Diagnostic {
        code: DiagnosticCode::E_AWS_SCP_BUDGET_EXCEEDED,
        severity: DiagnosticSeverity::Error,
        policy_id,
        cloud: Some(Cloud::Aws),
        scope: None,
        source_span: None,
        message: format!(
            "AWS {kind} budget exceeded for target `{}`: {reason} (budget: {} {kind}s x {} bytes; \
             {} statements totalling {total} bytes). Per-statement breakdown:{breakdown}",
            plan.target_id,
            plan.max_slots,
            plan.max_bytes,
            plan.statements.len(),
        ),
        remediation: Some(remediation),
    }
}

/// Pack one target. `Err` carries a structured `E_AWS_SCP_BUDGET_EXCEEDED` diagnostic.
fn pack_target(
    plan: &TargetPlan<'_>,
    locks: Option<&[AwsScpSlotLock]>,
    balance: bool,
) -> Result<Vec<Slot>, Box<Diagnostic>> {
    let oversized: Vec<&str> = plan
        .statements
        .iter()
        .zip(plan.sizes)
        .filter(|(_, size)| doc_overhead() + **size > plan.max_bytes)
        .map(|(s, _)| s.sid.as_str())
        .collect();
    if !oversized.is_empty() {
        return Err(Box::new(budget_diagnostic(
            plan,
            &format!(
                "statement(s) {} exceed the {}-byte document limit on their own",
                oversized.join(", "),
                plan.max_bytes
            ),
            "Split the oversized statement(s) into smaller statements (fewer actions/resources/condition values)."
                .to_owned(),
        )));
    }

    let slots = if balance {
        place_for_balance(plan, locks)
    } else {
        place(plan, locks)
    };
    if slots.len() > plan.max_slots {
        let repack_hint = if locks.is_some() {
            let fresh = place(plan, None).len();
            if fresh <= plan.max_slots {
                format!(
                    " A fresh `--repack` would fit into {fresh} slot(s); rerun with `--repack` to rebalance locked slots."
                )
            } else {
                String::new()
            }
        } else {
            String::new()
        };
        return Err(Box::new(budget_diagnostic(
            plan,
            &format!(
                "statements require {} slots but at most {} are available",
                slots.len(),
                plan.max_slots
            ),
            format!(
                "Reduce or consolidate statements targeting this scope, attach some policies at a \
                 child OU/account instead, or raise `max_scps_per_target` if your AWS quota allows.{repack_hint}"
            ),
        )));
    }
    Ok(slots)
}

fn render_doc(plan: &TargetPlan<'_>, json: &[String], slot: &Slot) -> PackedDoc {
    let kind = kind_slug(plan.policy_type);
    let label = kind_label(plan.policy_type);
    let index = slot.index;
    let sanitized = sanitize_target_id(plan.target_id);

    let mut document_json = String::with_capacity(slot.bytes);
    document_json.push_str(DOC_PREFIX);
    for (n, &member) in slot.members.iter().enumerate() {
        if n > 0 {
            document_json.push(',');
        }
        document_json.push_str(&json[member]);
    }
    document_json.push_str(DOC_SUFFIX);

    let statement_ids: Vec<String> = slot
        .members
        .iter()
        .map(|&m| plan.statements[m].sid.clone())
        .collect();
    let source_policy_ids: BTreeSet<String> = slot
        .members
        .iter()
        .flat_map(|&m| plan.statements[m].source_policy_ids.iter().cloned())
        .collect();

    let logical_id = format!(
        "{}{index}",
        slot_id_prefix(plan.policy_type, plan.target_id)
    );
    let name = match plan.policy_type {
        AwsPolicyType::ServiceControlPolicy => format!("poly-{}-{index}", plan.target_id),
        AwsPolicyType::ResourceControlPolicy => {
            format!("poly-rcp-{}-{index}", plan.target_id)
        }
    };
    let doc = AwsPolicyDoc {
        logical_id: logical_id.clone(),
        name,
        description: format!("Poly managed {label} slot {index} for {}", plan.target_id),
        policy_type: plan.policy_type,
        byte_len: document_json.len(),
        document_json,
        source_policy_ids: source_policy_ids.into_iter().collect(),
        statement_ids,
    };

    // Post-conditions paired with the budget checks in `pack_target`.
    assert!(
        doc.byte_len == doc.document_json.len(),
        "packed AWS policy byteLen equals documentJson length"
    );
    assert!(
        doc.byte_len == slot.bytes,
        "packed AWS policy length matches the packer's byte accounting"
    );
    assert!(
        doc.byte_len <= plan.max_bytes,
        "packed AWS policy fits within the per-document byte quota"
    );

    PackedDoc {
        target_id: plan.target_id.to_owned(),
        slot_index: index,
        attachment: AwsPolicyAttachment {
            logical_id: format!("aws_attach_{sanitized}_{kind}_{index}"),
            policy_logical_id: logical_id,
            target_id: plan.target_id.to_owned(),
            policy_type: plan.policy_type,
        },
        doc,
    }
}

/// Coalesce, minify, and sticky-pack every target's statements for one AWS policy type.
pub fn pack_aws_policies(req: &PackRequest<'_>) -> PackOutput {
    let mut out = PackOutput::default();

    for (target_id, raw_statements) in req.targets {
        if raw_statements.is_empty() {
            continue;
        }
        let mut statements = coalesce_statements(raw_statements.clone());
        assign_unique_sids(&mut statements);
        let json: Vec<String> = statements
            .iter()
            .map(PackStatement::to_canonical_json)
            .collect();
        let sizes: Vec<usize> = json.iter().map(String::len).collect();
        let plan = TargetPlan {
            policy_type: req.policy_type,
            target_id,
            statements: &statements,
            sizes: &sizes,
            max_bytes: req.max_bytes,
            max_slots: req.max_slots,
        };
        let locks = if req.repack {
            None
        } else {
            req.locks.get(target_id).map(Vec::as_slice)
        };

        match pack_target(&plan, locks, req.balance) {
            Ok(slots) => {
                assert!(
                    slots.len() <= req.max_slots,
                    "packed AWS policies per target never exceed max_scps_per_target"
                );
                let mut lock_entries = Vec::with_capacity(slots.len());
                for slot in &slots {
                    let packed = render_doc(&plan, &json, slot);
                    lock_entries.push(AwsScpSlotLock {
                        slot_id: packed.doc.logical_id.clone(),
                        statement_ids: packed.doc.statement_ids.clone(),
                    });
                    out.docs.push(packed);
                }
                out.slots.insert(target_id.clone(), lock_entries);
            }
            Err(diag) => out.diagnostics.push(*diag),
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_sorts_keys_and_escapes() {
        let mut m = Map::new();
        m.insert("b".to_owned(), Value::String("x\"y\n".to_owned()));
        m.insert(
            "a".to_owned(),
            Value::Array(vec![Value::Bool(true), Value::Null]),
        );
        assert_eq!(
            canonical_json(&Value::Object(m)),
            "{\"a\":[true,null],\"b\":\"x\\\"y\\n\"}"
        );
    }

    #[test]
    fn pascal_and_sanitize() {
        assert_eq!(
            pascal_case("restrict-regions-global"),
            "RestrictRegionsGlobal"
        );
        assert_eq!(pascal_case("cost_center"), "CostCenter");
        assert_eq!(sanitize_target_id("ou-ab12-prod0001"), "ou_ab12_prod0001");
    }
}
