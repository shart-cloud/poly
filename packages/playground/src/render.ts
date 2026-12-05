/**
 * Pure HTML-string renderers for the playground panes. No DOM access here, so every view is
 * unit-testable under `bun test`; `app.ts` owns the DOM and event wiring.
 */

import type { SimulationView, VectorRow } from "./simulator.ts";
import type {
  AwsBudgetStatus,
  AwsPolicyDiff,
  AwsPolicyDoc,
  AzureInitiativeDiff,
  AzurePolicyRef,
  BehaviorFlip,
  ChangeEntry,
  ChangeKind,
  CheckBridgeOutput,
  CompileOutput,
  CoverageEntry,
  Diagnostic,
  DiffBridgeOutput,
  FindingSeverity,
  GcpOrgPolicyDiff,
  GcpOrgPolicyRule,
  ImportBridgeOutput,
  ImportCloud,
  ImportMapping,
  PolicyBundle,
  TerraformOutput,
  WaiverStatus,
} from "./types.ts";

/** AWS Organizations hard limit for a single SCP / RCP document (minified, whitespace excluded). */
export const AWS_POLICY_BYTE_LIMIT = 5120;

export type TerraformCloud = "aws" | "azure" | "gcp";

export const TERRAFORM_FILES: Readonly<Record<TerraformCloud, string>> = Object.freeze({
  aws: "aws/main.tf.json",
  azure: "azure/main.tf.json",
  gcp: "gcp/main.tf.json",
});

export function escapeHtml(value: unknown): string {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

const NUMBER_FORMAT = new Intl.NumberFormat("en-US");

export function formatBytes(n: number): string {
  return NUMBER_FORMAT.format(n);
}

/** Lightweight JSON syntax highlighter (keys, strings, numbers, literals). Input is escaped. */
export function highlightJson(json: string): string {
  const token =
    /("(?:\\u[0-9a-fA-F]{4}|\\[^u]|[^\\"])*")(\s*:)?|\b(true|false|null)\b|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)/g;
  let out = "";
  let last = 0;
  for (const match of json.matchAll(token)) {
    const index = match.index ?? 0;
    out += escapeHtml(json.slice(last, index));
    const [whole, str, colon, literal, num] = match;
    if (str !== undefined) {
      const cls = colon !== undefined ? "j-key" : "j-str";
      out += `<span class="${cls}">${escapeHtml(str)}</span>${colon !== undefined ? escapeHtml(colon) : ""}`;
    } else if (literal !== undefined) {
      out += `<span class="j-lit">${literal}</span>`;
    } else if (num !== undefined) {
      out += `<span class="j-num">${num}</span>`;
    } else {
      out += escapeHtml(whole);
    }
    last = index + whole.length;
  }
  return out + escapeHtml(json.slice(last));
}

export function prettyJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

function codeBlock(json: string, extraClass = ""): string {
  return `<pre class="code ${extraClass}"><code>${highlightJson(json)}</code></pre>`;
}

type Tone = "ok" | "warn" | "bad" | "muted" | "info";

export function pill(text: string, tone: Tone): string {
  return `<span class="pill pill--${tone}">${escapeHtml(text)}</span>`;
}

function chips(values: readonly string[], cls = "chip"): string {
  if (values.length === 0) {
    return `<span class="dim">—</span>`;
  }
  return values.map((v) => `<code class="${cls}">${escapeHtml(v)}</code>`).join(" ");
}

function empty(message: string): string {
  return `<div class="empty">${escapeHtml(message)}</div>`;
}

function section(title: string, body: string, meta = ""): string {
  return `<section class="section"><header class="section__head"><h3>${escapeHtml(title)}</h3>${
    meta ? `<span class="section__meta">${meta}</span>` : ""
  }</header>${body}</section>`;
}

// ---------------------------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------------------------

export function renderDiagnostics(diagnostics: readonly Diagnostic[]): string {
  if (diagnostics.length === 0) {
    return `<div class="diag diag--clean">${pill("clean", "ok")} No diagnostics — every guardrail lowered preventively.</div>`;
  }
  const sorted = [...diagnostics].sort((a, b) =>
    a.severity === b.severity ? 0 : a.severity === "error" ? -1 : 1,
  );
  return sorted
    .map((d) => {
      const span = d.sourceSpan
        ? `<button type="button" class="link" data-goto-line="${d.sourceSpan.line}" data-goto-col="${d.sourceSpan.col}">${escapeHtml(
            `${d.sourceSpan.file}:${d.sourceSpan.line}:${d.sourceSpan.col}`,
          )}</button>`
        : "";
      const facts = [
        d.policyId ? `<span><b>policy</b> ${escapeHtml(d.policyId)}</span>` : "",
        d.cloud ? `<span><b>cloud</b> ${escapeHtml(d.cloud)}</span>` : "",
        d.scope ? `<span><b>scope</b> ${escapeHtml(d.scope)}</span>` : "",
        span,
      ]
        .filter(Boolean)
        .join("");
      return `<article class="diag diag--${d.severity}">
  <div class="diag__title"><span class="diag__sev">${d.severity}</span><span class="diag__code">[${escapeHtml(d.code)}]</span></div>
  <p class="diag__msg">${escapeHtml(d.message)}</p>
  ${facts ? `<div class="diag__facts">${facts}</div>` : ""}
  ${d.remediation ? `<p class="diag__hint"><b>hint</b> ${escapeHtml(d.remediation)}</p>` : ""}
</article>`;
    })
    .join("");
}

function fidelityPill(fidelity: CoverageEntry["fidelity"]): string {
  switch (fidelity) {
    case "preventive_full":
      return pill("full", "ok");
    case "preventive_partial":
      return pill("partial", "warn");
    default:
      return pill("unsupported", "bad");
  }
}

function statusPill(status: CoverageEntry["status"]): string {
  switch (status) {
    case "enforced":
      return pill("enforced", "ok");
    case "skipped":
      return pill("skipped", "warn");
    default:
      return pill("failed", "bad");
  }
}

export function renderCoverage(entries: readonly CoverageEntry[]): string {
  if (entries.length === 0) {
    return empty("No coverage entries.");
  }
  const rows = entries
    .map(
      (e) => `<tr>
  <td><code>${escapeHtml(e.policyId)}</code></td>
  <td>${pill(e.cloud, "info")}</td>
  <td>${escapeHtml(e.scope)}</td>
  <td>${fidelityPill(e.fidelity)}</td>
  <td>${statusPill(e.status)}</td>
  <td class="cell-artifacts">${chips(e.artifactLogicalIds)}${
    e.rationale ? `<div class="rationale">${escapeHtml(e.rationale)}</div>` : ""
  }</td>
</tr>`,
    )
    .join("");
  return `<div class="table-wrap"><table class="table">
<thead><tr><th>Policy</th><th>Cloud</th><th>Scope</th><th>Fidelity</th><th>Status</th><th>Artifacts</th></tr></thead>
<tbody>${rows}</tbody></table></div>`;
}

function meterTone(ratio: number): Tone {
  if (ratio >= 0.9) {
    return "bad";
  }
  if (ratio >= 0.7) {
    return "warn";
  }
  return "ok";
}

export function renderByteMeter(doc: AwsPolicyDoc, targetId: string | undefined): string {
  const ratio = doc.byteLen / AWS_POLICY_BYTE_LIMIT;
  const pct = Math.min(100, ratio * 100);
  const kind = doc.policyType === "RESOURCE_CONTROL_POLICY" ? "RCP" : "SCP";
  return `<div class="meter">
  <div class="meter__label"><span>${pill(kind, "info")} <code>${escapeHtml(doc.name)}</code>${
    targetId ? ` <span class="dim">→ ${escapeHtml(targetId)}</span>` : ""
  }</span><span class="meter__value">${formatBytes(doc.byteLen)} / ${formatBytes(AWS_POLICY_BYTE_LIMIT)} bytes · ${pct.toFixed(1)}%</span></div>
  <div class="meter__track" role="meter" aria-valuemin="0" aria-valuemax="${AWS_POLICY_BYTE_LIMIT}" aria-valuenow="${doc.byteLen}">
    <div class="meter__fill meter__fill--${meterTone(ratio)}" style="width:${pct.toFixed(2)}%"></div>
  </div>
</div>`;
}

function attachmentTargets(bundle: PolicyBundle): Map<string, string> {
  const targets = new Map<string, string>();
  for (const a of bundle.aws.attachments ?? []) {
    const prev = targets.get(a.policyLogicalId);
    targets.set(a.policyLogicalId, prev ? `${prev}, ${a.targetId}` : a.targetId);
  }
  return targets;
}

export function renderByteBudget(bundle: PolicyBundle): string {
  const docs = [...(bundle.aws.scps ?? []), ...(bundle.aws.rcps ?? [])];
  if (docs.length === 0) {
    return empty("No AWS SCPs or RCPs in this bundle.");
  }
  const targets = attachmentTargets(bundle);
  return `<div class="meters">${docs.map((d) => renderByteMeter(d, targets.get(d.logicalId))).join("")}</div>`;
}

function countArtifacts(bundle: PolicyBundle): { aws: number; azure: number; gcp: number } {
  return {
    aws:
      (bundle.aws.scps?.length ?? 0) +
      (bundle.aws.rcps?.length ?? 0) +
      (bundle.aws.attachments?.length ?? 0),
    azure:
      (bundle.azure.customDefinitions?.length ?? 0) +
      (bundle.azure.initiatives?.length ?? 0) +
      (bundle.azure.assignments?.length ?? 0) +
      (bundle.azure.exemptions?.length ?? 0),
    gcp: (bundle.gcp.customConstraints?.length ?? 0) + (bundle.gcp.orgPolicies?.length ?? 0),
  };
}

export interface OverviewInput {
  readonly output: CompileOutput;
  readonly specJson: string;
  readonly nowUtc: string;
  readonly elapsedMs: number;
}

export function renderOverview(input: OverviewInput): string {
  const { output } = input;
  const errors = output.diagnostics.filter((d) => d.severity === "error").length;
  const warnings = output.diagnostics.length - errors;
  const bundle = output.bundle ?? null;
  const counts = bundle ? countArtifacts(bundle) : null;
  const verdict = bundle
    ? pill("bundle emitted", "ok")
    : pill("failed closed · no bundle", "bad");

  const summary = `<div class="summary">
  <div class="summary__verdict">${verdict}<span class="dim">compiled at <code>${escapeHtml(input.nowUtc)}</code> in ${input.elapsedMs.toFixed(1)} ms (WASM)</span></div>
  <div class="stats">
    <div class="stat"><span class="stat__n ${errors ? "t-bad" : ""}">${errors}</span><span class="stat__l">errors</span></div>
    <div class="stat"><span class="stat__n ${warnings ? "t-warn" : ""}">${warnings}</span><span class="stat__l">warnings</span></div>
    <div class="stat"><span class="stat__n">${counts ? counts.aws : "—"}</span><span class="stat__l">AWS artifacts</span></div>
    <div class="stat"><span class="stat__n">${counts ? counts.azure : "—"}</span><span class="stat__l">Azure artifacts</span></div>
    <div class="stat"><span class="stat__n">${counts ? counts.gcp : "—"}</span><span class="stat__l">GCP artifacts</span></div>
  </div>
</div>`;

  const budget = bundle
    ? section(
        "AWS SCP / RCP byte budget",
        renderByteBudget(bundle),
        `limit ${formatBytes(AWS_POLICY_BYTE_LIMIT)} bytes per document (minified)`,
      )
    : "";

  return `${summary}
${section("Diagnostics", renderDiagnostics(output.diagnostics), `${output.diagnostics.length} total`)}
${section("Coverage & fidelity matrix", renderCoverage(output.coverage.entries), escapeHtml(output.coverage.schemaVersion))}
${budget}
<details class="details"><summary>PolicySpec JSON sent to <code>compile_json</code></summary>${codeBlock(input.specJson)}</details>`;
}

// ---------------------------------------------------------------------------------------------
// AWS
// ---------------------------------------------------------------------------------------------

function parseDocument(doc: AwsPolicyDoc): unknown {
  try {
    return JSON.parse(doc.documentJson) as unknown;
  } catch {
    return doc.documentJson;
  }
}

function renderAwsDoc(doc: AwsPolicyDoc, targets: Map<string, string>): string {
  const kind = doc.policyType === "RESOURCE_CONTROL_POLICY" ? "RCP" : "SCP";
  return `<article class="card">
  <header class="card__head">
    <div>${pill(kind, "info")} <strong>${escapeHtml(doc.name)}</strong> <code class="dim">${escapeHtml(doc.logicalId)}</code></div>
    <div class="card__meta">${formatBytes(doc.byteLen)} bytes minified · → ${escapeHtml(targets.get(doc.logicalId) ?? "unattached")}</div>
  </header>
  <p class="card__desc">${escapeHtml(doc.description)}</p>
  <div class="kv"><span>Statement IDs</span><div>${chips(doc.statementIds)}</div></div>
  <div class="kv"><span>Source policies</span><div>${chips(doc.sourcePolicyIds)}</div></div>
  ${renderByteMeter(doc, undefined)}
  ${codeBlock(prettyJson(parseDocument(doc)))}
</article>`;
}

export function renderAws(bundle: PolicyBundle | null): string {
  if (!bundle) {
    return renderNoBundle();
  }
  const targets = attachmentTargets(bundle);
  const scps = bundle.aws.scps ?? [];
  const rcps = bundle.aws.rcps ?? [];
  const attachments = bundle.aws.attachments ?? [];
  const attachmentTable =
    attachments.length === 0
      ? empty("No attachments.")
      : `<div class="table-wrap"><table class="table">
<thead><tr><th>Attachment</th><th>Policy</th><th>Type</th><th>Target</th></tr></thead>
<tbody>${attachments
          .map(
            (a) =>
              `<tr><td><code>${escapeHtml(a.logicalId)}</code></td><td><code>${escapeHtml(a.policyLogicalId)}</code></td><td>${pill(
                a.policyType === "RESOURCE_CONTROL_POLICY" ? "RCP" : "SCP",
                "info",
              )}</td><td><code>${escapeHtml(a.targetId)}</code></td></tr>`,
          )
          .join("")}</tbody></table></div>`;
  return `${section(
    "Service control policies",
    scps.length ? scps.map((d) => renderAwsDoc(d, targets)).join("") : empty("No SCPs."),
    `${scps.length} packed`,
  )}
${section("Resource control policies", rcps.length ? rcps.map((d) => renderAwsDoc(d, targets)).join("") : empty("No RCPs."), `${rcps.length} packed`)}
${section("Attachments", attachmentTable, `${attachments.length}`)}`;
}

// ---------------------------------------------------------------------------------------------
// Azure & GCP
// ---------------------------------------------------------------------------------------------

function policyRefLabel(ref: AzurePolicyRef): string {
  switch (ref.kind) {
    case "builtin":
      return `${pill("built-in", "ok")} <code>${escapeHtml(ref.guid)}</code>`;
    case "custom":
      return `${pill("custom", "warn")} <code>${escapeHtml(ref.logicalId)}</code>`;
    default:
      return `${pill("initiative", "info")} <code>${escapeHtml(ref.logicalId)}</code>`;
  }
}

function ruleSummary(rule: GcpOrgPolicyRule): string {
  const parts: string[] = [];
  if (rule.enforce !== undefined && rule.enforce !== null) {
    parts.push(rule.enforce ? pill("enforce", "ok") : pill("not enforced", "warn"));
  }
  if (rule.allowAll) {
    parts.push(pill("allow all", "warn"));
  }
  if (rule.denyAll) {
    parts.push(pill("deny all", "bad"));
  }
  if (rule.allowedValues && rule.allowedValues.length > 0) {
    parts.push(`<span class="dim">allow</span> ${chips(rule.allowedValues)}`);
  }
  if (rule.deniedValues && rule.deniedValues.length > 0) {
    parts.push(`<span class="dim">deny</span> ${chips(rule.deniedValues)}`);
  }
  const condition = rule.conditionCel
    ? `<div class="cel"><span class="dim">when</span> <code>${escapeHtml(rule.conditionCel)}</code></div>`
    : "";
  return `<li>${parts.join(" ")}${condition}</li>`;
}

export function renderAzureGcp(bundle: PolicyBundle | null): string {
  if (!bundle) {
    return renderNoBundle();
  }
  const az = bundle.azure;
  const gcp = bundle.gcp;
  const customDefs = (az.customDefinitions ?? [])
    .map(
      (d) => `<article class="card">
  <header class="card__head"><div>${pill("custom definition", "warn")} <strong>${escapeHtml(d.displayName)}</strong></div><div class="card__meta"><code>${escapeHtml(d.name)}</code> · mode ${escapeHtml(d.mode)} · @ ${escapeHtml(d.managementGroupId)}</div></header>
  <p class="card__desc">${escapeHtml(d.description)}</p>
  ${codeBlock(prettyJson({ policyRule: d.policyRule, parameters: d.parameters ?? {} }))}
</article>`,
    )
    .join("");
  const initiatives = (az.initiatives ?? [])
    .map(
      (i) => `<article class="card">
  <header class="card__head"><div>${pill("initiative", "info")} <strong>${escapeHtml(i.displayName)}</strong></div><div class="card__meta"><code>${escapeHtml(i.name)}</code> · @ ${escapeHtml(i.managementGroupId)}</div></header>
  <div class="table-wrap"><table class="table"><thead><tr><th>Member</th><th>Definition</th><th>Parameters</th></tr></thead><tbody>${i.members
    .map(
      (m) =>
        `<tr><td><code>${escapeHtml(m.referenceId)}</code></td><td>${policyRefLabel(m.policyRef)}</td><td><code class="inline-json">${escapeHtml(
          JSON.stringify(m.parameterValues ?? {}),
        )}</code></td></tr>`,
    )
    .join("")}</tbody></table></div>
</article>`,
    )
    .join("");
  const assignments = az.assignments ?? [];
  const assignmentTable = assignments.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Assignment</th><th>Scope</th><th>Definition</th><th>Enforcement</th><th>Parameters</th></tr></thead><tbody>${assignments
        .map(
          (a) =>
            `<tr><td><strong>${escapeHtml(a.displayName)}</strong><div class="dim"><code>${escapeHtml(a.name)}</code></div></td><td><code>${escapeHtml(
              a.scopeId,
            )}</code></td><td>${policyRefLabel(a.policyRef)}</td><td>${
              a.enforcementMode === "Default" ? pill("Default (deny)", "ok") : pill(a.enforcementMode, "bad")
            }</td><td><code class="inline-json">${escapeHtml(JSON.stringify(a.parameterValues ?? {}))}</code></td></tr>`,
        )
        .join("")}</tbody></table></div>`
    : empty("No assignments.");
  const exemptions = az.exemptions ?? [];
  const exemptionTable = exemptions.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Exemption</th><th>Scope</th><th>Assignment</th><th>Expires</th><th>Waiver</th></tr></thead><tbody>${exemptions
        .map(
          (e) =>
            `<tr><td><code>${escapeHtml(e.name)}</code><div class="dim">${escapeHtml(e.description)}</div></td><td><code>${escapeHtml(
              e.scopeId,
            )}</code></td><td><code>${escapeHtml(e.assignmentLogicalId)}</code></td><td>${pill(e.expiresOn, "warn")}</td><td><code>${escapeHtml(
              e.waiverId,
            )}</code></td></tr>`,
        )
        .join("")}</tbody></table></div>`
    : empty("No exemptions.");

  const constraints = (gcp.customConstraints ?? [])
    .map(
      (c) => `<article class="card">
  <header class="card__head"><div>${pill("custom constraint", "warn")} <strong>${escapeHtml(c.displayName)}</strong></div><div class="card__meta">${pill(c.actionType, c.actionType === "DENY" ? "bad" : "ok")}</div></header>
  <p class="card__desc">${escapeHtml(c.description)}</p>
  <div class="kv"><span>Name</span><div><code>${escapeHtml(c.name)}</code></div></div>
  <div class="kv"><span>Resource types</span><div>${chips(c.resourceTypes)}</div></div>
  <div class="kv"><span>Methods</span><div>${chips(c.methodTypes)}</div></div>
  <div class="kv"><span>Condition (CEL)</span><div><pre class="code code--inline"><code>${escapeHtml(c.conditionCel)}</code></pre></div></div>
</article>`,
    )
    .join("");
  const orgPolicies = (gcp.orgPolicies ?? [])
    .map(
      (p) => `<article class="card">
  <header class="card__head"><div>${pill(p.constraintName.startsWith("constraints/custom.") || p.constraintName.includes("/customConstraints/") ? "custom" : "managed", "info")} <strong><code>${escapeHtml(
        p.constraintName,
      )}</code></strong></div><div class="card__meta">@ <code>${escapeHtml(p.parentTarget)}</code>${p.inheritFromParent ? " · inherits" : ""}${p.reset ? " · reset" : ""}</div></header>
  <ul class="rules">${p.rules.map(ruleSummary).join("")}</ul>
</article>`,
    )
    .join("");

  return `${section("Azure · custom definitions", customDefs || empty("No custom definitions (built-ins cover this intent)."), `${az.customDefinitions?.length ?? 0}`)}
${section("Azure · initiatives", initiatives || empty("No initiatives."), `${az.initiatives?.length ?? 0}`)}
${section("Azure · assignments", assignmentTable, `${assignments.length}`)}
${section("Azure · exemptions (waivers)", exemptionTable, `${exemptions.length}`)}
${section("GCP · custom constraints (CEL)", constraints || empty("No custom constraints."), `${gcp.customConstraints?.length ?? 0}`)}
${section("GCP · org policies", orgPolicies || empty("No org policies."), `${gcp.orgPolicies?.length ?? 0}`)}`;
}

// ---------------------------------------------------------------------------------------------
// Terraform
// ---------------------------------------------------------------------------------------------

export function terraformText(tf: TerraformOutput, cloud: TerraformCloud): string | null {
  switch (cloud) {
    case "aws":
      return tf.awsTfJson;
    case "azure":
      return tf.azureTfJson;
    default:
      return tf.gcpTfJson;
  }
}

export function renderTerraform(tf: TerraformOutput | null, active: TerraformCloud, bridgeError?: string): string {
  if (bridgeError) {
    return `<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">bridge error</span></div><p class="diag__msg">${escapeHtml(bridgeError)}</p></div>`;
  }
  if (!tf) {
    return renderNoBundle();
  }
  const tabs = (Object.keys(TERRAFORM_FILES) as TerraformCloud[])
    .map((cloud) => {
      const text = terraformText(tf, cloud);
      return `<button type="button" class="subtab${cloud === active ? " is-active" : ""}" data-tf="${cloud}">${escapeHtml(
        TERRAFORM_FILES[cloud],
      )}${text === null ? ' <span class="dim">(empty)</span>' : ""}</button>`;
    })
    .join("");
  const text = terraformText(tf, active);
  const body =
    text === null
      ? empty(`No ${active.toUpperCase()} resources in this bundle — ${TERRAFORM_FILES[active]} is not emitted.`)
      : `<div class="file-meta"><span><code>${escapeHtml(TERRAFORM_FILES[active])}</code> · ${formatBytes(
          new TextEncoder().encode(text).length,
        )} bytes · ${text.split("\n").length} lines · emitted by <code>emit_terraform_json</code></span><button type="button" class="btn btn--ghost" data-copy-tf="${active}">Copy</button></div>${codeBlock(
          text,
          "code--tall",
        )}`;
  return `<div class="subtabs">${tabs}</div>${body}`;
}

// ---------------------------------------------------------------------------------------------
// Simulator
// ---------------------------------------------------------------------------------------------

function decisionPill(decision: string): string {
  if (decision === "allow") {
    return pill("ALLOW", "ok");
  }
  if (decision === "deny") {
    return pill("DENY", "bad");
  }
  return pill(decision.toUpperCase(), "warn");
}

function renderVectorRow(row: VectorRow): string {
  const { vector, result } = row;
  const outcome = !result
    ? pill("missing", "warn")
    : result.passed
      ? pill("pass", "ok")
      : row.flippedByClock
        ? pill("flipped by clock", "warn")
        : pill("fail", "bad");
  const clock = row.clockOverridden
    ? `<code class="nowrap t-warn">${escapeHtml(row.effectiveClock)}</code><div class="dim nowrap small">was ${escapeHtml(vector.nowUtc)}</div>`
    : `<code class="nowrap">${escapeHtml(row.effectiveClock)}</code>`;
  const matched =
    result && result.matchedArtifacts.length > 0
      ? `<div class="matched"><span class="dim small">matched</span> ${chips(result.matchedArtifacts)}</div>`
      : "";
  const trace = result
    ? `<details class="trace"><summary>trace · ${result.trace.length} steps${
        result.unsimulated.length ? ` · ${result.unsimulated.length} unsimulated` : ""
      }</summary><ol>${result.trace.map((t) => `<li>${escapeHtml(t)}</li>`).join("")}</ol>${
        result.unsimulated.length
          ? `<div class="dim">unsimulated: ${chips(result.unsimulated)}</div>`
          : ""
      }</details>`
    : "";
  return `<tr class="${result && !result.passed ? (row.flippedByClock ? "row--warn" : "row--bad") : ""}">
  <td><strong>${escapeHtml(vector.id)}</strong><div class="dim">${escapeHtml(vector.description)}</div>${matched}${trace}</td>
  <td>${pill(vector.cloud, "info")}</td>
  <td>${clock}</td>
  <td>${decisionPill(vector.expected)}</td>
  <td>${result ? decisionPill(result.decision) : "—"}</td>
  <td>${outcome}</td>
</tr>`;
}

export function renderSimulation(view: SimulationView | null, note?: string): string {
  if (!view) {
    return empty(note ?? "Select a conformance suite to simulate.");
  }
  const head = `<div class="dim sim-context">Bundle under test compiled at deploy clock <code>${escapeHtml(view.deployClock)}</code> (suite reference clock) · control <code>${escapeHtml(
    view.control,
  )}</code></div>`;
  if (view.status === "bridge-error") {
    return `${head}<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">bridge error</span></div><p class="diag__msg">${escapeHtml(view.message)}</p></div>`;
  }
  if (view.status === "no-bundle") {
    return `${head}<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">no bundle</span></div><p class="diag__msg">The spec fails closed at the deploy clock, so there is nothing to simulate. Fix these first:</p></div>${renderDiagnostics(
      view.errors,
    )}`;
  }
  const { report } = view;
  const allPassed = report.failed === 0;
  const summaryPill = allPassed
    ? pill(`${report.passed}/${report.total} passed`, "ok")
    : view.flipped === report.failed
      ? pill(`${report.passed}/${report.total} match recorded expectations`, "warn")
      : pill(`${report.passed}/${report.total} passed`, "bad");
  const flippedNote =
    view.flipped > 0
      ? `<span class="dim">${view.flipped} decision${view.flipped === 1 ? "" : "s"} flipped because vector clocks were overridden with <code>${escapeHtml(
          view.overrideClock ?? "",
        )}</code></span>`
      : view.overrideClock
        ? `<span class="dim">vector clocks overridden with <code>${escapeHtml(view.overrideClock)}</code></span>`
        : `<span class="dim">each vector evaluated at its own <code>nowUtc</code></span>`;
  const errors = report.errors.length
    ? `<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">suite errors</span></div><pre class="code">${escapeHtml(
        prettyJson(report.errors),
      )}</pre></div>`
    : "";
  return `${head}<div class="summary summary--sim">${summaryPill}${flippedNote}</div>${errors}
<div class="table-wrap"><table class="table table--sim">
<thead><tr><th>Vector · matched artifacts · trace</th><th>Cloud</th><th>Clock</th><th>Expected</th><th>Actual</th><th>Result</th></tr></thead>
<tbody>${view.rows.map(renderVectorRow).join("")}</tbody></table></div>`;
}

export function renderNoBundle(): string {
  return `<div class="empty empty--bad">${pill("failed closed", "bad")} No <code>PolicyBundle</code> was emitted — resolve the <b>error</b> diagnostics on the Overview tab.</div>`;
}

// ---------------------------------------------------------------------------------------------
// Workbench · shared
// ---------------------------------------------------------------------------------------------

function bridgeErrorCard(message: string): string {
  return `<div class="diag diag--error"><div class="diag__title"><span class="diag__sev">bridge error</span></div><p class="diag__msg">${escapeHtml(message)}</p></div>`;
}

/** `+12`, `-3`, `0` with thousands separators. */
export function formatSigned(n: number): string {
  if (n > 0) {
    return `+${formatBytes(n)}`;
  }
  if (n < 0) {
    return `-${formatBytes(-n)}`;
  }
  return "0";
}

function stat(value: string, label: string, tone: "" | "t-bad" | "t-warn" | "t-ok" = ""): string {
  return `<div class="stat"><span class="stat__n ${tone}">${escapeHtml(value)}</span><span class="stat__l">${escapeHtml(label)}</span></div>`;
}

function awsKind(policyType: AwsPolicyDoc["policyType"]): string {
  return policyType === "RESOURCE_CONTROL_POLICY" ? "RCP" : "SCP";
}

function textReport(summary: string, text: string): string {
  return `<details class="details"><summary>${summary}</summary><pre class="code"><code>${escapeHtml(text)}</code></pre></details>`;
}

// ---------------------------------------------------------------------------------------------
// Workbench · Check (Day-2 health: waiver expiry + AWS byte budgets)
// ---------------------------------------------------------------------------------------------

export type CheckStatus = "PASS" | "WARN" | "FAIL";

export function checkStatus(output: CheckBridgeOutput): CheckStatus {
  if (output.report.hasErrors) {
    return "FAIL";
  }
  return output.report.hasWarnings ? "WARN" : "PASS";
}

const CHECK_TONE: Readonly<Record<CheckStatus, Tone>> = { PASS: "ok", WARN: "warn", FAIL: "bad" };

function waiverPill(waiver: WaiverStatus): string {
  switch (waiver.status) {
    case "expired":
      return pill("expired", "bad");
    case "expiring_soon":
      return pill("expiring soon", "warn");
    default:
      return pill("healthy", "ok");
  }
}

function budgetTone(status: AwsBudgetStatus["status"]): Tone {
  switch (status) {
    case "exceeded":
      return "bad";
    case "high":
      return "warn";
    default:
      return "ok";
  }
}

export function renderBudgetStatus(budget: AwsBudgetStatus): string {
  const pct = Math.min(100, (budget.byteLen / budget.maxBytes) * 100);
  const tone = budgetTone(budget.status);
  return `<div class="meter">
  <div class="meter__label"><span>${pill(awsKind(budget.policyType), "info")} <code>${escapeHtml(budget.logicalId)}</code> ${pill(
    budget.status,
    tone,
  )}</span><span class="meter__value">${formatBytes(budget.byteLen)} / ${formatBytes(budget.maxBytes)} bytes · ${escapeHtml(
    budget.utilizationPct,
  )}% · ${formatBytes(budget.remainingBytes)} bytes headroom</span></div>
  <div class="meter__track" role="meter" aria-valuemin="0" aria-valuemax="${escapeHtml(budget.maxBytes)}" aria-valuenow="${escapeHtml(budget.byteLen)}">
    <div class="meter__fill meter__fill--${tone}" style="width:${pct.toFixed(2)}%"></div>
  </div>
</div>`;
}

function balanceCallout(budgets: readonly AwsBudgetStatus[], balance: boolean, warnPct: number): string {
  if (budgets.length === 0) {
    return "";
  }
  const hot = budgets.filter((b) => b.status !== "healthy");
  if (hot.length === 0) {
    return balance
      ? `<div class="callout callout--ok">${pill("--balance on", "ok")} Every AWS SCP/RCP slot is below ${escapeHtml(warnPct)}% of its byte budget.</div>`
      : "";
  }
  const slots = `${hot.length} AWS SCP/RCP slot${hot.length === 1 ? "" : "s"}`;
  if (balance) {
    return `<div class="callout callout--bad">${pill("--balance on", "bad")} ${escapeHtml(slots)} still at or above ${escapeHtml(
      warnPct,
    )}% even when balanced — split the policy set or attach it to more targets.</div>`;
  }
  return `<div class="callout callout--warn">${pill("budget", "warn")} <span>${escapeHtml(slots)} at or above ${escapeHtml(
    warnPct,
  )}% of the 5,120-byte limit. <code>--balance</code> spreads statements evenly across slots instead of filling slot 0 first.</span><button type="button" class="btn btn--seg" data-enable-balance>Enable <code>--balance</code></button></div>`;
}

export interface CheckViewInput {
  readonly output: CheckBridgeOutput | null;
  /** Whether `--balance` is currently on (drives the callout). */
  readonly balance: boolean;
  /** False when the spec failed closed, so the byte-budget check was skipped. */
  readonly bundleAvailable: boolean;
  readonly bridgeError?: string | undefined;
}

export function renderCheck(input: CheckViewInput): string {
  if (input.bridgeError) {
    return bridgeErrorCard(input.bridgeError);
  }
  if (!input.output) {
    return empty("Compile a policy to run the Day-2 health check.");
  }
  const { report } = input.output;
  const status = checkStatus(input.output);
  const expired = report.waivers.filter((w) => w.status === "expired").length;
  const expiring = report.waivers.filter((w) => w.status === "expiring_soon").length;
  const peak = report.awsBudgets.reduce((max, b) => Math.max(max, b.utilizationPct), 0);
  const summary = `<div class="summary">
  <div class="summary__verdict"><span class="check-status check-status--${CHECK_TONE[status]}">${status}</span><span class="dim">Day-2 health at <code>${escapeHtml(
    report.nowUtc,
  )}</code> · warn ≤ ${escapeHtml(report.warnExpiringDays)} days to expiry · warn ≥ ${escapeHtml(report.warnBudgetPct)}% byte budget</span></div>
  <div class="stats">
    ${stat(String(report.waivers.length), "waivers")}
    ${stat(String(expiring), "expiring soon", expiring ? "t-warn" : "")}
    ${stat(String(expired), "expired", expired ? "t-bad" : "")}
    ${stat(input.bundleAvailable ? String(report.awsBudgets.length) : "—", "AWS SCP/RCP")}
    ${stat(input.bundleAvailable && report.awsBudgets.length ? `${peak}%` : "—", "peak budget", peak >= report.warnBudgetPct ? "t-warn" : "")}
  </div>
</div>`;

  const waivers = report.waivers.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Waiver</th><th>Policy</th><th>Scope</th><th>Owner</th><th>Expires</th><th>Days left</th><th>Status</th></tr></thead><tbody>${report.waivers
        .map(
          (w) =>
            `<tr class="${w.status === "expired" ? "row--bad" : w.status === "expiring_soon" ? "row--warn" : ""}"><td><code>${escapeHtml(
              w.waiverId,
            )}</code></td><td><code>${escapeHtml(w.policyId)}</code></td><td>${w.scope ? escapeHtml(w.scope) : '<span class="dim">—</span>'}</td><td>${escapeHtml(
              w.owner,
            )}</td><td><code class="nowrap">${escapeHtml(w.expiresAt)}</code></td><td class="mono">${escapeHtml(w.daysRemaining)}</td><td>${waiverPill(w)}</td></tr>`,
        )
        .join("")}</tbody></table></div>`
    : empty("No waivers declared in this policy set.");

  const budgets = !input.bundleAvailable
    ? `<div class="empty empty--bad">${pill("failed closed", "bad")} No <code>PolicyBundle</code> — the byte-budget check was skipped.</div>`
    : report.awsBudgets.length
      ? `${balanceCallout(report.awsBudgets, input.balance, report.warnBudgetPct)}<div class="meters">${report.awsBudgets
          .map(renderBudgetStatus)
          .join("")}</div>`
      : empty("No AWS SCPs or RCPs in this bundle.");

  const findings = report.diagnostics.length
    ? renderDiagnostics(report.diagnostics)
    : `<div class="diag diag--clean">${pill("clean", "ok")} No Day-2 findings — waivers and byte budgets are healthy.</div>`;

  return `${summary}
${section("Findings", findings, `${report.diagnostics.length} total`)}
${section("Waiver expiry forecast", waivers, `${report.waivers.length} declared`)}
${section("AWS SCP / RCP byte-budget headroom", budgets, `${input.balance ? "--balance on" : "first-fit packing"} · limit ${formatBytes(AWS_POLICY_BYTE_LIMIT)} bytes`)}
${textReport("<code>poly check</code> text report", input.output.text)}`;
}

// ---------------------------------------------------------------------------------------------
// Workbench · Diff (semantic diff + behavioral ALLOW <-> DENY flips vs a baseline bundle)
// ---------------------------------------------------------------------------------------------

export const DIFF_EMPTY_MESSAGE =
  "No changes from preset baseline — edit the TypeScript policy on the left to see live semantic diffs and behavioral flips.";

function kindPill(kind: ChangeKind): string {
  switch (kind) {
    case "added":
      return pill("+ added", "ok");
    case "removed":
      return pill("- removed", "bad");
    default:
      return pill("~ modified", "warn");
  }
}

function changeList(changes: readonly string[]): string {
  return changes.length ? `<ul class="changes">${changes.map((c) => `<li>${escapeHtml(c)}</li>`).join("")}</ul>` : "";
}

function oldNew(oldSummary: string | null, newSummary: string | null): string {
  const parts: string[] = [];
  if (oldSummary !== null && oldSummary !== newSummary) {
    parts.push(`<div class="delta-line delta-line--old"><span class="dim">old</span> ${escapeHtml(oldSummary)}</div>`);
  }
  if (newSummary !== null) {
    parts.push(`<div class="delta-line delta-line--new"><span class="dim">new</span> ${escapeHtml(newSummary)}</div>`);
  }
  return parts.join("");
}

function sidChips(prefix: string, sids: readonly string[]): string {
  return sids.length ? `<div class="kv"><span>${escapeHtml(prefix)}</span><div>${chips(sids)}</div></div>` : "";
}

type DiffRow = { readonly kind: ChangeKind; readonly label: string; readonly detail: string };

function changeEntryRow(entry: ChangeEntry): DiffRow {
  return {
    kind: entry.kind,
    label: `<code>${escapeHtml(entry.logicalId)}</code>`,
    detail: `${oldNew(entry.oldSummary, entry.newSummary)}${changeList(entry.changes)}`,
  };
}

function awsPolicyRow(kind: "SCP" | "RCP", d: AwsPolicyDiff): DiffRow {
  const bytes = `<div class="mono small">${d.oldBytes === null ? "—" : formatBytes(d.oldBytes)} → ${
    d.newBytes === null ? "—" : formatBytes(d.newBytes)
  } bytes <span class="${d.byteDelta > 0 ? "t-warn" : d.byteDelta < 0 ? "t-ok" : "dim"}">(${formatSigned(d.byteDelta)})</span></div>`;
  return {
    kind: d.kind,
    label: `${pill(kind, "info")} <strong>${escapeHtml(d.name)}</strong><div class="dim"><code>${escapeHtml(d.logicalId)}</code></div>`,
    detail: `${bytes}${sidChips("+ Sids", d.addedSids)}${sidChips("- Sids", d.removedSids)}${sidChips("~ Sids", d.modifiedSids)}${changeList(d.changes)}`,
  };
}

function initiativeRow(d: AzureInitiativeDiff): DiffRow {
  return {
    kind: d.kind,
    label: `<strong>${escapeHtml(d.name)}</strong><div class="dim"><code>${escapeHtml(d.logicalId)}</code></div>`,
    detail: `${sidChips("+ members", d.addedMembers)}${sidChips("- members", d.removedMembers)}${sidChips("~ members", d.modifiedMembers)}${changeList(d.changes)}`,
  };
}

function orgPolicyRow(d: GcpOrgPolicyDiff): DiffRow {
  return {
    kind: d.kind,
    label: `<code>${escapeHtml(d.constraintName)}</code><div class="dim">@ <code>${escapeHtml(d.parentTarget)}</code></div>`,
    detail: `${oldNew(d.oldSummary, d.newSummary)}${changeList(d.changes)}`,
  };
}

function diffTable(rows: readonly DiffRow[]): string {
  return `<div class="table-wrap"><table class="table table--diff"><thead><tr><th>Change</th><th>Artifact</th><th>Details</th></tr></thead><tbody>${rows
    .map(
      (r) =>
        `<tr class="row--${r.kind}"><td>${kindPill(r.kind)}</td><td>${r.label}</td><td>${r.detail}</td></tr>`,
    )
    .join("")}</tbody></table></div>`;
}

function flipLabel(flip: BehaviorFlip): string {
  if (flip.oldDecision === "deny" && flip.newDecision === "allow") {
    return flip.regression ? "REGRESSION · DENY → ALLOW" : "DENY → ALLOW";
  }
  if (flip.regression) {
    return "REGRESSION · ALLOW → DENY";
  }
  return flip.newDecision === flip.expected ? "now passes" : "changed";
}

function renderFlip(flip: BehaviorFlip): string {
  const opened = flip.oldDecision === "deny" && flip.newDecision === "allow";
  const cls = flip.regression ? (opened ? "flip--open" : "flip--regression") : "flip--fixed";
  const tone: Tone = flip.regression ? "bad" : flip.newDecision === flip.expected ? "ok" : "warn";
  return `<li class="flip ${cls}">
  <div class="flip__decision">${decisionPill(flip.oldDecision)}<span class="flip__arrow" aria-hidden="true">→</span>${decisionPill(flip.newDecision)}</div>
  <div class="flip__body"><strong>${escapeHtml(flip.vectorId)}</strong> ${pill(flip.cloud, "info")}<div class="dim small">suite <code>${escapeHtml(
    flip.suite,
  )}</code> · expected ${escapeHtml(flip.expected.toUpperCase())}</div></div>
  <div class="flip__tag">${pill(flipLabel(flip), tone)}</div>
</li>`;
}

export function renderBehaviorFlips(flips: readonly BehaviorFlip[]): string {
  const rank = (f: BehaviorFlip): number =>
    f.regression ? (f.oldDecision === "deny" && f.newDecision === "allow" ? 0 : 1) : 2;
  const sorted = [...flips].sort((a, b) => rank(a) - rank(b) || a.vectorId.localeCompare(b.vectorId));
  return `<ul class="flips">${sorted.map(renderFlip).join("")}</ul>`;
}

export interface DiffViewInput {
  readonly output: DiffBridgeOutput | null;
  /** Describes the baseline bundle, e.g. `preset 01-restrict-regions @ 2026-12-02T00:00:00Z`. */
  readonly baselineLabel: string | null;
  /** Conformance suite simulated for behavioral flips (`null` when none is selected). */
  readonly suiteLabel: string | null;
  /** Shown instead of a diff when there is nothing to compare (no baseline, failed closed…). */
  readonly note?: string | undefined;
  readonly bridgeError?: string | undefined;
}

export function renderDiff(input: DiffViewInput): string {
  const context = `<div class="dim sim-context">Baseline ${
    input.baselineLabel ? `<code>${escapeHtml(input.baselineLabel)}</code>` : "<b>not set</b>"
  } · behavioral flips via ${
    input.suiteLabel ? `<code>${escapeHtml(input.suiteLabel)}</code>` : "<b>no suite</b> (pick one on the Simulator tab)"
  } · runs <code>diff_json</code> in WASM</div>`;
  if (input.bridgeError) {
    return `${context}${bridgeErrorCard(input.bridgeError)}`;
  }
  if (!input.output) {
    return `${context}${empty(input.note ?? "Load a preset to snapshot a baseline bundle.")}`;
  }
  const { diff } = input.output;
  if (!diff.hasChanges && diff.behaviorFlips.length === 0) {
    return `${context}<div class="empty empty--ok">${pill("unchanged", "ok")} ${escapeHtml(DIFF_EMPTY_MESSAGE)}</div>`;
  }
  const s = diff.summary;
  const regressions = diff.behaviorFlips.filter((f) => f.regression).length;
  const opened = diff.behaviorFlips.filter((f) => f.oldDecision === "deny" && f.newDecision === "allow").length;
  const verdict =
    regressions > 0
      ? pill(`${regressions} behavioral regression${regressions === 1 ? "" : "s"}`, "bad")
      : diff.behaviorFlips.length > 0
        ? pill(`${diff.behaviorFlips.length} behavioral flip${diff.behaviorFlips.length === 1 ? "" : "s"}`, "warn")
        : pill("semantic changes · no behavioral flips", "info");
  const summary = `<div class="summary">
  <div class="summary__verdict">${verdict}${opened ? `<span class="t-bad">${opened} DENY → ALLOW</span>` : ""}</div>
  <div class="stats">
    ${stat(`+${s.added}`, "added", s.added ? "t-ok" : "")}
    ${stat(`-${s.removed}`, "removed", s.removed ? "t-bad" : "")}
    ${stat(`~${s.modified}`, "modified", s.modified ? "t-warn" : "")}
    ${stat(formatSigned(s.coverageChanged), "coverage Δ")}
    ${stat(formatSigned(s.awsByteDelta), "AWS bytes Δ", s.awsByteDelta > 0 ? "t-warn" : s.awsByteDelta < 0 ? "t-ok" : "")}
  </div>
</div>`;

  const flips = diff.behaviorFlips.length
    ? section("Behavioral flips (ALLOW ↔ DENY)", renderBehaviorFlips(diff.behaviorFlips), `${regressions} regression${regressions === 1 ? "" : "s"}`)
    : "";

  const groups: { title: string; rows: DiffRow[] }[] = [
    {
      title: "AWS · SCPs & RCPs",
      rows: [...diff.aws.scps.map((d) => awsPolicyRow("SCP", d)), ...diff.aws.rcps.map((d) => awsPolicyRow("RCP", d))],
    },
    { title: "AWS · attachments", rows: diff.aws.attachments.map(changeEntryRow) },
    { title: "Azure · custom definitions", rows: diff.azure.customDefinitions.map(changeEntryRow) },
    { title: "Azure · initiatives", rows: diff.azure.initiatives.map(initiativeRow) },
    { title: "Azure · assignments", rows: diff.azure.assignments.map(changeEntryRow) },
    { title: "Azure · exemptions", rows: diff.azure.exemptions.map(changeEntryRow) },
    { title: "GCP · custom constraints", rows: diff.gcp.customConstraints.map(changeEntryRow) },
    { title: "GCP · org policies", rows: diff.gcp.orgPolicies.map(orgPolicyRow) },
    { title: "Coverage", rows: diff.coverage.map(changeEntryRow) },
  ];
  const sections = groups
    .filter((g) => g.rows.length > 0)
    .map((g) => section(g.title, diffTable(g.rows), `${g.rows.length}`))
    .join("\n");

  return `${context}${summary}
${flips}
${sections}
${textReport("<code>poly diff</code> text report", input.output.text)}`;
}

// ---------------------------------------------------------------------------------------------
// Workbench · Import (brownfield audit & lift into @poly/dsl)
// ---------------------------------------------------------------------------------------------

export type ImportSource = "aws-scp" | "aws-rcp" | "azure" | "gcp";

export const IMPORT_SOURCES: Readonly<Record<ImportSource, { readonly label: string; readonly cloud: ImportCloud; readonly isRcp: boolean }>> =
  Object.freeze({
    "aws-scp": { label: "AWS SCP", cloud: "aws", isRcp: false },
    "aws-rcp": { label: "AWS RCP", cloud: "aws", isRcp: true },
    azure: { label: "Azure Policy", cloud: "azure", isRcp: false },
    gcp: { label: "GCP Org Policy", cloud: "gcp", isRcp: false },
  });

export interface ImportSample {
  readonly id: string;
  readonly source: ImportSource;
  readonly label: string;
  readonly name: string;
  readonly documentJson: string;
}

/** Built-in one-click samples for the Import tab (each lifts into compilable `@poly/dsl`). */
export const IMPORT_SAMPLES: readonly ImportSample[] = Object.freeze([
  {
    id: "aws-legacy-scp",
    source: "aws-scp",
    label: "Legacy AWS SCP (no break-glass)",
    name: "legacy-guardrails-scp.json",
    documentJson: prettyJson({
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "DenyOutsideApprovedRegions",
          Effect: "Deny",
          NotAction: ["iam:*", "organizations:*", "sts:*", "support:*"],
          Resource: "*",
          Condition: { StringNotEquals: { "aws:RequestedRegion": ["us-east-1", "eu-west-1"] } },
        },
        {
          Sid: "DenyCloudTrailTampering",
          Effect: "Deny",
          Action: ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail"],
          Resource: "*",
        },
        {
          Sid: "DenyLeaveOrganization",
          Effect: "Deny",
          Action: "organizations:LeaveOrganization",
          Resource: "*",
        },
      ],
    }),
  },
  {
    id: "azure-allowed-locations",
    source: "azure",
    label: "Azure “Allowed locations” assignment",
    name: "allowed-locations-assignment.json",
    documentJson: prettyJson({
      name: "allowed-locations",
      displayName: "Allowed locations",
      type: "Microsoft.Authorization/policyAssignments",
      id: "/providers/Microsoft.Management/managementGroups/corp/providers/Microsoft.Authorization/policyAssignments/allowed-locations",
      scope: "/providers/Microsoft.Management/managementGroups/corp",
      policyDefinitionId: "/providers/Microsoft.Authorization/policyDefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c",
      enforcementMode: "Default",
      parameters: { listOfAllowedLocations: { value: ["eastus", "westeurope"] } },
    }),
  },
  {
    id: "gcp-public-access-prevention",
    source: "gcp",
    label: "GCP storage.publicAccessPrevention",
    name: "org-policies.json",
    documentJson: prettyJson([
      {
        name: "organizations/123456789012/policies/storage.publicAccessPrevention",
        spec: { rules: [{ enforce: true }] },
      },
    ]),
  },
]);

export interface ImportFindingView {
  readonly severity: FindingSeverity;
  readonly kind: string;
  /** Document plus statement / item reference. */
  readonly location: string;
  readonly message: string;
  readonly remediation: string | null;
}

export interface ImportPolicyView {
  readonly id: string;
  readonly source: string;
  readonly mapping: ImportMapping;
}

/** Cloud-agnostic view of the three importer report shapes. */
export interface ImportView {
  readonly cloud: ImportCloud;
  readonly findings: readonly ImportFindingView[];
  readonly policies: readonly ImportPolicyView[];
  readonly lifted: number;
  readonly escapeHatches: number;
  readonly errors: number;
  readonly warnings: number;
  readonly infos: number;
  readonly generatedTs: string;
}

function at(document: string, item: string | null | undefined): string {
  return item ? `${document} · ${item}` : document;
}

export function summarizeImport(output: ImportBridgeOutput): ImportView {
  let findings: ImportFindingView[];
  let policies: ImportPolicyView[];
  switch (output.cloud) {
    case "aws":
      findings = output.report.findings.map((f) => ({ ...f, location: at(f.document, f.sid) }));
      policies = output.report.policies.map((p) => ({ id: p.id, source: at(p.sourceDocument, p.sourceSid), mapping: p.mapping }));
      break;
    case "azure":
      findings = output.report.findings.map((f) => ({ ...f, location: at(f.document, f.source) }));
      policies = output.report.policies.map((p) => ({
        id: p.id,
        source: at(p.sourceDocument, `${p.sourceKind} ${p.sourceName}`),
        mapping: p.mapping,
      }));
      break;
    default:
      findings = output.report.findings.map((f) => ({ ...f, location: at(f.document, f.item) }));
      policies = output.report.policies.map((p) => ({ id: p.id, source: at(p.sourceDocument, p.constraint), mapping: p.mapping }));
      break;
  }
  const count = (s: FindingSeverity): number => findings.filter((f) => f.severity === s).length;
  return {
    cloud: output.cloud,
    findings: findings.map(({ severity, kind, location, message, remediation }) => ({ severity, kind, location, message, remediation })),
    policies,
    lifted: policies.filter((p) => p.mapping.type === "portable_control").length,
    escapeHatches: policies.filter((p) => p.mapping.type === "escape_hatch").length,
    errors: count("error"),
    warnings: count("warning"),
    infos: count("info"),
    generatedTs: output.report.generatedTs,
  };
}

const SEVERITY_TONE: Readonly<Record<FindingSeverity, Tone>> = { error: "bad", warning: "warn", info: "info" };

function mappingPill(mapping: ImportMapping): string {
  return mapping.type === "portable_control"
    ? `${pill("lifted", "ok")} <code>${escapeHtml(mapping.slug)}</code>`
    : `${pill("escape hatch", "warn")} <code>${escapeHtml(mapping.kind)}</code>`;
}

function renderImportFinding(f: ImportFindingView): string {
  return `<article class="diag diag--${f.severity}">
  <div class="diag__title">${pill(f.severity, SEVERITY_TONE[f.severity])}<span class="diag__code">[${escapeHtml(f.kind)}]</span><span class="dim small">${escapeHtml(
    f.location,
  )}</span></div>
  <p class="diag__msg">${escapeHtml(f.message)}</p>
  ${f.remediation ? `<p class="diag__hint"><b>hint</b> ${escapeHtml(f.remediation)}</p>` : ""}
</article>`;
}

export interface ImportViewInput {
  readonly output: ImportBridgeOutput | null;
  readonly bridgeError?: string | undefined;
  /** True right after the generated DSL was loaded into the editor. */
  readonly loaded?: boolean | undefined;
}

export function renderImport(input: ImportViewInput): string {
  if (input.bridgeError) {
    return bridgeErrorCard(input.bridgeError);
  }
  if (!input.output) {
    return empty("Pick a source format, load a sample or paste a legacy policy document, then click Audit & Lift.");
  }
  const view = summarizeImport(input.output);
  const verdict =
    view.errors > 0
      ? pill(`${view.errors} error${view.errors === 1 ? "" : "s"} · review before applying`, "bad")
      : view.warnings > 0
        ? pill(`${view.warnings} warning${view.warnings === 1 ? "" : "s"}`, "warn")
        : pill("clean lift", "ok");
  const summary = `<div class="summary">
  <div class="summary__verdict">${verdict}<span class="dim">audited by <code>import_${view.cloud}_json</code> in WASM</span></div>
  <div class="stats">
    ${stat(String(view.errors), "errors", view.errors ? "t-bad" : "")}
    ${stat(String(view.warnings), "warnings", view.warnings ? "t-warn" : "")}
    ${stat(String(view.infos), "info")}
    ${stat(String(view.lifted), "lifted controls", view.lifted ? "t-ok" : "")}
    ${stat(String(view.escapeHatches), "escape hatches", view.escapeHatches ? "t-warn" : "")}
  </div>
</div>`;
  const findings = view.findings.length
    ? view.findings.map(renderImportFinding).join("")
    : `<div class="diag diag--clean">${pill("clean", "ok")} No audit findings.</div>`;
  const policies = view.policies.length
    ? `<div class="table-wrap"><table class="table"><thead><tr><th>Generated policy</th><th>Source</th><th>Mapping</th></tr></thead><tbody>${view.policies
        .map(
          (p) =>
            `<tr><td><code>${escapeHtml(p.id)}</code></td><td>${escapeHtml(p.source)}</td><td>${mappingPill(p.mapping)}</td></tr>`,
        )
        .join("")}</tbody></table></div>`
    : empty("No policies were generated.");
  const ts = view.generatedTs.trim()
    ? `<div class="file-meta"><span><code>@poly/dsl</code> · ${view.generatedTs.split("\n").length} lines</span><button type="button" class="btn btn--primary" data-import-load>${
        input.loaded ? "Loaded ✓ — compiling live" : "Load into Editor"
      }</button></div><pre class="code code--tall"><code>${escapeHtml(view.generatedTs)}</code></pre>`
    : empty("The importer generated no TypeScript (the document failed closed).");
  return `${summary}
${section("Audit findings", findings, `${view.findings.length}`)}
${section("Lifted vs escape-hatch breakdown", policies, `${view.lifted} lifted · ${view.escapeHatches} escape hatch${view.escapeHatches === 1 ? "" : "es"}`)}
${section("Generated TypeScript", ts, "evaluates in the sandboxed @poly/dsl runner")}
${textReport(`<code>poly import ${view.cloud}</code> text report`, input.output.text)}`;
}
