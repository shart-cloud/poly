/**
 * Pure HTML-string renderers for the playground panes. No DOM access here, so every view is
 * unit-testable under `bun test`; `app.ts` owns the DOM and event wiring.
 */

import type { SimulationView, VectorRow } from "./simulator.ts";
import type {
  AwsPolicyDoc,
  AzurePolicyRef,
  CompileOutput,
  CoverageEntry,
  Diagnostic,
  GcpOrgPolicyRule,
  PolicyBundle,
  TerraformOutput,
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
