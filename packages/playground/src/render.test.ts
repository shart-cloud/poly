import { describe, expect, it } from "bun:test";

import {
  AWS_POLICY_BYTE_LIMIT,
  checkStatus,
  DIFF_EMPTY_MESSAGE,
  escapeHtml,
  formatSigned,
  highlightJson,
  IMPORT_SAMPLES,
  IMPORT_SOURCES,
  renderByteMeter,
  renderCheck,
  renderCoverage,
  renderDiagnostics,
  renderDiff,
  renderImport,
  renderTerraform,
  summarizeImport,
} from "./render.ts";
import type {
  AwsPolicyDoc,
  BundleDiff,
  CheckBridgeOutput,
  DiffBridgeOutput,
  ImportBridgeOutput,
} from "./types.ts";

function scp(byteLen: number): AwsPolicyDoc {
  return {
    logicalId: "aws_scp_r_ab12_slot_0",
    name: "poly-r-ab12-0",
    description: "slot 0",
    policyType: "SERVICE_CONTROL_POLICY",
    documentJson: "{}",
    byteLen,
    sourcePolicyIds: ["p"],
    statementIds: ["S"],
  };
}

describe("render", () => {
  it("escapes HTML in user/evidence-controlled strings", () => {
    expect(escapeHtml(`<img src=x onerror="alert('x')">&`)).toBe(
      "&lt;img src=x onerror=&quot;alert(&#39;x&#39;)&quot;&gt;&amp;",
    );
    const html = highlightJson(JSON.stringify({ "<k>": "</pre><script>", n: 1, b: true, z: null }));
    expect(html).not.toContain("<script>");
    expect(html).toContain('<span class="j-key">&quot;&lt;k&gt;&quot;</span>');
    expect(html).toContain('<span class="j-num">1</span>');
    expect(html).toContain('<span class="j-lit">true</span>');
    expect(html).toContain('<span class="j-lit">null</span>');
  });

  it("renders error/warning diagnostic cards with code, policy, cloud, span, and remediation", () => {
    const html = renderDiagnostics([
      { code: "W_PARTIAL_ENFORCEMENT", severity: "warning", message: "partial", cloud: "aws" },
      {
        code: "E_WAIVER_EXPIRED",
        severity: "error",
        message: "waiver expired",
        policyId: "p1",
        scope: "sandbox",
        remediation: "renew it",
        sourceSpan: { file: "policies/x.ts", line: 12, col: 5 },
      },
    ]);
    expect(html.indexOf("E_WAIVER_EXPIRED")).toBeLessThan(html.indexOf("W_PARTIAL_ENFORCEMENT"));
    expect(html).toContain('<span class="diag__sev">error</span><span class="diag__code">[E_WAIVER_EXPIRED]</span>');
    expect(html).toContain("renew it");
    expect(html).toContain('data-goto-line="12"');
    expect(html).toContain("policies/x.ts:12:5");
    expect(renderDiagnostics([])).toContain("No diagnostics");
  });

  it("renders the coverage matrix with semantic fidelity/status pills", () => {
    const html = renderCoverage([
      {
        policyId: "p",
        cloud: "gcp",
        scope: "prod",
        fidelity: "unsupported",
        status: "skipped",
        artifactLogicalIds: [],
        rationale: "no primitive",
      },
    ]);
    expect(html).toContain("<th>Fidelity</th>");
    expect(html).toContain('pill--bad">unsupported');
    expect(html).toContain('pill--warn">skipped');
    expect(html).toContain("no primitive");
  });

  it("colours the SCP byte-budget meter by utilisation of the 5,120-byte limit", () => {
    expect(AWS_POLICY_BYTE_LIMIT).toBe(5120);
    expect(renderByteMeter(scp(1632), "r-ab12")).toContain("1,632 / 5,120 bytes · 31.9%");
    expect(renderByteMeter(scp(1632), "r-ab12")).toContain("meter__fill--ok");
    expect(renderByteMeter(scp(4000), undefined)).toContain("meter__fill--warn");
    expect(renderByteMeter(scp(5000), undefined)).toContain("meter__fill--bad");
    expect(renderByteMeter(scp(9000), undefined)).toContain("width:100.00%");
  });

  it("renders Terraform sub-tabs and marks clouds with no emitted file", () => {
    const html = renderTerraform({ awsTfJson: '{"resource":{}}', azureTfJson: null, gcpTfJson: "{}" }, "aws");
    expect(html).toContain('data-tf="aws"');
    expect(html).toContain("azure/main.tf.json <span class=\"dim\">(empty)</span>");
    expect(html).toContain('data-copy-tf="aws"');
    expect(renderTerraform({ awsTfJson: null, azureTfJson: null, gcpTfJson: null }, "gcp")).toContain(
      "gcp/main.tf.json is not emitted",
    );
  });
});

// ---------------------------------------------------------------------------------------------
// v0.11 workbench renderers
// ---------------------------------------------------------------------------------------------

const XSS = `<img src=x onerror="alert('pwn')">`;
const XSS_ESCAPED = escapeHtml(XSS);

/** No raw attacker markup survives: the payload only appears entity-escaped. */
function expectNoRawXss(html: string): void {
  expect(html).not.toContain("<img");
  expect(html).not.toContain("<script");
  expect(html).not.toContain('onerror="');
}

function checkOutput(overrides: Partial<CheckBridgeOutput["report"]> = {}, text = "poly check"): CheckBridgeOutput {
  return {
    report: {
      nowUtc: "2026-12-02T00:00:00Z",
      warnExpiringDays: 30,
      warnBudgetPct: 85,
      waivers: [],
      awsBudgets: [],
      diagnostics: [],
      hasWarnings: false,
      hasErrors: false,
      ...overrides,
    },
    text,
    markdown: "",
  };
}

const HOT_BUDGET = {
  logicalId: `aws_scp_${XSS}`,
  policyType: "SERVICE_CONTROL_POLICY",
  byteLen: 4700,
  maxBytes: 5120,
  remainingBytes: 420,
  utilizationPct: 91,
  status: "high",
} as const;

function emptyDiff(overrides: Partial<BundleDiff> = {}): BundleDiff {
  return {
    hasChanges: false,
    summary: { added: 0, removed: 0, modified: 0, coverageChanged: 0, awsByteDelta: 0 },
    aws: { scps: [], rcps: [], attachments: [] },
    azure: { customDefinitions: [], initiatives: [], assignments: [], exemptions: [] },
    gcp: { customConstraints: [], orgPolicies: [] },
    coverage: [],
    behaviorFlips: [],
    ...overrides,
  };
}

function diffOutput(diff: BundleDiff, text = "poly diff"): DiffBridgeOutput {
  return { diff, text, markdown: "" };
}

describe("render · Check tab", () => {
  it("derives PASS / WARN / FAIL from the report", () => {
    expect(checkStatus(checkOutput())).toBe("PASS");
    expect(checkStatus(checkOutput({ hasWarnings: true }))).toBe("WARN");
    expect(checkStatus(checkOutput({ hasWarnings: true, hasErrors: true }))).toBe("FAIL");
  });

  it("renders the status badge, waiver forecast, and budget meters with a --balance call-to-action", () => {
    const html = renderCheck({
      output: checkOutput({
        hasWarnings: true,
        waivers: [
          { waiverId: "wv-soon", policyId: "p", scope: "sandbox", owner: "team", expiresAt: "2026-12-20T00:00:00Z", daysRemaining: 18, status: "expiring_soon" },
          { waiverId: "wv-gone", policyId: "p", owner: "team", expiresAt: "2026-06-01T00:00:00Z", daysRemaining: -184, status: "expired" },
        ],
        awsBudgets: [HOT_BUDGET],
        diagnostics: [{ code: "W_SCP_BUDGET_HIGH", severity: "warning", message: "slot is hot" }],
      }),
      balance: false,
      bundleAvailable: true,
    });
    expect(html).toContain('check-status--warn">WARN');
    expect(html).toContain("[W_SCP_BUDGET_HIGH]");
    expect(html).toContain('pill--warn">expiring soon');
    expect(html).toContain('pill--bad">expired');
    expect(html).toContain("4,700 / 5,120 bytes · 91% · 420 bytes headroom");
    expect(html).toContain("meter__fill--warn");
    expect(html).toContain("data-enable-balance");
    expect(html).toContain("1 AWS SCP/RCP slot at or above 85%");
  });

  it("confirms the fix once --balance clears every hot slot, and notes a skipped budget when failed closed", () => {
    const healthy = { ...HOT_BUDGET, logicalId: "aws_scp_slot_0", byteLen: 3000, remainingBytes: 2120, utilizationPct: 58, status: "healthy" as const };
    const balanced = renderCheck({ output: checkOutput({ awsBudgets: [healthy] }), balance: true, bundleAvailable: true });
    expect(balanced).toContain('check-status--ok">PASS');
    expect(balanced).toContain("callout--ok");
    expect(balanced).not.toContain("data-enable-balance");
    expect(balanced).toContain("No Day-2 findings");

    const stillHot = renderCheck({ output: checkOutput({ awsBudgets: [HOT_BUDGET], hasWarnings: true }), balance: true, bundleAvailable: true });
    expect(stillHot).toContain("callout--bad");
    expect(stillHot).not.toContain("data-enable-balance");

    const closed = renderCheck({ output: checkOutput({ hasErrors: true }), balance: false, bundleAvailable: false });
    expect(closed).toContain('check-status--bad">FAIL');
    expect(closed).toContain("byte-budget check was skipped");
    expect(renderCheck({ output: null, balance: false, bundleAvailable: false, bridgeError: XSS })).toContain(XSS_ESCAPED);
  });

  it("escapes hostile waiver, budget, diagnostic, and text-report strings", () => {
    const html = renderCheck({
      output: checkOutput(
        {
          hasErrors: true,
          waivers: [{ waiverId: XSS, policyId: XSS, scope: XSS, owner: XSS, expiresAt: XSS, daysRemaining: -1, status: "expired" }],
          awsBudgets: [HOT_BUDGET],
          diagnostics: [{ code: XSS, severity: "error", message: XSS, remediation: XSS }],
        },
        `</pre>${XSS}`,
      ),
      balance: false,
      bundleAvailable: true,
    });
    expectNoRawXss(html);
    expect(html).toContain(XSS_ESCAPED);
    expect(html).toContain("&lt;/pre&gt;");
  });
});

describe("render · Diff tab", () => {
  it("shows the clean empty state when nothing changed", () => {
    const html = renderDiff({ output: diffOutput(emptyDiff()), baselineLabel: "preset 01 @ clock", suiteLabel: "restrict_regions.json" });
    expect(html).toContain(escapeHtml(DIFF_EMPTY_MESSAGE));
    expect(html).toContain("No changes from preset baseline");
    expect(html).toContain("<code>preset 01 @ clock</code>");
    expect(html).not.toContain("Behavioral flips");
  });

  it("renders summary metrics, DENY -> ALLOW regressions first, and per-cloud breakdowns", () => {
    const html = renderDiff({
      output: diffOutput(
        emptyDiff({
          hasChanges: true,
          summary: { added: 2, removed: 1, modified: 3, coverageChanged: 4, awsByteDelta: -1234 },
          aws: {
            scps: [
              {
                logicalId: "aws_scp_slot_0",
                name: "poly-r-ab12-0",
                kind: "modified",
                oldBytes: 5000,
                newBytes: 3766,
                byteDelta: -1234,
                addedSids: ["NewSid"],
                removedSids: ["OldSid"],
                modifiedSids: [],
                changes: ["statement order changed"],
              },
            ],
            rcps: [],
            attachments: [],
          },
          gcp: {
            customConstraints: [],
            orgPolicies: [
              { logicalId: "gcp_op", parentTarget: "organizations/1", constraintName: "constraints/gcp.resourceLocations", kind: "removed", oldSummary: "allow in:us", newSummary: null, changes: [] },
            ],
          },
          behaviorFlips: [
            { suite: "restrict_regions", vectorId: "fixed-vector", cloud: "aws", oldDecision: "deny", newDecision: "allow", expected: "allow", regression: false },
            { suite: "restrict_regions", vectorId: "opened-vector", cloud: "gcp", oldDecision: "deny", newDecision: "allow", expected: "deny", regression: true },
          ],
        }),
      ),
      baselineLabel: "preset",
      suiteLabel: "restrict_regions.json",
    });
    expect(html).toContain("+2");
    expect(html).toContain("-1");
    expect(html).toContain("~3");
    expect(html).toContain("coverage Δ");
    expect(html).toContain("-1,234");
    expect(html).toContain("1 behavioral regression");
    expect(html).toContain("REGRESSION · DENY → ALLOW");
    expect(html).toContain("flip--open");
    expect(html.indexOf("opened-vector")).toBeLessThan(html.indexOf("fixed-vector"));
    expect(html).toContain("AWS · SCPs &amp; RCPs");
    expect(html).toContain("GCP · org policies");
    expect(html).not.toContain("Azure · assignments");
    expect(html).toContain('pill--bad">- removed');
    expect(html).toContain("NewSid");
    expect(formatSigned(1234)).toBe("+1,234");
    expect(formatSigned(0)).toBe("0");
  });

  it("explains missing baselines / failed-closed edits and escapes hostile diff strings", () => {
    expect(renderDiff({ output: null, baselineLabel: null, suiteLabel: null, note: XSS })).toContain(XSS_ESCAPED);
    const html = renderDiff({
      output: diffOutput(
        emptyDiff({
          hasChanges: true,
          summary: { added: 1, removed: 0, modified: 0, coverageChanged: 1, awsByteDelta: 10 },
          azure: {
            customDefinitions: [{ logicalId: XSS, kind: "added", oldSummary: null, newSummary: XSS, changes: [XSS] }],
            initiatives: [{ logicalId: XSS, name: XSS, kind: "modified", addedMembers: [XSS], removedMembers: [], modifiedMembers: [], changes: [] }],
            assignments: [],
            exemptions: [],
          },
          coverage: [{ logicalId: XSS, kind: "modified", oldSummary: XSS, newSummary: "new", changes: [] }],
          behaviorFlips: [{ suite: XSS, vectorId: XSS, cloud: "azure", oldDecision: "allow", newDecision: "deny", expected: "allow", regression: true }],
        }),
        `</pre>${XSS}`,
      ),
      baselineLabel: XSS,
      suiteLabel: XSS,
    });
    expectNoRawXss(html);
    expect(html).toContain(XSS_ESCAPED);
    expect(html).toContain("REGRESSION · ALLOW → DENY");
  });
});

function awsImport(overrides: Partial<Extract<ImportBridgeOutput, { cloud: "aws" }>["report"]> = {}): ImportBridgeOutput {
  return {
    cloud: "aws",
    text: "poly import aws",
    markdown: "",
    report: {
      documents: [],
      policies: [
        { id: "protect-audit-logging", sourceDocument: "scp.json", sourceSid: "DenyCloudTrail", mapping: { type: "portable_control", slug: "protect_audit_logging" } },
        { id: "deny-outside-regions", sourceDocument: "scp.json", sourceSid: "DenyRegions", mapping: { type: "escape_hatch", kind: "aws_scp" } },
      ],
      findings: [
        { document: "scp.json", sid: "DenyRegions", severity: "error", kind: "lockout_risk", message: "lockout", remediation: "add break-glass" },
        { document: "scp.json", sid: "DenyCloudTrail", severity: "warning", kind: "missing_break_glass", message: "no break-glass", remediation: null },
        { document: "scp.json", sid: null, severity: "info", kind: "missing_sid", message: "no sid", remediation: null },
      ],
      totalRawBytes: 100,
      totalCompactBytes: 80,
      hasWarnings: true,
      hasErrors: true,
      generatedTs: 'import { policy } from "@poly/dsl";\nexport default 1;',
      ...overrides,
    },
  };
}

describe("render · Import tab", () => {
  it("ships one load-sample per cloud and maps every source format to a cloud", () => {
    expect(IMPORT_SAMPLES.map((s) => IMPORT_SOURCES[s.source].cloud).sort()).toEqual(["aws", "azure", "gcp"]);
    expect(IMPORT_SOURCES["aws-rcp"]).toEqual({ label: "AWS RCP", cloud: "aws", isRcp: true });
    for (const sample of IMPORT_SAMPLES) {
      expect(() => JSON.parse(sample.documentJson)).not.toThrow();
    }
  });

  it("normalizes all three importer report shapes", () => {
    const aws = summarizeImport(awsImport());
    expect(aws).toMatchObject({ cloud: "aws", lifted: 1, escapeHatches: 1, errors: 1, warnings: 1, infos: 1 });
    expect(aws.findings[0]?.location).toBe("scp.json · DenyRegions");

    const counts = { documents: 1, liftedControls: 1, escapeHatches: 0, errors: 0, warnings: 0, infos: 0, hasErrors: false, hasWarnings: false };
    const azure = summarizeImport({
      cloud: "azure",
      text: "",
      markdown: "",
      report: {
        summary: { ...counts, assignments: 1, definitions: 0, policies: 1 },
        policies: [{ id: "restrict-regions", sourceDocument: "a.json", sourceName: "allowed-locations", sourceKind: "assignment", scope: "mg_corp", mapping: { type: "portable_control", slug: "restrict_regions" } }],
        findings: [],
        spec: {},
        generatedTs: "ts",
      },
    });
    expect(azure.policies[0]?.source).toBe("a.json · assignment allowed-locations");
    const gcp = summarizeImport({
      cloud: "gcp",
      text: "",
      markdown: "",
      report: {
        summary: { ...counts, policiesRead: 1, customConstraintsRead: 0, scopes: 1, generatedPolicies: 1 },
        policies: [{ id: "x", scopes: ["root"], sourceDocument: "g.json", sourceNames: ["n"], constraint: "constraints/storage.publicAccessPrevention", mapping: { type: "escape_hatch", kind: "gcp_org_policy" } }],
        findings: [{ document: "g.json", item: "n", severity: "warning", kind: "k", message: "m", remediation: null }],
        spec: {},
        generatedTs: "ts",
      },
    });
    expect(gcp).toMatchObject({ escapeHatches: 1, lifted: 0, warnings: 1 });
  });

  it("renders severity badges, the lifted vs escape-hatch breakdown, and a Load into Editor button", () => {
    const html = renderImport({ output: awsImport() });
    expect(html).toContain("1 error · review before applying");
    expect(html).toContain('pill--bad">error');
    expect(html).toContain('pill--warn">warning');
    expect(html).toContain('pill--info">info');
    expect(html).toContain("[lockout_risk]");
    expect(html).toContain('pill--ok">lifted');
    expect(html).toContain('pill--warn">escape hatch');
    expect(html).toContain("data-import-load");
    expect(html).toContain("Load into Editor");
    expect(html).toContain("&quot;@poly/dsl&quot;");
    expect(renderImport({ output: awsImport(), loaded: true })).toContain("Loaded ✓");
    expect(renderImport({ output: awsImport({ generatedTs: "" }) })).not.toContain("data-import-load");
    expect(renderImport({ output: null })).toContain("Audit &amp; Lift");
  });

  it("escapes hostile findings, sources, generated TypeScript, and bridge errors", () => {
    const html = renderImport({
      output: awsImport({
        policies: [{ id: XSS, sourceDocument: XSS, sourceSid: XSS, mapping: { type: "portable_control", slug: XSS } }],
        findings: [{ document: XSS, sid: XSS, severity: "error", kind: XSS, message: XSS, remediation: XSS }],
        generatedTs: `// </code></pre>${XSS}\n<script>alert(1)</script>`,
      }),
    });
    expectNoRawXss(html);
    expect(html).toContain(XSS_ESCAPED);
    expect(html).toContain("&lt;/code&gt;&lt;/pre&gt;");
    expect(renderImport({ output: null, bridgeError: XSS })).toContain(XSS_ESCAPED);
    expectNoRawXss(renderImport({ output: null, bridgeError: XSS }));
  });
});
