import { describe, expect, it } from "bun:test";

import {
  AWS_POLICY_BYTE_LIMIT,
  escapeHtml,
  highlightJson,
  renderByteMeter,
  renderCoverage,
  renderDiagnostics,
  renderTerraform,
} from "./render.ts";
import type { AwsPolicyDoc } from "./types.ts";

function scp(byteLen: number): AwsPolicyDoc {
  return {
    logicalId: "aws_scp_r_ab12_slot_0",
    name: "polyscript-r-ab12-0",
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
