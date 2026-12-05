import { afterEach, describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { evaluateConformanceFile, evaluatePolicyFile } from "./eval.ts";
import {
  CONFORMANCE_SUITE_VERSION,
  POLICY_SPEC_VERSION,
  type ConformanceSuite,
  type PolicySpec,
} from "./index.ts";

const tempDirs: string[] = [];

interface ProcResult {
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
}

async function run(args: readonly string[]): Promise<ProcResult> {
  const proc = Bun.spawn(["bun", ...args], { stdout: "pipe", stderr: "pipe" });
  const [stdout, stderr, exitCode] = await Promise.all([
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
    proc.exited,
  ]);
  return { exitCode, stdout, stderr };
}

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "poly-dsl-eval-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir && fs.existsSync(dir)) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

describe("@poly/dsl eval CLI helper", () => {
  const dslIndexPath = path.resolve(import.meta.dir, "index.ts");
  const evalEntryPath = path.resolve(import.meta.dir, "eval.ts");

  it("evaluates a default-exported PolicySpec via evaluatePolicyFile and CLI stdout", async () => {
    const dir = makeTempDir();
    const policyFile = path.join(dir, "policies.ts");

    fs.writeFileSync(
      policyFile,
      `import { controls, defineOrg, definePolicySet, policy } from ${JSON.stringify(dslIndexPath)};

export const org = defineOrg({
  breakGlass: {
    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
  },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
  },
});

export default definePolicySet({
  org,
  policies: [
    policy("restrict-regions")
      .description("Restrict to US regions")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "us-west-2"] })),
  ],
});
`,
      "utf8",
    );

    const directSpec = await evaluatePolicyFile(policyFile);
    expect(directSpec.schemaVersion).toBe(POLICY_SPEC_VERSION);
    expect(directSpec.policies).toHaveLength(1);
    expect(directSpec.policies[0]?.sourceSpan?.file).toContain("policies.ts");
    expect(directSpec.policies[0]?.sourceSpan?.line).toBe(19);

    const proc = Bun.spawn(["bun", evalEntryPath, policyFile], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const stdout = await new Response(proc.stdout).text();
    const stderr = await new Response(proc.stderr).text();
    const exitCode = await proc.exited;

    expect(exitCode).toBe(0);
    expect(stderr).toBe("");

    const parsed = JSON.parse(stdout) as PolicySpec;
    expect(parsed).toEqual(directSpec);
  });

  it("exits non-zero when CLI argument is missing or default export is invalid", async () => {
    const missingArg = Bun.spawn(["bun", evalEntryPath], {
      stdout: "pipe",
      stderr: "pipe",
    });
    expect(await missingArg.exited).toBe(2);

    const dir = makeTempDir();
    const badFile = path.join(dir, "bad.ts");
    fs.writeFileSync(badFile, `export default { notAPolicySpec: true };\n`, "utf8");

    const badProc = Bun.spawn(["bun", evalEntryPath, badFile], {
      stdout: "pipe",
      stderr: "pipe",
    });
    const stderr = await new Response(badProc.stderr).text();
    expect(await badProc.exited).toBe(1);
    expect(stderr).toContain("not a valid PolicySpec");
  });

  it("evaluates a default-exported ConformanceSuite via --suite and evaluateConformanceFile", async () => {
    const dir = makeTempDir();
    const testFile = path.join(dir, "policies.test.ts");
    fs.writeFileSync(
      testFile,
      `import { assertAllowed, assertDenied, awsCall, definePolicyTests, gcpOperation } from ${JSON.stringify(dslIndexPath)};

const now = "2026-12-02T00:00:00Z";

export default () =>
  definePolicyTests({
    control: "restrict_regions",
    vectors: [
      assertDenied({
        id: "aws-deny-disallowed-region",
        description: "Deny ap-southeast-1",
        cloud: "aws",
        targetPath: ["r-ab12", "ou-ab12-prod0001"],
        nowUtc: now,
        input: awsCall({
          principalArn: "arn:aws:iam::111122223333:role/AppDeployer",
          action: "ec2:RunInstances",
          context: { "aws:RequestedRegion": "ap-southeast-1" },
        }),
      }),
      assertAllowed({
        id: "gcp-allow-eu",
        description: "Allow europe-west1",
        cloud: "gcp",
        targetPath: ["organizations/123456789"],
        nowUtc: now,
        input: gcpOperation({ resourceType: "storage.googleapis.com/Bucket", location: "europe-west1" }),
      }),
    ],
  });
`,
      "utf8",
    );

    const direct = await evaluateConformanceFile(testFile);
    expect(direct.schemaVersion).toBe(CONFORMANCE_SUITE_VERSION);
    expect(direct.control).toBe("restrict_regions");
    expect(direct.vectors.map((v) => [v.id, v.expected])).toEqual([
      ["aws-deny-disallowed-region", "deny"],
      ["gcp-allow-eu", "allow"],
    ]);

    const cli = await run([evalEntryPath, "--suite", testFile]);
    expect(cli.stderr).toBe("");
    expect(cli.exitCode).toBe(0);
    expect(cli.stdout.endsWith("}\n")).toBe(true);
    const parsed = JSON.parse(cli.stdout) as ConformanceSuite;
    expect(parsed).toEqual(direct);
    expect(Object.keys(parsed)).toEqual(["control", "schemaVersion", "vectors"]);

    // Deterministic across runs.
    const again = await run([evalEntryPath, "--suite", testFile]);
    expect(again.stdout).toBe(cli.stdout);

    // The default (no flag) mode stays strict on policy-spec.v1.
    const strict = await run([evalEntryPath, testFile]);
    expect(strict.exitCode).toBe(1);
    expect(strict.stderr).toContain("not a valid PolicySpec");
  });

  it("rejects non-suites and missing arguments in --suite mode", async () => {
    const missing = await run([evalEntryPath, "--suite"]);
    expect(missing.exitCode).toBe(2);
    expect(missing.stderr).toContain("--suite <policies.test.ts>");

    const dir = makeTempDir();
    const specLike = path.join(dir, "spec.ts");
    fs.writeFileSync(
      specLike,
      `export default { schemaVersion: ${JSON.stringify(POLICY_SPEC_VERSION)}, org: {}, policies: [] };\n`,
      "utf8",
    );
    const wrongKind = await run([evalEntryPath, "--suite", specLike]);
    expect(wrongKind.exitCode).toBe(1);
    expect(wrongKind.stderr).toContain("not a valid ConformanceSuite");
    expect(wrongKind.stderr).toContain('Error evaluating policy test file');

    const noDefault = path.join(dir, "nodefault.test.ts");
    fs.writeFileSync(noDefault, "export const x = 1;\n", "utf8");
    await expect(evaluateConformanceFile(noDefault)).rejects.toThrow(
      /must have a default export created with definePolicyTests/,
    );

    const rawVectors = path.join(dir, "raw.test.ts");
    fs.writeFileSync(
      rawVectors,
      `export default { schemaVersion: ${JSON.stringify(CONFORMANCE_SUITE_VERSION)}, control: "c", vectors: [{ id: "x" }] };\n`,
      "utf8",
    );
    await expect(evaluateConformanceFile(rawVectors)).rejects.toThrow(/not a valid ConformanceSuite/);
  });
});
