import { afterEach, describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { evaluatePolicyFile } from "./eval.ts";
import { POLICY_SPEC_VERSION, type PolicySpec } from "./index.ts";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "polyscript-dsl-eval-"));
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

describe("@polyscript/dsl eval CLI helper", () => {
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
});
