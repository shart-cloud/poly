import { describe, expect, it } from "bun:test";
import { POLICY_BUNDLE_VERSION, type PolicyBundle } from "./index.ts";

describe("@polyscript/alchemy", () => {
  it("exports canonical bundle version and generated PolicyBundle types", () => {
    const sample: PolicyBundle = {
      schemaVersion: POLICY_BUNDLE_VERSION,
      schemaLock: {
        schemaPackVersion: "schema-pack.v1",
        digestSha256: "abc",
        fetchedAtUtc: "2026-12-02T00:00:00Z",
      },
      aws: { scps: [], rcps: [], attachments: [] },
      azure: { customDefinitions: [], initiatives: [], assignments: [], exemptions: [] },
      gcp: { customConstraints: [], orgPolicies: [] },
      coverage: {
        schemaVersion: "coverage.v1",
        generatedAtUtc: "2026-12-02T00:00:00Z",
        entries: [],
      },
    };
    expect(sample.schemaVersion).toBe("policy-bundle.v1");
  });
});
