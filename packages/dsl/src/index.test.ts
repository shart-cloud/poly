import { describe, expect, it } from "bun:test";
import { POLICY_SPEC_VERSION, type PolicySpec } from "./index.ts";

describe("@polyscript/dsl", () => {
  it("exports canonical spec version and generated PolicySpec types", () => {
    const sample: PolicySpec = {
      schemaVersion: POLICY_SPEC_VERSION,
      org: {
        breakGlass: { awsPrincipalArns: ["arn:aws:iam::*:role/BreakGlass*"] },
        scopes: {},
      },
      policies: [
        {
          id: "restrict-regions",
          clouds: ["aws", "azure", "gcp"],
          scopes: ["root"],
          intent: {
            kind: "restrict_regions",
            regions: ["us-east-1"],
          },
        },
      ],
    };
    expect(sample.schemaVersion).toBe("policy-spec.v1");
    expect(sample.policies[0]?.intent?.kind).toBe("restrict_regions");
  });
});
