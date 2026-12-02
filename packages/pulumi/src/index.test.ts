import { describe, expect, it } from "bun:test";
import { POLICY_BUNDLE_VERSION } from "./index.ts";

describe("@polyscript/pulumi", () => {
  it("exports canonical bundle version", () => {
    expect(POLICY_BUNDLE_VERSION).toBe("policy-bundle.v1");
  });
});
