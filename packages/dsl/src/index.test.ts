import { describe, expect, it } from "bun:test";
import { POLICY_SPEC_VERSION } from "./index.ts";

describe("@polyscript/dsl", () => {
  it("exports canonical spec version", () => {
    expect(POLICY_SPEC_VERSION).toBe("policy-spec.v1");
  });
});
