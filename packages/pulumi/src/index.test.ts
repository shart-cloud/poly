import { beforeEach, describe, expect, it } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

import * as pulumi from "@pulumi/pulumi";

import {
  loadPolicyBundle,
  POLICY_BUNDLE_VERSION,
  PolicyBundleError,
  PolyscriptGuardrails,
  toAzureScope,
  toManagementGroupName,
  type AzurePolicyRef,
  type GcpOrgPolicyRule,
  type PolicyBundle,
} from "./index.ts";

// ---------------------------------------------------------------------------------------------
// Golden fixtures
// ---------------------------------------------------------------------------------------------

const GOLDEN_DIR = join(import.meta.dir, "../../../tests/golden");
const GOLDENS: ReadonlyArray<{ name: string; bundle: PolicyBundle }> = readdirSync(GOLDEN_DIR)
  .sort()
  .map((name) => ({
    name,
    bundle: loadPolicyBundle(readFileSync(join(GOLDEN_DIR, name, "expected-bundle.json"), "utf8")),
  }));

const clone = (bundle: PolicyBundle): PolicyBundle => structuredClone(bundle);

// ---------------------------------------------------------------------------------------------
// Pulumi mock harness
// ---------------------------------------------------------------------------------------------

interface Registration {
  type: string;
  name: string;
  inputs: Record<string, unknown>;
}

const T = {
  awsPolicy: "aws:organizations/policy:Policy",
  awsAttachment: "aws:organizations/policyAttachment:PolicyAttachment",
  azDefinition: "azure-native:authorization:PolicyDefinitionAtManagementGroup",
  azInitiative: "azure-native:authorization:PolicySetDefinitionAtManagementGroup",
  azAssignment: "azure-native:authorization:PolicyAssignment",
  azExemption: "azure-native:authorization:PolicyExemption",
  gcpConstraint: "gcp:orgpolicy/customConstraint:CustomConstraint",
  gcpPolicy: "gcp:orgpolicy/policy:Policy",
} as const;

const COMPONENT_TYPES = new Set([
  "polyscript:index:PolyscriptGuardrails",
  "polyscript:aws:AwsGuardrails",
  "polyscript:azure:AzureGuardrails",
  "polyscript:gcp:GcpGuardrails",
]);

const MG = "/providers/Microsoft.Management/managementGroups/";
const AUTHZ = "/providers/Microsoft.Authorization";

/** Deterministic provider IDs shaped like the real cloud IDs, so cross-resource wiring is checkable. */
function mockId(type: string, name: string, inputs: Record<string, string>): string {
  switch (type) {
    case T.awsPolicy:
      return `p-${name}`;
    case T.awsAttachment:
      return `${inputs["targetId"]}:${inputs["policyId"]}`;
    case T.azDefinition:
      return `${MG}${inputs["managementGroupId"]}${AUTHZ}/policyDefinitions/${inputs["policyDefinitionName"]}`;
    case T.azInitiative:
      return `${MG}${inputs["managementGroupId"]}${AUTHZ}/policySetDefinitions/${inputs["policySetDefinitionName"]}`;
    case T.azAssignment:
      return `${inputs["scope"]}${AUTHZ}/policyAssignments/${inputs["policyAssignmentName"]}`;
    case T.azExemption:
      return `${inputs["scope"]}${AUTHZ}/policyExemptions/${inputs["policyExemptionName"]}`;
    case T.gcpConstraint:
      return `${inputs["parent"]}/customConstraints/${inputs["name"]}`;
    case T.gcpPolicy:
      return String(inputs["name"]);
    default:
      return `${name}_id`;
  }
}

let registrations: Registration[] = [];
/** Ordered `start:<name>` / `end:<name>` events, used to prove `dependsOn` sequencing. */
let events: string[] = [];

beforeEach(() => {
  registrations = [];
  events = [];
  pulumi.runtime.setMocks(
    {
      newResource: async ({ type, name, inputs }) => {
        events.push(`start:${name}`);
        registrations.push({ type, name, inputs });
        // Slow custom-constraint creation down so a missing dependsOn would let org policies
        // register before their constraint exists.
        if (type === T.gcpConstraint) await new Promise((r) => setTimeout(r, 15));
        events.push(`end:${name}`);
        return { id: mockId(type, name, inputs), state: inputs };
      },
      call: ({ inputs }) => inputs,
    },
    "polyscript",
    "test",
    false,
  );
});

const settle = <V>(o: pulumi.Output<V>): Promise<V> => new Promise((resolve) => o.apply(resolve));

async function deploy(bundle: PolicyBundle): Promise<PolyscriptGuardrails> {
  const g = new PolyscriptGuardrails("org", bundle);
  const children: pulumi.CustomResource[] = [
    ...Object.values(g.aws.policies),
    ...Object.values(g.aws.attachments),
    ...Object.values(g.azure.customDefinitions),
    ...Object.values(g.azure.initiatives),
    ...Object.values(g.azure.assignments),
    ...Object.values(g.azure.exemptions),
    ...Object.values(g.gcp.customConstraints),
    ...Object.values(g.gcp.orgPolicies),
  ];
  await Promise.all([g, g.aws, g.azure, g.gcp].map((c) => settle(c.urn)));
  await Promise.all(children.flatMap((r) => [settle(r.urn), settle(r.id)]));
  return g;
}

// ---------------------------------------------------------------------------------------------
// Independent parity oracle: what each PolicyBundle object MUST register as
// ---------------------------------------------------------------------------------------------

function expectedRegistrations(bundle: PolicyBundle): Registration[] {
  const out: Registration[] = [];
  const awsPolicyIds = new Map<string, string>();
  for (const doc of [...(bundle.aws.scps ?? []), ...(bundle.aws.rcps ?? [])]) {
    awsPolicyIds.set(doc.logicalId, `p-${doc.logicalId}`);
    out.push({
      type: T.awsPolicy,
      name: doc.logicalId,
      inputs: {
        name: doc.name,
        description: doc.description,
        type: doc.policyType,
        content: doc.documentJson,
      },
    });
  }
  for (const edge of bundle.aws.attachments ?? []) {
    out.push({
      type: T.awsAttachment,
      name: edge.logicalId,
      inputs: { policyId: awsPolicyIds.get(edge.policyLogicalId), targetId: edge.targetId },
    });
  }

  const az = bundle.azure;
  const defIds = new Map<string, string>();
  for (const def of az.customDefinitions ?? []) {
    defIds.set(def.logicalId, `${MG}${def.managementGroupId}${AUTHZ}/policyDefinitions/${def.name}`);
    out.push({
      type: T.azDefinition,
      name: def.logicalId,
      inputs: {
        policyDefinitionName: def.name,
        managementGroupId: def.managementGroupId,
        displayName: def.displayName,
        description: def.description,
        mode: def.mode,
        policyType: "Custom",
        policyRule: def.policyRule,
        ...(def.parameters === undefined ? {} : { parameters: def.parameters }),
      },
    });
  }
  const initIds = new Map<string, string>();
  const refId = (ref: AzurePolicyRef): string | undefined =>
    ref.kind === "builtin"
      ? ref.definitionId
      : (ref.kind === "custom" ? defIds : initIds).get(ref.logicalId);
  for (const init of az.initiatives ?? []) {
    initIds.set(
      init.logicalId,
      `${MG}${init.managementGroupId}${AUTHZ}/policySetDefinitions/${init.name}`,
    );
    out.push({
      type: T.azInitiative,
      name: init.logicalId,
      inputs: {
        policySetDefinitionName: init.name,
        managementGroupId: init.managementGroupId,
        displayName: init.displayName,
        description: init.description,
        policyType: "Custom",
        policyDefinitions: init.members.map((m) => ({
          policyDefinitionReferenceId: m.referenceId,
          policyDefinitionId: refId(m.policyRef),
          ...(m.parameterValues === undefined ? {} : { parameters: m.parameterValues }),
        })),
      },
    });
  }
  const assignIds = new Map<string, string>();
  for (const a of az.assignments ?? []) {
    const scope = `${MG}${a.scopeId}`;
    assignIds.set(a.logicalId, `${scope}${AUTHZ}/policyAssignments/${a.name}`);
    out.push({
      type: T.azAssignment,
      name: a.logicalId,
      inputs: {
        policyAssignmentName: a.name,
        displayName: a.displayName,
        scope,
        policyDefinitionId: refId(a.policyRef),
        enforcementMode: a.enforcementMode,
        ...(a.parameterValues === undefined ? {} : { parameters: a.parameterValues }),
      },
    });
  }
  for (const ex of az.exemptions ?? []) {
    out.push({
      type: T.azExemption,
      name: ex.logicalId,
      inputs: {
        policyExemptionName: ex.name,
        // azure-native SDK default, injected client-side.
        assignmentScopeValidation: "Default",
        scope: `${MG}${ex.scopeId}`,
        policyAssignmentId: assignIds.get(ex.assignmentLogicalId),
        exemptionCategory: ex.category,
        expiresOn: ex.expiresOn,
        description: ex.description,
        metadata: { polyscriptWaiverId: ex.waiverId },
        ...(ex.policyDefinitionReferenceIds?.length
          ? { policyDefinitionReferenceIds: ex.policyDefinitionReferenceIds }
          : {}),
      },
    });
  }

  for (const cc of bundle.gcp.customConstraints ?? []) {
    out.push({
      type: T.gcpConstraint,
      name: cc.logicalId,
      inputs: {
        name: cc.name.slice(`${cc.parentOrg}/customConstraints/`.length),
        parent: cc.parentOrg,
        displayName: cc.displayName,
        description: cc.description,
        resourceTypes: cc.resourceTypes,
        methodTypes: cc.methodTypes,
        condition: cc.conditionCel,
        actionType: cc.actionType,
      },
    });
  }
  const tf = (b: boolean | null | undefined) => (b == null ? {} : { v: b ? "TRUE" : "FALSE" });
  const rule = (r: GcpOrgPolicyRule): Record<string, unknown> => {
    const allowed = r.allowedValues ?? [];
    const denied = r.deniedValues ?? [];
    const out: Record<string, unknown> = {};
    for (const key of ["enforce", "allowAll", "denyAll"] as const) {
      const flag = tf(r[key]);
      if ("v" in flag) out[key] = flag.v;
    }
    if (allowed.length > 0 || denied.length > 0) {
      out["values"] = { allowedValues: allowed, deniedValues: denied };
    }
    if (r.conditionCel != null) out["condition"] = { expression: r.conditionCel };
    return out;
  };
  for (const p of bundle.gcp.orgPolicies ?? []) {
    const constraint = p.constraintName.replace(/^constraints\//, "");
    out.push({
      type: T.gcpPolicy,
      name: p.logicalId,
      inputs: {
        name: `${p.parentTarget}/policies/${constraint}`,
        parent: p.parentTarget,
        spec: {
          ...(p.inheritFromParent === undefined ? {} : { inheritFromParent: p.inheritFromParent }),
          ...(p.reset === undefined ? {} : { reset: p.reset }),
          rules: p.rules.map(rule),
        },
      },
    });
  }
  return out;
}

const byName = (a: Registration, b: Registration) => a.name.localeCompare(b.name);
const cloudResources = () => registrations.filter((r) => !COMPONENT_TYPES.has(r.type));

function bundleCounts(bundle: PolicyBundle): Record<string, number> {
  return {
    [T.awsPolicy]: (bundle.aws.scps?.length ?? 0) + (bundle.aws.rcps?.length ?? 0),
    [T.awsAttachment]: bundle.aws.attachments?.length ?? 0,
    [T.azDefinition]: bundle.azure.customDefinitions?.length ?? 0,
    [T.azInitiative]: bundle.azure.initiatives?.length ?? 0,
    [T.azAssignment]: bundle.azure.assignments?.length ?? 0,
    [T.azExemption]: bundle.azure.exemptions?.length ?? 0,
    [T.gcpConstraint]: bundle.gcp.customConstraints?.length ?? 0,
    [T.gcpPolicy]: bundle.gcp.orgPolicies?.length ?? 0,
  };
}

// ---------------------------------------------------------------------------------------------
// Golden parity
// ---------------------------------------------------------------------------------------------

describe("PolyscriptGuardrails golden parity (pulumi.runtime.setMocks)", () => {
  it("discovers all 5 golden bundles", () => {
    expect(GOLDENS.map((g) => g.name)).toEqual([
      "01-restrict-regions",
      "02-block-public-storage",
      "03-require-tags-on-create",
      "04-require-cmk-encryption",
      "05-org-edge-cases",
    ]);
  });

  for (const { name, bundle } of GOLDENS) {
    describe(name, () => {
      it("registers exactly one resource per bundle object with 1:1 type, name, and inputs", async () => {
        await deploy(clone(bundle));
        const actual = cloudResources().sort(byName);
        const expected = expectedRegistrations(bundle).sort(byName);
        expect(actual.map((r) => r.name)).toEqual(expected.map((r) => r.name));
        expect(actual).toEqual(expected);

        const counts: Record<string, number> = {};
        for (const r of actual) counts[r.type] = (counts[r.type] ?? 0) + 1;
        const nonZero = Object.fromEntries(
          Object.entries(bundleCounts(bundle)).filter(([, n]) => n > 0),
        );
        expect(counts).toEqual(nonZero);
      });

      it("uses StableLogicalIds as resource names under a stable component hierarchy", async () => {
        const g = await deploy(clone(bundle));
        const names = cloudResources().map((r) => r.name);
        expect(new Set(names).size).toBe(names.length);
        const components = registrations
          .filter((r) => COMPONENT_TYPES.has(r.type))
          .map((r) => `${r.type}::${r.name}`)
          .sort();
        expect(components).toEqual([
          "polyscript:aws:AwsGuardrails::org-aws",
          "polyscript:azure:AzureGuardrails::org-azure",
          "polyscript:gcp:GcpGuardrails::org-gcp",
          "polyscript:index:PolyscriptGuardrails::org",
        ]);
        const root = "urn:pulumi:test::polyscript::polyscript:index:PolyscriptGuardrails";
        expect(await settle(g.aws.urn)).toBe(`${root}$polyscript:aws:AwsGuardrails::org-aws`);
        expect(await settle(g.azure.urn)).toBe(`${root}$polyscript:azure:AzureGuardrails::org-azure`);
        expect(await settle(g.gcp.urn)).toBe(`${root}$polyscript:gcp:GcpGuardrails::org-gcp`);
        // The mock monitor only folds the immediate parent type into child URNs.
        const owned: Array<[string, Record<string, pulumi.CustomResource>, string]> = [
          ["polyscript:aws:AwsGuardrails", g.aws.policies, T.awsPolicy],
          ["polyscript:aws:AwsGuardrails", g.aws.attachments, T.awsAttachment],
          ["polyscript:azure:AzureGuardrails", g.azure.customDefinitions, T.azDefinition],
          ["polyscript:azure:AzureGuardrails", g.azure.initiatives, T.azInitiative],
          ["polyscript:azure:AzureGuardrails", g.azure.assignments, T.azAssignment],
          ["polyscript:azure:AzureGuardrails", g.azure.exemptions, T.azExemption],
          ["polyscript:gcp:GcpGuardrails", g.gcp.customConstraints, T.gcpConstraint],
          ["polyscript:gcp:GcpGuardrails", g.gcp.orgPolicies, T.gcpPolicy],
        ];
        for (const [componentType, resources, type] of owned) {
          for (const [id, resource] of Object.entries(resources)) {
            expect(await settle(resource.urn)).toBe(
              `urn:pulumi:test::polyscript::${componentType}$${type}::${id}`,
            );
          }
        }
      });

      it("is deterministic across repeated runs", async () => {
        await deploy(clone(bundle));
        const first = cloudResources().sort(byName);
        registrations = [];
        await deploy(clone(bundle));
        expect(cloudResources().sort(byName)).toEqual(first);
      });

      it("does not mutate the input bundle", async () => {
        const input = clone(bundle);
        await deploy(input);
        expect(input).toEqual(bundle);
      });
    });
  }

  it("passes member-scoped policyDefinitionReferenceIds through to PolicyExemption", async () => {
    const b = clone(GOLDENS.find((g) => g.name === "03-require-tags-on-create")!.bundle);
    const assignment = b.azure.assignments![0]!;
    const member = b.azure.initiatives![0]!.members[0]!.referenceId;
    b.azure.exemptions = [
      {
        logicalId: "az_exempt_member",
        name: "ps-exempt-member",
        scopeId: "mg-prod",
        assignmentLogicalId: assignment.logicalId,
        category: "Waiver",
        expiresOn: "2027-06-01T00:00:00Z",
        description: "member waiver",
        waiverId: "wv-member",
        policyDefinitionReferenceIds: [member],
      },
    ];
    await deploy(loadPolicyBundle(b));
    const actual = cloudResources().sort(byName);
    expect(actual).toEqual(expectedRegistrations(b).sort(byName));
    const exemption = actual.find((r) => r.type === T.azExemption);
    expect(exemption?.inputs["policyDefinitionReferenceIds"]).toEqual([member]);
    // Whole-assignment exemptions (golden 05) never send an empty list.
    registrations = [];
    await deploy(clone(GOLDENS.find((g) => g.name === "05-org-edge-cases")!.bundle));
    const whole = cloudResources().find((r) => r.type === T.azExemption);
    expect(whole?.inputs).not.toHaveProperty("policyDefinitionReferenceIds");
  });

  it("wires dependsOn from org policies to bundle custom constraints (04, 05)", async () => {
    for (const golden of GOLDENS) {
      const custom = golden.bundle.gcp.customConstraints ?? [];
      if (custom.length === 0) continue;
      events = [];
      await deploy(clone(golden.bundle));
      const dependents = (golden.bundle.gcp.orgPolicies ?? []).filter((p) =>
        custom.some((cc) => cc.name.endsWith(`/customConstraints/${p.constraintName}`)),
      );
      expect(dependents.length).toBeGreaterThan(0);
      for (const policy of dependents) {
        for (const cc of custom.filter((c) => c.name.endsWith(`/${policy.constraintName}`))) {
          expect(events.indexOf(`start:${policy.logicalId}`)).toBeGreaterThan(
            events.indexOf(`end:${cc.logicalId}`),
          );
        }
      }
    }
  });
});

// ---------------------------------------------------------------------------------------------
// Contract validation & normalization
// ---------------------------------------------------------------------------------------------

describe("loadPolicyBundle", () => {
  const base = GOLDENS.find((g) => g.name === "05-org-edge-cases")?.bundle;
  if (base === undefined) throw new Error("missing golden 05");

  const issuesOf = (input: unknown): ReadonlyArray<string> => {
    try {
      loadPolicyBundle(input);
    } catch (err) {
      expect(err).toBeInstanceOf(PolicyBundleError);
      return (err as PolicyBundleError).issues;
    }
    throw new Error("expected PolicyBundleError");
  };

  it("accepts JSON strings and objects for every golden", () => {
    for (const { bundle } of GOLDENS) {
      expect(loadPolicyBundle(JSON.stringify(bundle))).toEqual(bundle);
      expect(loadPolicyBundle(bundle)).toBe(bundle);
    }
  });

  it("accepts an empty bundle", () => {
    const empty: PolicyBundle = {
      schemaVersion: POLICY_BUNDLE_VERSION,
      schemaLock: { schemaPackVersion: "schema-pack.v1", digestSha256: "abc", fetchedAtUtc: "x" },
      aws: {},
      azure: {},
      gcp: {},
      coverage: { schemaVersion: "coverage.v1", generatedAtUtc: "x", entries: [] },
    };
    expect(loadPolicyBundle(empty)).toBe(empty);
  });

  it("rejects malformed JSON and wrong schema versions", () => {
    expect(issuesOf("{not json")[0]).toContain("invalid JSON");
    expect(issuesOf({ ...clone(base), schemaVersion: "policy-bundle.v2" })).toEqual([
      "$.schemaVersion: expected 'policy-bundle.v1'",
    ]);
    expect(issuesOf(null)).toEqual(["$: expected object"]);
  });

  it("rejects dangling cross-references", () => {
    const b = clone(base);
    b.aws.attachments![0]!.policyLogicalId = "aws_scp_missing";
    b.azure.assignments![0]!.policyRef = { kind: "custom", logicalId: "az_def_missing" };
    b.azure.exemptions![0]!.assignmentLogicalId = "az_assign_missing";
    expect(issuesOf(b)).toEqual([
      "$.aws.attachments[0].policyLogicalId: unknown policy 'aws_scp_missing'",
      "$.azure.assignments[0].policyRef.logicalId: unknown custom 'az_def_missing'",
      "$.azure.exemptions[0].assignmentLogicalId: unknown assignment 'az_assign_missing'",
    ]);
  });

  it("rejects attachment policyType mismatches and misfiled SCP/RCP docs", () => {
    const b = clone(base);
    b.aws.attachments![0]!.policyType = "RESOURCE_CONTROL_POLICY";
    b.aws.rcps = [{ ...b.aws.scps![0]!, logicalId: "aws_rcp_x" }];
    expect(issuesOf(b)).toEqual([
      "$.aws.rcps[0].policyType: expected 'RESOURCE_CONTROL_POLICY' inside aws.rcps",
      "$.aws.attachments[0].policyType: 'RESOURCE_CONTROL_POLICY' does not match policy 'aws_scp_r_ab12_slot_0' (SERVICE_CONTROL_POLICY)",
    ]);
  });

  it("rejects duplicate StableLogicalIds bundle-wide", () => {
    const b = clone(base);
    b.gcp.orgPolicies![1]!.logicalId = b.gcp.orgPolicies![0]!.logicalId;
    expect(issuesOf(b)).toEqual([
      `$.gcp.orgPolicies[1].logicalId: duplicate '${b.gcp.orgPolicies![0]!.logicalId}' (first at $.gcp.orgPolicies[0])`,
    ]);
  });

  it("rejects nested initiatives, bad enums, and bad rule shapes", () => {
    const b = clone(GOLDENS.find((g) => g.name === "03-require-tags-on-create")!.bundle);
    b.azure.initiatives![0]!.members[0]!.policyRef = { kind: "initiative", logicalId: "az_init_mg_prod_default" };
    (b.azure.assignments![0] as { enforcementMode: string }).enforcementMode = "Audit";
    const g = clone(base);
    (g.gcp.orgPolicies![0]!.rules[0] as { enforce: unknown }).enforce = "yes";
    expect(issuesOf(b)).toEqual([
      "$.azure.initiatives[0].members[0].policyRef.kind: initiatives cannot be nested inside an initiative",
      "$.azure.assignments[0].enforcementMode: expected one of Default | DoNotEnforce",
    ]);
    expect(issuesOf(g)).toEqual(["$.gcp.orgPolicies[0].rules[0].enforce: expected boolean | null"]);
  });

  it("validates optional policyDefinitionReferenceIds as string[]", () => {
    const b = clone(base);
    b.azure.exemptions![0]!.policyDefinitionReferenceIds = ["member_a"];
    expect(loadPolicyBundle(b)).toBe(b);
    (b.azure.exemptions![0] as { policyDefinitionReferenceIds: unknown }).policyDefinitionReferenceIds = [1];
    expect(issuesOf(b)).toEqual(["$.azure.exemptions[0].policyDefinitionReferenceIds: expected string[]"]);
  });

  it("PolyscriptGuardrails fails closed on an invalid bundle before declaring resources", () => {
    const b = clone(base);
    b.azure.exemptions![0]!.assignmentLogicalId = "nope";
    expect(() => new PolyscriptGuardrails("bad", b)).toThrow(PolicyBundleError);
    expect(cloudResources()).toEqual([]);
  });
});

describe("Azure scope normalization", () => {
  it("maps bare Management Group IDs to ARM scope paths and passes paths through", () => {
    expect(toAzureScope("mg-prod")).toBe("/providers/Microsoft.Management/managementGroups/mg-prod");
    expect(toAzureScope("/subscriptions/0000")).toBe("/subscriptions/0000");
    expect(toAzureScope("subscriptions/0000/resourceGroups/rg")).toBe(
      "/subscriptions/0000/resourceGroups/rg",
    );
    expect(toManagementGroupName("mg-root")).toBe("mg-root");
    expect(toManagementGroupName("/providers/Microsoft.Management/managementGroups/mg-root")).toBe(
      "mg-root",
    );
  });
});
