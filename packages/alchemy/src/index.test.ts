import { describe, expect, it } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { apply } from "alchemy/Apply";
import * as Plan from "alchemy/Plan";
import { Stack, type StackSpec } from "alchemy/Stack";
import { Stage } from "alchemy/Stage";
import { inMemoryState } from "alchemy/State";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as Layer from "effect/Layer";
import * as Logger from "effect/Logger";
import {
  ALCHEMY_CAPABILITY_TABLE,
  AlchemyPolyGuardrails,
  AwsGuardrails,
  AzureGuardrails,
  GcpGuardrails,
  GOVERNANCE_RESOURCE_KINDS,
  GUARDRAIL_RESOURCE_CLASSES,
  type GovernanceResourceKind,
  GovernanceDriverError,
  type GuardrailsError,
  type PolyGovernanceDrivers,
  type ProvisionedGuardrails,
  mockPhysicalId,
  makeRecordingGovernanceLayer,
  POLICY_BUNDLE_VERSION,
  type PolicyBundle,
  PolicyBundleIntegrityError,
  PolyGuardrailProviders,
  PolyGuardrails,
  type RecordedOperation,
  type RecordingGovernanceOptions,
} from "./index.ts";
import {
  azureAssignmentScope,
  azureCustomDefinitionId,
  azureDefinitionScope,
  azureInitiativeId,
  azureScopeKind,
  azureScopePath,
} from "./azure.ts";

// ---------------------------------------------------------------------------
// Fixtures and an independent oracle derived straight from the bundle JSON
// ---------------------------------------------------------------------------

const GOLDEN_DIR = join(import.meta.dir, "../../../tests/golden");
const GOLDENS = [
  "01-restrict-regions",
  "02-block-public-storage",
  "03-require-tags-on-create",
  "04-require-cmk-encryption",
  "05-org-edge-cases",
] as const;

const loadGolden = (name: string): PolicyBundle =>
  JSON.parse(readFileSync(join(GOLDEN_DIR, name, "expected-bundle.json"), "utf8")) as PolicyBundle;

interface ExpectedResource {
  readonly kind: GovernanceResourceKind;
  readonly logicalId: string;
  readonly payload: unknown;
  readonly dependsOn: ReadonlyArray<string>;
}

/** What a 1:1 adapter must provision: every bundle object, with its parent edges. */
const expectedResources = (bundle: PolicyBundle): Array<ExpectedResource> => {
  const out: Array<ExpectedResource> = [];
  for (const p of bundle.aws.scps ?? []) out.push({ kind: "aws.scp", logicalId: p.logicalId, payload: p, dependsOn: [] });
  for (const p of bundle.aws.rcps ?? []) out.push({ kind: "aws.rcp", logicalId: p.logicalId, payload: p, dependsOn: [] });
  for (const a of bundle.aws.attachments ?? [])
    out.push({ kind: "aws.attachment", logicalId: a.logicalId, payload: a, dependsOn: [a.policyLogicalId] });
  for (const d of bundle.azure.customDefinitions ?? [])
    out.push({ kind: "azure.customDefinition", logicalId: d.logicalId, payload: d, dependsOn: [] });
  for (const i of bundle.azure.initiatives ?? []) {
    const deps = [...new Set(i.members.flatMap((m) => (m.policyRef.kind === "custom" ? [m.policyRef.logicalId] : [])))];
    out.push({ kind: "azure.initiative", logicalId: i.logicalId, payload: i, dependsOn: deps });
  }
  for (const a of bundle.azure.assignments ?? [])
    out.push({
      kind: "azure.assignment",
      logicalId: a.logicalId,
      payload: a,
      dependsOn: a.policyRef.kind === "builtin" ? [] : [a.policyRef.logicalId],
    });
  for (const e of bundle.azure.exemptions ?? [])
    out.push({ kind: "azure.exemption", logicalId: e.logicalId, payload: e, dependsOn: [e.assignmentLogicalId] });
  const constraints = bundle.gcp.customConstraints ?? [];
  for (const c of constraints) out.push({ kind: "gcp.customConstraint", logicalId: c.logicalId, payload: c, dependsOn: [] });
  for (const p of bundle.gcp.orgPolicies ?? [])
    out.push({
      kind: "gcp.orgPolicy",
      logicalId: p.logicalId,
      payload: p,
      dependsOn: constraints.filter((c) => c.name.endsWith(`/customConstraints/${p.constraintName}`)).map((c) => c.logicalId),
    });
  return out;
};

/** Parent kinds that must strictly precede each child kind. */
const PARENT_KINDS: ReadonlyArray<readonly [GovernanceResourceKind, GovernanceResourceKind]> = [
  ["aws.scp", "aws.attachment"],
  ["aws.rcp", "aws.attachment"],
  ["azure.customDefinition", "azure.initiative"],
  ["azure.customDefinition", "azure.assignment"],
  ["azure.initiative", "azure.assignment"],
  ["azure.assignment", "azure.exemption"],
  ["gcp.customConstraint", "gcp.orgPolicy"],
];

const creates = (ops: ReadonlyArray<RecordedOperation>) => ops.filter((op) => op.operation === "createOrUpdate");

const expectTopological = (ops: ReadonlyArray<RecordedOperation>) => {
  const seq = new Map(ops.map((op) => [op.logicalId, op.sequence]));
  for (const op of ops) {
    for (const dep of op.dependsOn) {
      const parentSeq = seq.get(dep);
      expect(parentSeq).toBeDefined();
      expect(parentSeq as number).toBeLessThan(op.sequence);
    }
  }
};

const run = <A, E>(effect: Effect.Effect<A, E>) => Effect.runPromise(effect);
const runExit = <A, E>(effect: Effect.Effect<A, E>) => Effect.runPromiseExit(effect);

const provisionDirect = async (bundle: PolicyBundle, options: RecordingGovernanceOptions = {}) => {
  const recording = makeRecordingGovernanceLayer(options);
  const exit = await runExit(PolyGuardrails(bundle).pipe(Effect.provide(recording.layer)));
  return { exit, operations: recording.operations() };
};

// ---------------------------------------------------------------------------
// Capability table
// ---------------------------------------------------------------------------

describe("ALCHEMY_CAPABILITY_TABLE", () => {
  it("documents each of the 9 PolicyBundle resource kinds exactly once", () => {
    expect(ALCHEMY_CAPABILITY_TABLE.map((row) => row.kind).sort()).toEqual([...GOVERNANCE_RESOURCE_KINDS].sort());
  });

  it("matches the registered Alchemy resource types and declared strategies", () => {
    for (const row of ALCHEMY_CAPABILITY_TABLE) {
      expect(GUARDRAIL_RESOURCE_CLASSES[row.kind].Type).toBe(row.alchemyResourceType);
      expect(row.strategy).toBe("custom-effect-resource");
      expect(row.bundlePath.startsWith(`${row.cloud}.`)).toBe(true);
    }
  });

  it("declares every parent edge observed in the golden bundles", () => {
    const parents = new Map(ALCHEMY_CAPABILITY_TABLE.map((row) => [row.kind, row.parents as ReadonlyArray<string>]));
    for (const name of GOLDENS) {
      const expected = expectedResources(loadGolden(name));
      const kindOf = new Map(expected.map((r) => [r.logicalId, r.kind]));
      for (const r of expected) {
        for (const dep of r.dependsOn) expect(parents.get(r.kind)).toContain(kindOf.get(dep) as string);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// PolyGuardrails parity against the Golden 5 (Effect mock Layer)
// ---------------------------------------------------------------------------

describe("PolyGuardrails × Golden 5 (recording mock Layer)", () => {
  for (const name of GOLDENS) {
    describe(name, () => {
      const bundle = loadGolden(name);
      const expected = expectedResources(bundle);

      it("provisions every bundle object 1:1 with its StableLogicalId, kind and verbatim payload", async () => {
        const { exit, operations } = await provisionDirect(bundle);
        expect(Exit.isSuccess(exit)).toBe(true);
        expect(operations).toHaveLength(expected.length);
        expect(operations.every((op) => op.operation === "createOrUpdate")).toBe(true);
        const byId = new Map(operations.map((op) => [op.logicalId, op]));
        expect(byId.size).toBe(expected.length);
        for (const want of expected) {
          const got = byId.get(want.logicalId);
          expect(got?.kind).toBe(want.kind);
          expect(got?.payload).toBe(want.payload); // same object: consumed verbatim
          expect(got?.dependsOn).toEqual([...want.dependsOn]);
        }
      });

      it("provisions parents strictly before children", async () => {
        const { operations } = await provisionDirect(bundle);
        expectTopological(operations);
        for (const [parent, child] of PARENT_KINDS) {
          const parents = operations.filter((op) => op.kind === parent).map((op) => op.sequence);
          const children = operations.filter((op) => op.kind === child).map((op) => op.sequence);
          if (parents.length > 0 && children.length > 0) {
            expect(Math.max(...parents)).toBeLessThan(Math.min(...children));
          }
        }
      });

      it("is deterministic and preserves bundle order within each kind", async () => {
        const first = (await provisionDirect(bundle)).operations.map((op) => op.logicalId);
        const second = (await provisionDirect(bundle)).operations.map((op) => op.logicalId);
        expect(second).toEqual(first);
        expect(first).toEqual(expected.map((r) => r.logicalId));
      });

      it("returns ProvisionedGuardrails keyed by StableLogicalId", async () => {
        const recording = makeRecordingGovernanceLayer();
        const result = await run(PolyGuardrails(bundle).pipe(Effect.provide(recording.layer)));
        expect(result.resources.map((r) => r.logicalId)).toEqual(expected.map((r) => r.logicalId));
        for (const want of expected) {
          expect(result.byLogicalId[want.logicalId]?.physicalId).toBe(mockPhysicalId(want.kind, want.logicalId));
          expect(result.byLogicalId[want.logicalId]?.dependsOn).toEqual([...want.dependsOn]);
        }
      });
    });
  }

  it("pins the exact provisioning order for 04-require-cmk-encryption", async () => {
    const { operations } = await provisionDirect(loadGolden("04-require-cmk-encryption"));
    expect(operations.map((op) => [op.kind, op.logicalId, op.dependsOn])).toEqual([
      ["aws.scp", "aws_scp_ou_ab12_prod0001_slot_0", []],
      ["aws.attachment", "aws_attach_ou_ab12_prod0001_scp_0", ["aws_scp_ou_ab12_prod0001_slot_0"]],
      ["azure.customDefinition", "az_def_require_cmk_encryption", []],
      ["azure.assignment", "az_assign_mg_prod_require_cmk_encryption", ["az_def_require_cmk_encryption"]],
      ["gcp.customConstraint", "gcp_cc_require_cmk_encryption", []],
      [
        "gcp.orgPolicy",
        "gcp_orgpol_folders_987654321_custom_require_cmk_storage_bucket",
        ["gcp_cc_require_cmk_encryption"],
      ],
    ]);
  });

  it("per-cloud programs only touch their own driver", async () => {
    const bundle = loadGolden("02-block-public-storage");
    const programs: ReadonlyArray<
      readonly [string, Effect.Effect<ProvisionedGuardrails, GuardrailsError, PolyGovernanceDrivers>]
    > = [
      ["aws", AwsGuardrails(bundle.aws)],
      ["azure", AzureGuardrails(bundle.azure)],
      ["gcp", GcpGuardrails(bundle.gcp)],
    ];
    for (const [cloud, program] of programs) {
      const recording = makeRecordingGovernanceLayer();
      await run(program.pipe(Effect.provide(recording.layer)));
      const ops = recording.operations();
      expect(ops.length).toBeGreaterThan(0);
      expect(ops.every((op) => op.cloud === cloud)).toBe(true);
      expect(ops.map((op) => op.logicalId)).toEqual(
        expectedResources(bundle)
          .filter((r) => r.kind.startsWith(`${cloud}.`))
          .map((r) => r.logicalId),
      );
    }
  });
});

// ---------------------------------------------------------------------------
// Typed error channel
// ---------------------------------------------------------------------------

describe("error propagation", () => {
  const bundle = loadGolden("05-org-edge-cases");

  it("surfaces a failing driver call as GovernanceDriverError and stops before its children", async () => {
    const failing = "az_assign_mg_root_protect_audit_logging";
    const recording = makeRecordingGovernanceLayer({
      failWhen: (t) => (t.logicalId === failing ? "AuthorizationFailed (mock)" : undefined),
    });
    const error = await run(Effect.flip(PolyGuardrails(bundle).pipe(Effect.provide(recording.layer))));
    expect(error).toBeInstanceOf(GovernanceDriverError);
    expect(error._tag).toBe("GovernanceDriverError");
    if (error._tag !== "GovernanceDriverError") throw new Error("unreachable");
    expect(error.cloud).toBe("azure");
    expect(error.kind).toBe("azure.assignment");
    expect(error.logicalId).toBe(failing);
    expect(error.operation).toBe("createOrUpdate");
    expect(error.message).toBe("AuthorizationFailed (mock)");
    const ids = recording.operations().map((op) => op.logicalId);
    expect(ids).not.toContain(failing);
    expect(ids).not.toContain("az_exempt_wv_sandbox_audit_test");
    expect(ids).not.toContain("gcp_cc_protect_audit_logging");
    expect(ids).toEqual(["aws_scp_r_ab12_slot_0", "aws_attach_r_ab12_scp_0", "az_def_protect_audit_logging"]);
  });

  it("lets callers recover with Effect.catchTag", async () => {
    const recording = makeRecordingGovernanceLayer({
      failWhen: (t) => (t.kind === "gcp.orgPolicy" ? "quota exceeded" : undefined),
    });
    const recovered = await run(
      PolyGuardrails(bundle).pipe(
        Effect.map(() => "provisioned"),
        Effect.catchTag("GovernanceDriverError", (e) => Effect.succeed(`recovered:${e.logicalId}`)),
        Effect.provide(recording.layer),
      ),
    );
    expect(recovered).toBe("recovered:gcp_orgpol_folders_111222333_custom_protect_audit_log_sink");
  });

  const integrityCases: ReadonlyArray<readonly [string, (b: PolicyBundle) => PolicyBundle, string]> = [
    [
      "dangling exemption → assignment",
      (b) => ({
        ...b,
        azure: { ...b.azure, exemptions: (b.azure.exemptions ?? []).map((e) => ({ ...e, assignmentLogicalId: "az_assign_missing" })) },
      }),
      "az_exempt_wv_sandbox_audit_test",
    ],
    [
      "dangling attachment → policy",
      (b) => ({
        ...b,
        aws: { ...b.aws, attachments: (b.aws.attachments ?? []).map((a) => ({ ...a, policyLogicalId: "aws_scp_missing" })) },
      }),
      "aws_attach_r_ab12_scp_0",
    ],
    [
      "duplicate StableLogicalId across clouds",
      (b) => ({
        ...b,
        gcp: {
          ...b.gcp,
          customConstraints: (b.gcp.customConstraints ?? []).map((c) => ({ ...c, logicalId: "aws_scp_r_ab12_slot_0" })),
        },
      }),
      "aws_scp_r_ab12_slot_0",
    ],
    [
      "custom GCP constraint missing from bundle",
      (b) => ({ ...b, gcp: { ...b.gcp, customConstraints: [] } }),
      "gcp_orgpol_folders_111222333_custom_protect_audit_log_sink",
    ],
    [
      "policyDefinitionReferenceIds on a non-initiative assignment",
      (b) => ({
        ...b,
        azure: {
          ...b.azure,
          exemptions: (b.azure.exemptions ?? []).map((e) => ({ ...e, policyDefinitionReferenceIds: ["member_a"] })),
        },
      }),
      "az_exempt_wv_sandbox_audit_test",
    ],
    ["unsupported schemaVersion", (b) => ({ ...b, schemaVersion: "policy-bundle.v999" }), ""],
  ];

  describe("member-scoped Azure exemptions (policyDefinitionReferenceIds)", () => {
    const tags = loadGolden("03-require-tags-on-create");
    const initiative = tags.azure.initiatives![0]!;
    const withExemption = (referenceIds: Array<string>): PolicyBundle => ({
      ...tags,
      azure: {
        ...tags.azure,
        exemptions: [
          {
            logicalId: "az_exempt_member",
            name: "ps-exempt-member",
            scopeId: "mg-prod",
            assignmentLogicalId: tags.azure.assignments![0]!.logicalId,
            category: "Waiver",
            expiresOn: "2027-06-01T00:00:00Z",
            description: "member waiver",
            waiverId: "wv-member",
            policyDefinitionReferenceIds: referenceIds,
          },
        ],
      },
    });

    it("preserves policyDefinitionReferenceIds verbatim in the exemption payload", async () => {
      const member = initiative.members[0]!.referenceId;
      const recording = makeRecordingGovernanceLayer();
      await run(PolyGuardrails(withExemption([member])).pipe(Effect.provide(recording.layer)));
      const op = recording.operations().find((o) => o.kind === "azure.exemption");
      expect(op?.payload).toMatchObject({ policyDefinitionReferenceIds: [member] });
    });

    it("fails closed when a referenceId is not a member of the assigned initiative", async () => {
      const recording = makeRecordingGovernanceLayer();
      const error = await run(
        Effect.flip(PolyGuardrails(withExemption(["no_such_member"])).pipe(Effect.provide(recording.layer))),
      );
      expect(error).toBeInstanceOf(PolicyBundleIntegrityError);
      expect(error.logicalId).toBe("az_exempt_member");
      expect(recording.operations()).toHaveLength(0);
    });
  });

  for (const [label, mutate, logicalId] of integrityCases) {
    it(`fails closed with PolicyBundleIntegrityError before any driver call: ${label}`, async () => {
      const recording = makeRecordingGovernanceLayer();
      const error = await run(Effect.flip(PolyGuardrails(mutate(bundle)).pipe(Effect.provide(recording.layer))));
      expect(error).toBeInstanceOf(PolicyBundleIntegrityError);
      expect(error.logicalId).toBe(logicalId);
      expect(recording.operations()).toHaveLength(0);
    });
  }
});

// ---------------------------------------------------------------------------
// Real Alchemy engine (Plan.make + apply) with Poly providers
// ---------------------------------------------------------------------------

const emptyStack = (): StackSpec<undefined> => ({
  name: "poly-guardrails",
  stage: "test",
  resources: {},
  bindings: {},
  actions: {},
  output: undefined,
});

/** Deploy a bundle through Alchemy, then destroy it, against one in-memory state. */
const deployThenDestroyViaAlchemy = async (bundle: PolicyBundle) => {
  const recording = makeRecordingGovernanceLayer();
  const deployed = emptyStack();
  const destroyed = emptyStack();
  const program = Effect.gen(function* () {
    const declared = yield* AlchemyPolyGuardrails(bundle).pipe(Effect.provideService(Stack, deployed));
    yield* apply(yield* Plan.make(deployed)).pipe(Effect.provideService(Stack, deployed));
    const afterDeploy = recording.operations().length;
    yield* apply(yield* Plan.make(destroyed)).pipe(Effect.provideService(Stack, destroyed));
    return { declared, afterDeploy };
  }).pipe(
    Effect.provideService(Stage, "test"),
    Effect.provide(
      Layer.mergeAll(
        inMemoryState(),
        Layer.provide(PolyGuardrailProviders(), recording.layer),
        Logger.layer([]), // silence Alchemy's apply/plan event log
      ),
    ),
  );
  const { declared, afterDeploy } = await run(program);
  const all = recording.operations();
  return { declared, deploy: all.slice(0, afterDeploy), destroy: all.slice(afterDeploy) };
};

describe("AlchemyPolyGuardrails × Golden 5 (real Alchemy plan/apply, mock drivers)", () => {
  for (const name of GOLDENS) {
    it(`${name}: deploys 1:1 in dependency order and destroys children first`, async () => {
      const bundle = loadGolden(name);
      const expected = expectedResources(bundle);
      const { declared, deploy, destroy } = await deployThenDestroyViaAlchemy(bundle);

      expect(Object.keys(declared).sort()).toEqual(expected.map((r) => r.logicalId).sort());
      for (const want of expected) {
        expect(declared[want.logicalId]?.Type).toBe(GUARDRAIL_RESOURCE_CLASSES[want.kind].Type);
      }

      expect(creates(deploy)).toHaveLength(expected.length);
      const byId = new Map(deploy.map((op) => [op.logicalId, op]));
      for (const want of expected) {
        const got = byId.get(want.logicalId);
        expect(got?.kind).toBe(want.kind);
        expect(got?.payload).toEqual(want.payload);
        expect(got?.dependsOn).toEqual([...want.dependsOn]);
      }
      // The recording driver also rejects any child whose parent physicalId is not live.
      expectTopological(deploy);

      expect(destroy).toHaveLength(expected.length);
      expect(destroy.every((op) => op.operation === "delete")).toBe(true);
      const deletedAt = new Map(destroy.map((op, i) => [op.logicalId, i]));
      for (const want of expected) {
        for (const dep of want.dependsOn) {
          expect(deletedAt.get(want.logicalId) as number).toBeLessThan(deletedAt.get(dep) as number);
        }
        expect(destroy.find((op) => op.logicalId === want.logicalId)?.physicalId).toBe(
          mockPhysicalId(want.kind, want.logicalId),
        );
      }
    });
  }
});

it("exports the canonical bundle version", () => {
  expect(POLICY_BUNDLE_VERSION).toBe("policy-bundle.v1");
  for (const name of GOLDENS) expect(loadGolden(name).schemaVersion).toBe(POLICY_BUNDLE_VERSION);
});

// ---------------------------------------------------------------------------
// v0.4-02: subscription-scoped Azure artifacts
// ---------------------------------------------------------------------------

describe("Azure subscription scopes (scopeKind: subscription)", () => {
  const SUB_A = "00000000-1111-2222-3333-444444444444";
  const SUB_B = "00000000-1111-2222-3333-555555555555";
  const MG_PATH = "/providers/Microsoft.Management/managementGroups/";
  const AUTHZ = "/providers/Microsoft.Authorization";

  /** Golden 04 (MG custom definition + MG assignment) plus subscription-scoped artifacts. */
  const subscriptionBundle = (): PolicyBundle => {
    const b = structuredClone(loadGolden("04-require-cmk-encryption"));
    const mgAssign = b.azure.assignments![0]!.logicalId;
    b.azure.customDefinitions = [
      ...(b.azure.customDefinitions ?? []),
      {
        logicalId: "az_def_tags_owner_sub_a",
        name: "ps-tags-owner-sub-a",
        displayName: "Require tag `owner` (Deny)",
        description: "subscription-homed custom definition",
        mode: "Indexed",
        managementGroupId: SUB_A,
        scopeKind: "subscription",
        policyRule: { if: { field: "tags['owner']", exists: false }, then: { effect: "Deny" } },
        parameters: {},
        sourcePolicyId: "tags",
      },
    ];
    b.azure.initiatives = [
      {
        logicalId: "az_init_sub_a_default",
        name: "ps-init-sub-a-default",
        displayName: `Poly Preventive Guardrails (subscription ${SUB_A})`,
        description: "subscription Initiative",
        managementGroupId: SUB_A,
        scopeKind: "subscription",
        members: [
          {
            referenceId: "tags_owner",
            policyRef: { kind: "custom", logicalId: "az_def_tags_owner_sub_a" },
            parameterValues: {},
          },
        ],
        sourcePolicyIds: ["tags"],
      },
    ];
    b.azure.assignments = [
      ...(b.azure.assignments ?? []),
      {
        logicalId: "az_assign_sub_a_init_default",
        name: "ps-init-sub-a",
        displayName: `Poly Preventive Guardrails (subscription ${SUB_A})`,
        scopeId: SUB_A,
        scopeKind: "subscription",
        policyRef: { kind: "initiative", logicalId: "az_init_sub_a_default" },
        enforcementMode: "Default",
        parameterValues: {},
        sourcePolicyIds: ["tags"],
      },
    ];
    b.azure.exemptions = [
      {
        logicalId: "az_exempt_sub_member",
        name: "ps-exempt-sub-member",
        scopeId: SUB_A,
        scopeKind: "subscription",
        assignmentLogicalId: "az_assign_sub_a_init_default",
        category: "Waiver",
        expiresOn: "2027-06-01T00:00:00Z",
        description: "member waiver",
        waiverId: "wv-member",
        policyDefinitionReferenceIds: ["tags_owner"],
      },
      {
        logicalId: "az_exempt_sub_under_mg",
        name: "ps-exempt-sub-under-mg",
        scopeId: SUB_B,
        scopeKind: "subscription",
        assignmentLogicalId: mgAssign,
        category: "Waiver",
        expiresOn: "2027-06-01T00:00:00Z",
        description: "subscription waiver under a Management Group assignment",
        waiverId: "wv-sub",
      },
    ];
    return b;
  };

  it("provisions subscription artifacts in dependency order with scopeKind preserved verbatim", async () => {
    const bundle = subscriptionBundle();
    const { exit, operations } = await provisionDirect(bundle);
    expect(Exit.isSuccess(exit)).toBe(true);
    expectTopological(operations);
    const byId = new Map(operations.map((op) => [op.logicalId, op]));
    expect(byId.get("az_def_tags_owner_sub_a")?.payload).toMatchObject({ scopeKind: "subscription" });
    expect(byId.get("az_init_sub_a_default")?.dependsOn).toEqual(["az_def_tags_owner_sub_a"]);
    expect(byId.get("az_assign_sub_a_init_default")?.dependsOn).toEqual(["az_init_sub_a_default"]);
    expect(byId.get("az_exempt_sub_member")?.payload).toMatchObject({
      scopeKind: "subscription",
      policyDefinitionReferenceIds: ["tags_owner"],
    });
    // Management Group payloads stay byte-identical (no scopeKind key).
    expect(byId.get("az_def_require_cmk_encryption")?.payload).not.toHaveProperty("scopeKind");
  });

  it("resolves ARM scopes for drivers from scopeKind", () => {
    const b = subscriptionBundle();
    const [mgDef, subDef] = b.azure.customDefinitions!;
    expect(azureDefinitionScope(mgDef!)).toBe(`${MG_PATH}mg-root`);
    expect(azureDefinitionScope(subDef!)).toBe(`/subscriptions/${SUB_A}`);
    expect(azureCustomDefinitionId(subDef!)).toBe(
      `/subscriptions/${SUB_A}${AUTHZ}/policyDefinitions/ps-tags-owner-sub-a`,
    );
    expect(azureInitiativeId(b.azure.initiatives![0]!)).toBe(
      `/subscriptions/${SUB_A}${AUTHZ}/policySetDefinitions/ps-init-sub-a-default`,
    );
    const [mgAssign, subAssign] = b.azure.assignments!;
    expect(azureAssignmentScope(mgAssign!)).toBe(`${MG_PATH}mg-prod`);
    expect(azureAssignmentScope(subAssign!)).toBe(`/subscriptions/${SUB_A}`);
    expect(azureAssignmentScope(b.azure.exemptions![1]!)).toBe(`/subscriptions/${SUB_B}`);
    expect(azureScopePath(`/subscriptions/${SUB_A}`, "subscription")).toBe(`/subscriptions/${SUB_A}`);
    expect(azureScopePath("mg-x")).toBe(`${MG_PATH}mg-x`);
    // Every golden (Management Group only) keeps its v0.3 ARM scopes.
    for (const name of GOLDENS) {
      for (const a of loadGolden(name).azure.assignments ?? []) {
        expect(azureAssignmentScope(a)).toBe(`${MG_PATH}${a.scopeId}`);
      }
    }
  });

  it("fails loudly on an unknown scopeKind instead of defaulting to a Management Group", () => {
    expect(azureScopeKind(undefined, "x")).toBe("management_group");
    expect(() => azureScopeKind("resource_group", "x")).toThrow("x has unsupported scopeKind 'resource_group'");
    const assign = { ...subscriptionBundle().azure.assignments![1]!, scopeKind: "folder" as never };
    expect(() => azureAssignmentScope(assign)).toThrow(
      "Azure resource 'az_assign_sub_a_init_default' has unsupported scopeKind 'folder'",
    );
  });
});
