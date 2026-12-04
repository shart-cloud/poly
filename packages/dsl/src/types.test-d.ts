import {
  controls,
  defineOrg,
  definePolicySet,
  escapeHatch,
  policy,
  waiver,
} from "./index.ts";

// Compile-time positive and negative type tests verified by `tsc --noEmit`.
// Every `@ts-expect-error` below MUST fail TypeScript compilation under strict mode.

function compileTimeTypeChecks(): void {
  const org = defineOrg({
    breakGlass: {
      awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
    },
    scopes: {
      root: { aws: [{ kind: "root", id: "r-ab12" }] },
      prod: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-prod0001" }] },
      sandbox: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-sand0001" }] },
    },
  });

  const otherOrg = defineOrg({
    scopes: {
      staging: { aws: [{ kind: "ou", id: "ou-ab12-stag0001" }] },
    },
  });

  // Positive cases: valid org scopes, clouds, Golden 5 controls, escape hatches, waivers
  const validSpec = definePolicySet({
    org,
    policies: [
      policy("p-regions")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.restrictRegions({ regions: ["us-east-1"] })),
      policy("p-storage")
        .in(org.scopes.prod)
        .clouds("aws", "azure", "gcp")
        .prevent(controls.blockPublicStorage({ storageTypes: ["object"] }))
        .exempt(org.scopes.sandbox, {
          owner: "sec@example.com",
          reason: "Sandbox testing",
          until: "2026-09-01T00:00:00Z",
        }),
      policy("p-escape")
        .in(org.scopes.root)
        .clouds("aws", "azure", "gcp")
        .escapeHatch("aws", escapeHatch.awsScp({ statements: [] }))
        .escapeHatch("azure", escapeHatch.azurePolicy({ mode: "All", policyRule: {} }))
        .escapeHatch("gcp", escapeHatch.gcpOrgPolicy({ constraint: "constraints/iam.disableServiceAccountKeyCreation", enforce: true })),
    ],
  });
  void validSpec;

  const validWaiver = waiver({
    id: "wv-1",
    scope: org.scopes.sandbox,
    owner: "sec@example.com",
    reason: "Temporary waiver",
    until: "2026-09-01T00:00:00Z",
  });
  void validWaiver;

  // 1. Raw string cannot be passed to .in(...)
  // @ts-expect-error raw string is not a ScopeHandle
  policy("bad-raw-scope").in("prod");

  // 2. Plain object mimicking ScopeHandle cannot be passed to .in(...)
  // @ts-expect-error unbranded object is not a ScopeHandle
  policy("bad-fake-scope").in({ name: "prod" });

  // 3. Nonexistent scope on org.scopes fails compile-time lookup
  // @ts-expect-error nonexistent scope is not declared on org.scopes
  policy("bad-missing-scope").in(org.scopes.nonexistent);

  // 4. Policy bound to another org's scope fails definePolicySet typecheck
  const foreignPolicy = policy("foreign-scope").in(otherOrg.scopes.staging).clouds("aws");
  definePolicySet({
    org,
    // @ts-expect-error "staging" is not a scope of `org`
    policies: [foreignPolicy],
  });

  // 5. Invalid cloud literal rejected
  // @ts-expect-error "oracle" is not a valid Cloud
  policy("bad-cloud").clouds("oracle");

  // 6. Mismatched escape hatch for cloud rejected
  policy("bad-hatch").escapeHatch(
    "aws",
    // @ts-expect-error gcp_cel escape hatch cannot be attached to "aws"
    escapeHatch.gcpCel({
      resourceTypes: ["storage.googleapis.com/Bucket"],
      methodTypes: ["CREATE"],
      conditionCel: "true",
      actionType: "ALLOW",
    }),
  );

  // 7. Invalid control enum value rejected
  controls.blockPublicStorage({
    // @ts-expect-error "tape" is not a valid StorageType
    storageTypes: ["tape"],
  });

  controls.requireCmkEncryption({
    // @ts-expect-error "dns" is not a valid EncryptionScope
    scopes: ["dns"],
  });

  controls.protectAuditLogging({
    // @ts-expect-error "syslog" is not a valid AuditTarget
    targets: ["syslog"],
  });

  // 7b. v0.2 controls: invalid enum values, versions, and shapes rejected
  void controls.requireTlsInTransit({ services: ["object_storage"], minTlsVersion: "1.3", enforceRcp: true });
  void controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] });
  void controls.restrictStaticCredentials();
  void controls.restrictServices({ deniedServices: ["rds"] });
  void controls.restrictServices({ allowedServices: ["s3"] });
  void controls.enforceDataPerimeter({ allowedOrgIds: ["o-org1234567"], allowedDomains: ["C03abc123"] });

  controls.requireTlsInTransit({
    // @ts-expect-error "smtp" is not a valid TlsService
    services: ["smtp"],
  });

  controls.requireTlsInTransit({
    services: ["object_storage"],
    // @ts-expect-error "1.0" is not a supported MinTlsVersion
    minTlsVersion: "1.0",
  });

  // @ts-expect-error `services` is required
  controls.requireTlsInTransit({ minTlsVersion: "1.2" });

  controls.blockPublicNetwork({
    // @ts-expect-error "load_balancer" is not a valid PublicNetworkTarget
    targets: ["load_balancer"],
  });

  controls.restrictStaticCredentials({
    // @ts-expect-error `blockRootUsage` must be a boolean
    blockRootUsage: "yes",
  });

  // @ts-expect-error deniedServices and allowedServices are mutually exclusive
  controls.restrictServices({ deniedServices: ["rds"], allowedServices: ["s3"] });

  // @ts-expect-error one of deniedServices / allowedServices is required
  controls.restrictServices({});

  controls.enforceDataPerimeter({
    // @ts-expect-error allowedOrgIds must be a string array
    allowedOrgIds: "o-org1234567",
  });

  controls.enforceDataPerimeter({
    // @ts-expect-error unknown option is rejected
    allowedTenants: ["contoso"],
  });

  // 7c. v0.7 controls: exact intent types, optional options, invalid shapes rejected
  const kms: { kind: "protect_kms_keys"; protectKeyPolicy?: boolean | undefined } = controls.protectKmsKeys();
  const imds: { kind: "require_imdsv2"; maxHopLimit?: number | null | undefined } = controls.requireImdsv2({
    maxHopLimit: 1,
  });
  const hardened: {
    kind: "harden_compute_runtime";
    blockDefaultVpc?: boolean | undefined;
    blockPublicSnapshots?: boolean | undefined;
    requireShieldedVm?: boolean | undefined;
  } = controls.hardenComputeRuntime({ blockDefaultVpc: false });
  void [kms, imds, hardened];
  void controls.protectKmsKeys({ protectKeyPolicy: true });
  void controls.requireImdsv2();
  void controls.requireImdsv2({ maxHopLimit: null });
  void controls.hardenComputeRuntime();
  void policy("p-v07")
    .in(org.scopes.root)
    .clouds("aws", "azure", "gcp")
    .prevent(controls.hardenComputeRuntime({ requireShieldedVm: true }));

  controls.protectKmsKeys({
    // @ts-expect-error `protectKeyPolicy` must be a boolean
    protectKeyPolicy: "yes",
  });

  controls.requireImdsv2({
    // @ts-expect-error `maxHopLimit` must be a number
    maxHopLimit: "1",
  });

  controls.hardenComputeRuntime({
    // @ts-expect-error unknown option is rejected
    blockPublicAmis: true,
  });

  // @ts-expect-error the intent kind is fixed by the builder
  const wrongKind: { kind: "require_imdsv2" } = controls.protectKmsKeys();
  void wrongKind;

  // 8. Raw strings are rejected by .exempt(...): scopes need a ScopeHandle, principals need { principal }
  // @ts-expect-error raw scope name string is not a ScopeHandle or PrincipalTarget
  policy("bad-raw-exempt-scope").exempt("sandbox", {
    owner: "sec@example.com",
    reason: "Raw scope string",
    until: "2026-09-01T00:00:00Z",
  });

  // @ts-expect-error raw principal ARN string must be wrapped as { principal }
  policy("bad-raw-exempt-principal").exempt("arn:aws:iam::123456789012:role/Legacy", {
    owner: "sec@example.com",
    reason: "Raw principal string",
    until: "2026-09-01T00:00:00Z",
  });

  // Positive: explicit principal target and awsOrgId are accepted
  policy("ok-principal-exempt").exempt(
    { principal: "arn:aws:iam::123456789012:role/Legacy" },
    { owner: "sec@example.com", reason: "Principal waiver", until: "2026-09-01T00:00:00Z" },
  );
  void defineOrg({ awsOrgId: "o-org1234567", scopes: { root: { aws: [{ kind: "root", id: "r-ab12" }] } } });

  // 9. Missing mandatory waiver fields rejected
  // @ts-expect-error missing required `until`
  policy("bad-waiver-1").exempt(org.scopes.prod, {
    owner: "sec@example.com",
    reason: "Forgot expiry",
  });

  // @ts-expect-error missing required `reason`
  policy("bad-waiver-2").exempt(org.scopes.prod, {
    owner: "sec@example.com",
    until: "2026-09-01T00:00:00Z",
  });

  // @ts-expect-error missing required `owner`
  policy("bad-waiver-3").exempt(org.scopes.prod, {
    reason: "Forgot owner",
    until: "2026-09-01T00:00:00Z",
  });
}

void compileTimeTypeChecks;
