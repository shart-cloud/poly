import { controls, defineOrg, definePolicySet, policy, type PolicyBuilder } from "@poly/dsl";

import {
  cisFoundationsBaseline,
  composePacks,
  definePack,
  excludePolicies,
  finosCccBaseline,
  hipaaBaseline,
  nist80053Baseline,
  overridePolicy,
  pciDssBaseline,
  soc2Baseline,
  startupBaseline,
  withScopeWaiver,
  type PolicyPack,
} from "./index.ts";

// Compile-time positive and negative type tests verified by `tsc --noEmit`.
// Every `@ts-expect-error` below MUST fail TypeScript compilation under strict mode.

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
function assertType<T extends true>(): void {}

function compileTimeTypeChecks(): void {
  const org = defineOrg({
    awsOrgId: "o-org1234567",
    scopes: {
      root: { aws: [{ kind: "root", id: "r-ab12" }] },
      prod: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-prod0001" }] },
      sandbox: { parent: "root", aws: [{ kind: "ou", id: "ou-ab12-sand0001" }] },
    },
  });
  const rootOnlyOrg = defineOrg({ scopes: { root: { aws: [{ kind: "root", id: "r-ab12" }] } } });
  const waiverOpts = { owner: "sec@example.com", reason: "Sandbox lab", until: "2027-06-01T00:00:00Z" };

  // ---- Positive: packs carry the scope names they reference ------------------------------------
  const finos = finosCccBaseline({ scope: org.scopes.root, deniedServices: ["relational_database"] });
  assertType<Equal<typeof finos, PolicyPack<"root">>>();

  const waived = withScopeWaiver(finos, org.scopes.sandbox, waiverOpts);
  assertType<Equal<typeof waived, PolicyPack<"root" | "sandbox">>>();

  const cis = cisFoundationsBaseline({ scope: org.scopes.prod, clouds: ["aws", "gcp"], minTlsVersion: "1.3" });
  const composed = composePacks(waived, cis, policy("extra").in(org.scopes.prod).clouds("aws"));
  assertType<Equal<typeof composed, readonly PolicyBuilder<"root" | "sandbox" | "prod">[]>>();

  const spec = definePolicySet({ org, policies: composed });
  void spec;

  const allowList = finosCccBaseline({
    scope: org.scopes.root,
    allowedServices: ["s3"],
    allowedDomains: ["C03abc123"],
    clouds: ["aws", "azure"],
    regions: ["eu-west-1"],
    requiredTags: { Owner: {}, Environment: { allowedValues: ["prod"] } },
    minTlsVersion: "1.2",
    owner: "grc@example.com",
  });
  const trimmed: PolicyPack<"root"> = excludePolicies(allowList, ["ccc-restrict-regions"]);
  const overridden = overridePolicy(
    trimmed,
    policy("ccc-restrict-services").in(org.scopes.prod).clouds("aws").prevent(
      controls.restrictServices({ deniedServices: ["rds"] }),
    ),
  );
  assertType<Equal<typeof overridden, PolicyPack<"root" | "prod">>>();

  const custom = definePack({
    id: "custom",
    name: "Custom",
    version: "1.0.0",
    policies: [policy("c").in(org.scopes.sandbox).clouds("gcp")],
  });
  assertType<Equal<typeof custom, PolicyPack<"sandbox">>>();

  // A pack scoped only to `root` fits an org that only declares `root`.
  void definePolicySet({ org: rootOnlyOrg, policies: composePacks(finosCccBaseline({ scope: rootOnlyOrg.scopes.root })) });

  // ---- Negative: scope safety ------------------------------------------------------------------
  // @ts-expect-error raw strings are never accepted as scopes
  finosCccBaseline({ scope: "root" });
  // @ts-expect-error raw strings are never accepted as scopes
  cisFoundationsBaseline({ scope: { name: "root" } });
  // @ts-expect-error waiver targets must be ScopeHandles too
  withScopeWaiver(finos, "sandbox", waiverOpts);

  // @ts-expect-error a pack waived on `sandbox` cannot be deployed into an org without `sandbox`
  definePolicySet({ org: rootOnlyOrg, policies: composePacks(waived) });
  // @ts-expect-error a `prod`-scoped pack cannot be deployed into an org without `prod`
  definePolicySet({ org: rootOnlyOrg, policies: composePacks(cis) });

  // ---- Negative: option validation -------------------------------------------------------------
  // @ts-expect-error deniedServices and allowedServices are mutually exclusive
  finosCccBaseline({ scope: org.scopes.root, deniedServices: ["a"], allowedServices: ["b"] });
  // @ts-expect-error TLS 1.1 is not an accepted minimum
  finosCccBaseline({ scope: org.scopes.root, minTlsVersion: "1.1" });
  // @ts-expect-error unknown clouds are rejected
  cisFoundationsBaseline({ scope: org.scopes.root, clouds: ["oci"] });
  // @ts-expect-error waiver ids are derived per policy (an explicit id would collide across policies)
  withScopeWaiver(finos, org.scopes.sandbox, { ...waiverOpts, id: "wv-shared" });
  // @ts-expect-error waivers require an expiry
  withScopeWaiver(finos, org.scopes.sandbox, { owner: "a", reason: "b" });

  // ---- v0.7 baselines: positive -----------------------------------------------------------------
  const startup = startupBaseline({ scope: org.scopes.root });
  assertType<Equal<typeof startup, PolicyPack<"root">>>();
  const soc2 = soc2Baseline({
    scope: org.scopes.prod,
    regions: ["us-east-1"],
    requiredTags: { owner: {}, env: { allowedValues: ["prod"] } },
    allowedOrgIds: ["o-org1234567"],
    allowedDomains: ["C03abc123"],
    maxImdsHopLimit: 2,
    clouds: ["aws", "azure"],
    owner: "grc@example.com",
  });
  assertType<Equal<typeof soc2, PolicyPack<"prod">>>();
  const pci = pciDssBaseline({ scope: org.scopes.root, regions: ["us-east-1"], deniedServices: ["sagemaker"] });
  const hipaa = hipaaBaseline({ scope: org.scopes.root });
  const nist = nist80053Baseline({ scope: org.scopes.root, regions: ["us-gov-west-1"], allowedServices: ["s3"] });
  const everything = composePacks(
    withScopeWaiver(startup, org.scopes.sandbox, waiverOpts),
    soc2,
    excludePolicies(pci, ["pci-restrict-services"]),
    hipaa,
    nist,
    finos,
    cis,
  );
  assertType<Equal<typeof everything, readonly PolicyBuilder<"root" | "sandbox" | "prod">[]>>();
  void definePolicySet({ org, policies: everything });
  void startupBaseline({
    scope: org.scopes.root,
    regions: ["eu-west-1"],
    protectKeyPolicy: true,
    maxImdsHopLimit: null,
    requireOrgPerimeterRcp: true,
  });

  // ---- v0.7 baselines: negative ------------------------------------------------------------------
  // @ts-expect-error raw strings are never accepted as scopes
  startupBaseline({ scope: "root" });
  // @ts-expect-error raw strings are never accepted as scopes
  soc2Baseline({ scope: "prod" });
  // @ts-expect-error raw strings are never accepted as scopes
  pciDssBaseline({ scope: "root", regions: ["us-east-1"] });
  // @ts-expect-error raw strings are never accepted as scopes
  hipaaBaseline({ scope: "root" });
  // @ts-expect-error raw strings are never accepted as scopes
  nist80053Baseline({ scope: "root", regions: ["us-east-1"] });
  // @ts-expect-error PCI DSS requires an explicit CDE region list
  pciDssBaseline({ scope: org.scopes.root });
  // @ts-expect-error NIST 800-53 requires an explicit authorization-boundary region list
  nist80053Baseline({ scope: org.scopes.root });
  // @ts-expect-error deniedServices and allowedServices are mutually exclusive
  pciDssBaseline({ scope: org.scopes.root, regions: ["x"], deniedServices: ["a"], allowedServices: ["b"] });
  // @ts-expect-error deniedServices and allowedServices are mutually exclusive
  nist80053Baseline({ scope: org.scopes.root, regions: ["x"], deniedServices: ["a"], allowedServices: ["b"] });
  // @ts-expect-error the IMDS hop limit is a number
  startupBaseline({ scope: org.scopes.root, maxImdsHopLimit: "1" });
  // @ts-expect-error unknown clouds are rejected
  hipaaBaseline({ scope: org.scopes.root, clouds: ["oci"] });
  // @ts-expect-error a `prod`-scoped SOC 2 pack cannot be deployed into an org without `prod`
  definePolicySet({ org: rootOnlyOrg, policies: composePacks(soc2) });

  // ---- Negative: packs are immutable -----------------------------------------------------------
  // @ts-expect-error policies is readonly
  finos.policies.push(policy("x"));
  // @ts-expect-error pack fields are readonly
  finos.id = "renamed";
}

void compileTimeTypeChecks;
