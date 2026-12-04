# @poly/packs

Composable preventive baselines for [Poly](https://github.com/shart-cloud/poly), built on [`@poly/dsl`](https://github.com/shart-cloud/poly/tree/main/packages/dsl).

| Pack | Use it for | Policies | Per-policy framework tags |
|---|---|---|---|
| **`startupBaseline`** | Day-1 cloud security: the 80/20 breach-prevention controls, no compliance ceremony. Needs no `awsOrgId`. | 7 (+ region fence with `regions`) | `POLY-STARTUP-BASELINE` |
| **`soc2Baseline`** | AICPA SOC 2 Type II (Trust Services Criteria CC6/CC7/CC8) for B2B SaaS. | 10 (+ regions, + data perimeter) | `SOC2-CC6.1`, `SOC2-CC6.6`, `SOC2-CC6.7`, `SOC2-CC7.2`, `SOC2-CC8.1`, `SOC2-CC6.1-GEO` |
| **`pciDssBaseline`** | PCI DSS v4.0 Cardholder Data Environment: strict segmentation and key management. | 11 (+ service list) | `PCI-DSS-1.3`/`1.4`, `2.2`, `3.5`/`3.6`, `4.2`, `7.2`/`8.3`, `10.2`/`10.3` |
| **`hipaaBaseline`** | HIPAA Security Rule technical safeguards for ePHI. Defaults to US regions. | 10 | `HIPAA-164.308(a)(1)`, `HIPAA-164.312(a)(1)`, `HIPAA-164.312(a)(2)(iv)`, `HIPAA-164.312(b)`, `HIPAA-164.312(e)(1)` |
| **`nist80053Baseline`** | NIST SP 800-53 Rev. 5 (FedRAMP Moderate/High preventive subset). | 12 (+ service list) | `NIST-800-53-AC-3`/`AC-4`/`AC-6`, `AU-9`, `CM-7`/`CM-8`, `SC-7`, `SC-8`, `SC-12`/`SC-28` |
| **`cisFoundationsBaseline`** | A focused preventive slice of the CIS Foundations Benchmarks (AWS 3.0, Azure 2.1, GCP 3.0). Needs no `awsOrgId`. | 6 | `CIS-AWS-3.0`, `CIS-Azure-2.1`, `CIS-GCP-3.0` |
| **`finosCccBaseline`** | All 10 Poly v0.2 controls, mapped to [FINOS Common Cloud Controls (CCC)](https://github.com/finos/common-cloud-controls). | 9 (+ service list) | `FINOS-CCC-*` |

Every pack policy uses `onPartial: "allow_with_warning"`, so partial coverage is reported, never hidden. Controls a cloud cannot enforce preventively use `onUnsupported: "skip"` and are reported as `Skipped`: IMDSv2 on Azure and GCP (their metadata servers already require a header), and create-time tags on GCP. The data-perimeter control targets GCP only when you pass `allowedDomains`. Policy IDs are namespaced per pack (`startup-*`, `soc2-*`, `pci-*`, `hipaa-*`, `nist-*`, `cis-*`, `ccc-*`), so packs never collide when composed.

> Packs encode the preventive slice of each framework that a cloud control plane can enforce. They support an audit; they do not replace one.

Packs are plain lists of `PolicyBuilder`s. You can compose, exclude, override, and waive them before passing them to `definePolicySet`. Try the FINOS CCC baseline live at **[shart.cloud/poly](https://shart.cloud/poly)**.

## Install

```bash
bun add @poly/packs @poly/dsl
```

## Usage

```ts
import { controls, defineOrg, definePolicySet, policy } from "@poly/dsl";
import {
  cisFoundationsBaseline,
  composePacks,
  excludePolicies,
  finosCccBaseline,
  overridePolicy,
  withScopeWaiver,
} from "@poly/packs";

const org = defineOrg({
  awsOrgId: "o-org1234567",
  breakGlass: { awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"] },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
    sandbox: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-sand0002" }],
      azure: [{ kind: "management_group", id: "mg-sandbox" }],
      gcp: [{ kind: "folder", id: "folders/111222333" }],
    },
  },
});

// FINOS CCC baseline across all three clouds, waived for the sandbox until mid-2027.
const finos = withScopeWaiver(
  finosCccBaseline({
    scope: org.scopes.root,
    regions: ["us-east-1", "us-west-2", "eu-west-1"],
    allowedDomains: ["C03abc123"],
    deniedServices: ["relational_database"],
  }),
  org.scopes.sandbox,
  { owner: "platform-security", reason: "Sandbox testing window", until: "2027-06-01T00:00:00Z" },
);

export default definePolicySet({ org, policies: finos.policies });

// Packs compose: tailor CIS, then merge with an ad-hoc policy.
const cis = overridePolicy(
  excludePolicies(cisFoundationsBaseline({ scope: org.scopes.root }), ["cis-require-cmk-encryption"]),
  policy("cis-block-public-storage")
    .in(org.scopes.root)
    .clouds("aws", "azure", "gcp")
    .onPartial("allow_with_warning")
    .prevent(controls.blockPublicStorage({ storageTypes: ["object"], requireOrgPerimeterRcp: true })),
);
export const composed = composePacks(
  cis,
  policy("restrict-regions")
    .in(org.scopes.root)
    .clouds("aws", "azure", "gcp")
    .prevent(controls.restrictRegions({ regions: ["eu-west-1"] })),
);
```

## Quickstart: one line per pack

```ts
import {
  cisFoundationsBaseline,
  finosCccBaseline,
  hipaaBaseline,
  nist80053Baseline,
  pciDssBaseline,
  soc2Baseline,
  startupBaseline,
} from "@poly/packs";

// Day-1 baseline: public storage/network blocks, IMDSv2 (hop limit 2), no static keys,
// audit-log + KMS key protection, hardened compute. Add `regions` to fence regions.
startupBaseline({ scope: org.scopes.root, regions: ["us-east-1", "eu-west-1"] });

// SOC 2: passing allowedOrgIds/allowedDomains adds the CC6.6 data perimeter; `regions` adds CC6.1-GEO.
soc2Baseline({ scope: org.scopes.root, regions: ["us-east-1"], allowedDomains: ["C03abc123"] });

// PCI DSS v4.0: scope it to your CDE. `regions` is required; a service list adds Req. 2.2 restrictions.
pciDssBaseline({ scope: org.scopes.cde, regions: ["us-east-1"], deniedServices: ["sagemaker"] });

// HIPAA: defaults to ["us-east-1", "us-west-2"] for ePHI residency.
hipaaBaseline({ scope: org.scopes.phi, allowedOrgIds: ["o-org1234567"] });

// NIST 800-53 Rev. 5: `regions` is required; default CM-8 tags are owner, env, fips-199-impact.
nist80053Baseline({ scope: org.scopes.gov, regions: ["us-gov-west-1"], allowedServices: ["s3", "ec2", "kms"] });

cisFoundationsBaseline({ scope: org.scopes.root, clouds: ["aws", "gcp"] });
finosCccBaseline({ scope: org.scopes.root, allowedDomains: ["C03abc123"] });
```

Common options on every pack: `scope` (required `ScopeHandle`), `clouds` (default all three), and `owner` (default `"platform-security"`). The compliance packs that take `allowedOrgIds` fall back to `defineOrg({ awsOrgId })` for AWS.

## API

| Export | Purpose |
|---|---|
| `startupBaseline(options)` | Day-1 pack. Constants: `STARTUP_PACK_ID`, `STARTUP_PACK_VERSION`, `STARTUP_FRAMEWORK`. |
| `soc2Baseline(options)` | SOC 2 pack. Constants: `SOC2_PACK_ID`, `SOC2_PACK_VERSION`, `SOC2_FRAMEWORK`, `SOC2_DEFAULT_REQUIRED_TAGS`. |
| `pciDssBaseline(options)` | PCI DSS v4.0 pack. Constants: `PCI_DSS_PACK_ID`, `PCI_DSS_PACK_VERSION`, `PCI_DSS_FRAMEWORK`. |
| `hipaaBaseline(options)` | HIPAA pack. Constants: `HIPAA_PACK_ID`, `HIPAA_PACK_VERSION`, `HIPAA_FRAMEWORK`, `HIPAA_DEFAULT_REGIONS`. |
| `nist80053Baseline(options)` | NIST 800-53 pack. Constants: `NIST_800_53_PACK_ID`, `NIST_800_53_PACK_VERSION`, `NIST_800_53_FRAMEWORK`, `NIST_800_53_DEFAULT_REQUIRED_TAGS`. |
| `finosCccBaseline(options)` | FINOS CCC pack. Constants: `FINOS_CCC_PACK_ID`, `FINOS_CCC_PACK_VERSION`, `FINOS_CCC_DEFAULT_REGIONS`, `FINOS_CCC_DEFAULT_REQUIRED_TAGS`, `FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES`. |
| `cisFoundationsBaseline(options)` | CIS Foundations pack. Constants: `CIS_FOUNDATIONS_PACK_ID`, `CIS_FOUNDATIONS_PACK_VERSION`, `CIS_BENCHMARKS`. |
| `definePack(input)` | Builds your own `PolicyPack`. |
| `composePacks(...items)` | Flattens packs and single policies into one `PolicyBuilder[]` and rejects duplicate policy IDs. |
| `excludePolicies(pack, ids)` | Drops policies by ID. Unknown IDs throw. |
| `overridePolicy(pack, replacement)` | Replaces the pack policy that has the same ID. |
| `withScopeWaiver(pack, scope, options, policyIds?)` | Adds a time-bound waiver for a scope to every policy in the pack, or only to `policyIds`. |
| `policyId(builder)` | Reads a builder's policy ID. |
| `ALL_CLOUDS` | `["aws", "azure", "gcp"]`. |

## License

[Apache-2.0](https://github.com/shart-cloud/poly/blob/main/LICENSE)
