# @poly/packs

Composable preventive baselines for [Poly](https://github.com/shart-cloud/poly), built on [`@poly/dsl`](https://github.com/shart-cloud/poly/tree/main/packages/dsl).

- **`finosCccBaseline`**: all 10 Poly controls, mapped to [FINOS Common Cloud Controls (CCC)](https://github.com/finos/common-cloud-controls).
- **`cisFoundationsBaseline`**: a focused 6-control preventive slice of the CIS Foundations Benchmarks (AWS 3.0, Azure 2.1, GCP 3.0). It needs no `awsOrgId`.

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

## API

| Export | Purpose |
|---|---|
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
