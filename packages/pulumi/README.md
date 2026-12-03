# @poly/pulumi

[Pulumi](https://www.pulumi.com/) adapter for [Poly](https://github.com/shart-cloud/poly). It deploys a compiled `policy-bundle.v1.json` as native AWS Organizations SCPs/RCPs, Azure Policy definitions/Initiatives/assignments/exemptions, and GCP Org Policy constraints/policies.

The adapter is a thin driver. All lowering, packing, and compliance logic runs in the `poly` compiler, so each cloud primitive in the bundle becomes exactly one Pulumi resource, named by its stable logical ID.

## Install

```bash
bun add @poly/pulumi @pulumi/pulumi @pulumi/aws @pulumi/azure-native @pulumi/gcp
```

## Usage

First compile your policies into a bundle:

```bash
poly compile policies.ts --now 2026-12-02T00:00:00Z --out ./dist
```

Then deploy the bundle from your Pulumi program:

```ts
import { readFileSync } from "node:fs";
import * as aws from "@pulumi/aws";
import * as azure from "@pulumi/azure-native";
import * as gcp from "@pulumi/gcp";
import { loadPolicyBundle, PolyGuardrails } from "@poly/pulumi";

// Validates the bundle and throws PolicyBundleError listing every violation.
const bundle = loadPolicyBundle(readFileSync("dist/policy-bundle.v1.json", "utf8"));

const guardrails = new PolyGuardrails("org-guardrails", bundle, {
  providers: {
    aws: new aws.Provider("org-management", { region: "us-east-1" }),
    "azure-native": new azure.Provider("tenant-root", {}),
    gcp: new gcp.Provider("org-admin", {}),
  },
});

export const awsGuardrails = guardrails.aws.urn;
```

## API

| Export | Purpose |
|---|---|
| `PolyGuardrails` | `ComponentResource` (`poly:index:PolyGuardrails`) composing all three clouds. Exposes `.aws`, `.azure`, `.gcp`. |
| `AwsGuardrails` / `AzureGuardrails` / `GcpGuardrails` | Per-cloud components, for when you deploy one cloud at a time. |
| `loadPolicyBundle(jsonOrObj)` | Parses and validates a `policy-bundle.v1` document. Throws `PolicyBundleError`. |
| `POLICY_BUNDLE_VERSION` | `"policy-bundle.v1"`. |
| `toAzureScope`, `toManagementGroupName`, `toConstraintShortName`, `toOrgPolicyName`, `toPolicySpecRule` | Pure helpers that map bundle scopes and rules to provider identifiers. |
| `PolicyBundle` and related types | Generated from the Rust IR and kept in sync by codegen. |

## License

[Apache-2.0](https://github.com/shart-cloud/poly/blob/main/LICENSE)
