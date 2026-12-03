# @poly/dsl

Strongly-typed fluent TypeScript DSL for [Poly](https://github.com/shart-cloud/poly), the cloud-agnostic preventive policy compiler for AWS, Azure, and GCP.

You describe your org graph and guardrails once. The DSL emits a canonical, deterministic `policy-spec.v1` JSON document, which the `poly` compiler lowers to AWS SCPs/RCPs, Azure Policy, and GCP Org Policy. Try it live at **[shart.cloud/poly](https://shart.cloud/poly)**.

## Install

```bash
bun add @poly/dsl
```

The package ships TypeScript sources (`exports` point at `src/*.ts`). Use it from Bun, or from a TypeScript toolchain with `allowImportingTsExtensions` / bundler resolution.

## Usage

```ts
import { controls, defineOrg, definePolicySet, policy } from "@poly/dsl";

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

export default definePolicySet({
  org,
  policies: [
    policy("restrict-regions")
      .description("Restrict deployments to approved US/EU regions")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "eu-west-1"] })),

    policy("block-public-storage")
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] }))
      .exempt(org.scopes.sandbox, {
        owner: "platform-security",
        reason: "Sandbox testing window",
        until: "2027-06-01T00:00:00Z",
      }),
  ],
});
```

Compile it with the `poly` CLI:

```bash
poly compile policies.ts --now 2026-12-02T00:00:00Z --emit tf --out ./dist
```

Or serialize the spec yourself with `serializePolicySet(spec)`. It produces canonical JSON with sorted keys, so the output is byte-for-byte reproducible.

## API

| Export | Purpose |
|---|---|
| `defineOrg(input)` | Declares the AWS/Azure/GCP scope hierarchy and break-glass principals. Returns typed `org.scopes.<name>` handles (`ScopeHandle<K>`). |
| `policy(id)` | Starts an immutable `PolicyBuilder`: `.description`, `.metadata`, `.in`, `.clouds`, `.mode`, `.onPartial`, `.onUnsupported`, `.prevent`, `.escapeHatch`, `.exempt`, `.waiver`. |
| `controls.*` | The 10 preventive control intents: `restrictRegions`, `blockPublicStorage`, `requireTagsOnCreate`, `requireCmkEncryption`, `protectAuditLogging`, `requireTlsInTransit`, `blockPublicNetwork`, `restrictStaticCredentials`, `restrictServices`, `enforceDataPerimeter`. |
| `escapeHatch.*` | Provider-native overrides: `awsScp`, `awsRcp`, `azurePolicy`, `gcpOrgPolicy`, `gcpCel`. |
| `waiver(input)` | Builds a time-bound waiver (`owner`, `reason`, RFC 3339 `until`) for a scope or principal. |
| `definePolicySet({ org, policies })` | Builds the canonical `policy-spec.v1` `PolicySpec`. It checks at compile time that every scope a policy uses belongs to `org`. |
| `serializePolicySet(spec)` / `canonicalizeJson(value)` | Deterministic canonical JSON serialization. |
| `@poly/dsl/eval` | `evaluatePolicyFile(path)`: imports a policy module and returns its default-exported `PolicySpec` (the `poly` CLI uses this). |

Scopes are branded types. Passing a raw string where an `org.scopes.<name>` handle is expected is a type error.

## Related packages

- [`@poly/packs`](https://github.com/shart-cloud/poly/tree/main/packages/packs): ready-made FINOS CCC and CIS Foundations baselines.
- [`@poly/pulumi`](https://github.com/shart-cloud/poly/tree/main/packages/pulumi) and [`@poly/alchemy`](https://github.com/shart-cloud/poly/tree/main/packages/alchemy): deploy a compiled bundle.

## License

[Apache-2.0](https://github.com/shart-cloud/poly/blob/main/LICENSE)
