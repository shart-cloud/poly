# @poly/alchemy

[Alchemy.run](https://alchemy.run) v2 / [Effect](https://effect.website) v4 adapter for [Poly](https://github.com/shart-cloud/poly). It provisions a compiled `policy-bundle.v1.json` as AWS, Azure, and GCP governance resources, in dependency order, and destroys children first.

Verified against `alchemy@2.0.0-beta.87` (`ALCHEMY_VERSION_VERIFIED`).

## Install

```bash
bun add @poly/alchemy alchemy@2.0.0-beta.87 effect
```

## How it works

Cloud calls go through three Effect services: `AwsGovernanceDriver`, `AzureGovernanceDriver`, and `GcpGovernanceDriver`. You supply the SDK-backed implementations with `PolyGovernanceLayer({ aws, azure, gcp })`. The package also ships an in-memory recording layer for dry runs and tests.

The whole bundle is validated before the first driver call. An integrity failure (`PolicyBundleIntegrityError`) therefore never leaves a partially provisioned org.

## Usage

### Plain Effect

```ts
import { readFileSync } from "node:fs";
import * as Effect from "effect/Effect";
import { makeRecordingGovernanceLayer, PolyGuardrails, type PolicyBundle } from "@poly/alchemy";

const bundle = JSON.parse(readFileSync("dist/policy-bundle.v1.json", "utf8")) as PolicyBundle;

// Dry run: record every driver call instead of touching the clouds.
const recording = makeRecordingGovernanceLayer();
const provisioned = await Effect.runPromise(PolyGuardrails(bundle).pipe(Effect.provide(recording.layer)));

console.log(provisioned.resources.map((r) => `${r.kind} ${r.logicalId}`));
console.log(recording.operations());
```

To run against real clouds, swap `recording.layer` for `PolyGovernanceLayer({ aws, azure, gcp })` built from your own driver implementations.

### Inside an Alchemy Stack

`AlchemyPolyGuardrails(bundle)` declares one Alchemy resource per bundle object, keyed by its stable logical ID. Alchemy's planner then handles create, update, and delete. Provide the resource providers with `PolyGuardrailProviders()`, layered on your driver layer:

```ts
import * as Layer from "effect/Layer";
import { AlchemyPolyGuardrails, PolyGovernanceLayer, PolyGuardrailProviders } from "@poly/alchemy";

declare const drivers: Parameters<typeof PolyGovernanceLayer>[0]; // your SDK-backed drivers

const providers = Layer.provide(PolyGuardrailProviders(), PolyGovernanceLayer(drivers));
// In your Stack program: `yield* AlchemyPolyGuardrails(bundle)`, then provide `providers`.
```

## API

| Export | Purpose |
|---|---|
| `PolyGuardrails(bundle)` | Effect that provisions all three clouds. `AwsGuardrails` / `AzureGuardrails` / `GcpGuardrails` provision a single cloud. |
| `planPolyGuardrails`, `planAws`, `planAzure`, `planGcp` | Pure topological plans (`GuardrailPlan`), with no side effects. |
| `AlchemyPolyGuardrails(bundle)` / `PolyGuardrailProviders()` | Alchemy Stack integration. |
| `AwsServiceControlPolicy`, `AwsResourceControlPolicy`, `AwsPolicyAttachmentResource`, `AzurePolicyDefinition`, `AzurePolicySetDefinition`, `AzurePolicyAssignment`, `AzurePolicyExemption`, `GcpCustomConstraintResource`, `GcpOrgPolicyResource` | The 9 Alchemy resource types (`GUARDRAIL_RESOURCE_CLASSES`). |
| `PolyGovernanceLayer`, `AwsGovernanceDriver`, `AzureGovernanceDriver`, `GcpGovernanceDriver` | Driver services and the layer that combines them. |
| `makeRecordingGovernanceLayer`, `mockPhysicalId` | In-memory recording drivers for dry runs and tests. |
| `ALCHEMY_CAPABILITY_TABLE`, `GOVERNANCE_RESOURCE_KINDS` | Which resources are Alchemy-native and which are custom Effect resources. |
| `GovernanceDriverError`, `PolicyBundleIntegrityError` | Typed errors (`GuardrailsError`). |

## License

[Apache-2.0](https://github.com/shart-cloud/poly/blob/main/LICENSE)
