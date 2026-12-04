/**
 * @poly/dsl — TypeScript fluent DSL compiling to `policy-spec.v1.json`.
 */

export type * from "./generated/policy-spec.ts";

export { canonicalizeJson, serializePolicySet, type SerializeOptions } from "./canonical.ts";
export {
  controls,
  type BlockPublicNetworkIntent,
  type BlockPublicNetworkOptions,
  type BlockPublicStorageIntent,
  type BlockPublicStorageOptions,
  type EnforceDataPerimeterIntent,
  type EnforceDataPerimeterOptions,
  type HardenComputeRuntimeIntent,
  type HardenComputeRuntimeOptions,
  type MinTlsVersion,
  type ProtectAuditLoggingIntent,
  type ProtectAuditLoggingOptions,
  type ProtectKmsKeysIntent,
  type ProtectKmsKeysOptions,
  type RequireCmkEncryptionIntent,
  type RequireCmkEncryptionOptions,
  type RequireImdsv2Intent,
  type RequireImdsv2Options,
  type RequireTagsOnCreateIntent,
  type RequireTagsOnCreateOptions,
  type RequireTlsInTransitIntent,
  type RequireTlsInTransitOptions,
  type RestrictRegionsIntent,
  type RestrictRegionsOptions,
  type RestrictServicesIntent,
  type RestrictServicesOptions,
  type RestrictStaticCredentialsIntent,
  type RestrictStaticCredentialsOptions,
  type TagConstraintInput,
} from "./controls.ts";
export {
  escapeHatch,
  type AwsRcpEscapeHatch,
  type AwsRcpOptions,
  type AwsScpEscapeHatch,
  type AwsScpOptions,
  type AzurePolicyEscapeHatch,
  type AzurePolicyOptions,
  type CloudEscapeHatchMap,
  type EscapeHatchForCloud,
  type GcpCelEscapeHatch,
  type GcpCelOptions,
  type GcpOrgPolicyEscapeHatch,
  type GcpOrgPolicyOptions,
} from "./escape-hatch.ts";
export {
  defineOrg,
  isScopeHandle,
  SCOPE_HANDLE_SYMBOL,
  type BreakGlassInput,
  type CloudTargetsInput,
  type OrgHandle,
  type OrgInput,
  type ScopeHandle,
  type ScopeInput,
} from "./org.ts";
export {
  definePolicySet,
  policy,
  POLICY_SPEC_VERSION,
  PolicyBuilder,
  type PolicyMetadataInput,
  type PolicySetInput,
} from "./policy.ts";
export { captureSourceSpan, parseStackLine } from "./source-span.ts";
export {
  defaultWaiverId,
  waiver,
  type ExemptionOptions,
  type PrincipalTarget,
  type WaiverInput,
} from "./waiver.ts";
