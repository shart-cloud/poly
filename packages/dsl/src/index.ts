/**
 * @poly/dsl — TypeScript fluent DSL compiling to `policy-spec.v1.json`, plus policy unit-test
 * builders emitting `conformance.v1` suites.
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
  assertAllowed,
  assertDenied,
  awsCall,
  azureDeploy,
  CONFORMANCE_SUITE_VERSION,
  DEFAULT_TEST_CONTROL,
  definePolicyTests,
  gcpOperation,
  isConformanceSuite,
  serializeConformanceSuite,
  type AssertionOptions,
  type AwsApiCallInput,
  type AwsCallOptions,
  type AzureArmResourceInput,
  type AzureDeployOptions,
  type ConformanceSuite,
  type ConformanceVector,
  type ExpectedDecision,
  type GcpOperationOptions,
  type GcpResourceOpInput,
  type JsonValue,
  type PolicyTestsInput,
  type SimInput,
  type SimInputByCloud,
} from "./testing.ts";
export {
  defaultWaiverId,
  waiver,
  type ExemptionOptions,
  type PrincipalTarget,
  type WaiverInput,
} from "./waiver.ts";
