/**
 * @poly/packs — reusable, strictly-typed compliance baselines built on `@poly/dsl`.
 *
 * ```ts
 * import { defineOrg, definePolicySet } from "@poly/dsl";
 * import { composePacks, finosCccBaseline, soc2Baseline, startupBaseline } from "@poly/packs";
 *
 * const day1 = startupBaseline({ scope: org.scopes.root, regions: ["us-east-1"] });
 * const ccc = finosCccBaseline({ scope: org.scopes.root, allowedDomains: ["C03abc123"] });
 * export default definePolicySet({ org, policies: composePacks(day1, ccc) });
 * ```
 */

export {
  composePacks,
  definePack,
  excludePolicies,
  overridePolicy,
  policyId,
  withScopeWaiver,
  type PackItem,
  type PackWaiverOptions,
  type PolicyPack,
  type PolicyPackInput,
  type ScopeOfItem,
} from "./compose.ts";
export {
  CIS_BENCHMARKS,
  CIS_FOUNDATIONS_PACK_ID,
  CIS_FOUNDATIONS_PACK_VERSION,
  cisFoundationsBaseline,
  type CisFoundationsOptions,
} from "./cis.ts";
export {
  FINOS_CCC_DEFAULT_REGIONS,
  FINOS_CCC_DEFAULT_REQUIRED_TAGS,
  FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES,
  FINOS_CCC_PACK_ID,
  FINOS_CCC_PACK_VERSION,
  finosCccBaseline,
  type FinosCccBaseOptions,
  type FinosCccOptions,
  type FinosCccServiceOptions,
} from "./finos-ccc.ts";
export {
  HIPAA_DEFAULT_REGIONS,
  HIPAA_FRAMEWORK,
  HIPAA_PACK_ID,
  HIPAA_PACK_VERSION,
  hipaaBaseline,
  type HipaaBaselineOptions,
} from "./hipaa.ts";
export {
  NIST_800_53_DEFAULT_REQUIRED_TAGS,
  NIST_800_53_FRAMEWORK,
  NIST_800_53_PACK_ID,
  NIST_800_53_PACK_VERSION,
  nist80053Baseline,
  type Nist80053BaseOptions,
  type Nist80053Options,
} from "./nist-800-53.ts";
export {
  PCI_DSS_FRAMEWORK,
  PCI_DSS_PACK_ID,
  PCI_DSS_PACK_VERSION,
  pciDssBaseline,
  type PciDssBaseOptions,
  type PciDssOptions,
} from "./pci-dss.ts";
export {
  SOC2_DEFAULT_REQUIRED_TAGS,
  SOC2_FRAMEWORK,
  SOC2_PACK_ID,
  SOC2_PACK_VERSION,
  soc2Baseline,
  type Soc2BaselineOptions,
} from "./soc2.ts";
export {
  STARTUP_FRAMEWORK,
  STARTUP_PACK_ID,
  STARTUP_PACK_VERSION,
  startupBaseline,
  type StartupBaselineOptions,
} from "./startup.ts";
export { ALL_CLOUDS } from "./shared.ts";
