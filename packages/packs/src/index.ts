/**
 * @poly/packs — reusable, strictly-typed compliance baselines built on `@poly/dsl`.
 *
 * ```ts
 * import { defineOrg, definePolicySet } from "@poly/dsl";
 * import { composePacks, finosCccBaseline, withScopeWaiver } from "@poly/packs";
 *
 * const ccc = finosCccBaseline({ scope: org.scopes.root, allowedDomains: ["C03abc123"] });
 * export default definePolicySet({ org, policies: composePacks(ccc) });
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
export { ALL_CLOUDS } from "./shared.ts";
