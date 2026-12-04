import { canonicalizeJson, setOwnProperty } from "./canonical.ts";
import type {
  AwsTarget,
  AzureTarget,
  BreakGlassConfig,
  CloudTargets,
  GcpTarget,
  OrgGraph,
  ScopeNode,
} from "./generated/policy-spec.ts";

/**
 * Runtime symbol branding valid {@link ScopeHandle} instances created by {@link defineOrg}.
 */
export const SCOPE_HANDLE_SYMBOL: unique symbol = Symbol("@poly/dsl/ScopeHandle");

/**
 * Strongly-typed, branded handle representing a logical scope declared in {@link defineOrg}.
 * Raw strings or plain objects are rejected at TypeScript compile time by `.in(...)`.
 */
export interface ScopeHandle<TName extends string = string> {
  readonly [SCOPE_HANDLE_SYMBOL]: true;
  readonly name: TName;
}

/**
 * Type guard checking whether a value is a {@link ScopeHandle} produced by {@link defineOrg}.
 */
export function isScopeHandle(value: unknown): value is ScopeHandle<string> {
  return (
    typeof value === "object" &&
    value !== null &&
    SCOPE_HANDLE_SYMBOL in value &&
    (value as Record<symbol, unknown>)[SCOPE_HANDLE_SYMBOL] === true &&
    typeof (value as { name?: unknown }).name === "string"
  );
}

/**
 * Input shape for organization-wide emergency / IaC break-glass principal exclusions.
 */
export interface BreakGlassInput {
  readonly awsPrincipalArns?: readonly string[] | undefined;
  readonly azurePrincipalIds?: readonly string[] | undefined;
  readonly gcpPrincipals?: readonly string[] | undefined;
  /**
   * AWS only: emit a `ProtectBreakGlassRoles` SCP so only break-glass principals can create or
   * modify IAM roles matching `awsPrincipalArns` (blocks minting `role/OrgBreakGlass*` lookalikes).
   */
  readonly protectAwsRoleCreation?: boolean | undefined;
}

/**
 * Cloud target bindings for a single logical scope.
 */
export interface CloudTargetsInput {
  readonly aws?: readonly AwsTarget[] | undefined;
  readonly azure?: readonly AzureTarget[] | undefined;
  readonly gcp?: readonly GcpTarget[] | undefined;
}

/**
 * Scope declaration supporting either flat cloud arrays (`{ parent?, aws?, azure?, gcp? }`)
 * or nested `{ parent?, targets: { aws?, azure?, gcp? } }`.
 */
export type ScopeInput =
  | ({
      readonly parent?: string | null | undefined;
      readonly targets?: never;
    } & CloudTargetsInput)
  | {
      readonly parent?: string | null | undefined;
      readonly targets: CloudTargetsInput;
      readonly aws?: never;
      readonly azure?: never;
      readonly gcp?: never;
    };

/**
 * Input configuration accepted by {@link defineOrg}.
 */
export interface OrgInput<TScopes extends Record<string, ScopeInput>> {
  /**
   * AWS Organizations ID (e.g., `"o-a1b2c3d4e5"`). Required by the compiler when AWS policies
   * use the org-perimeter RCP or scope (OU) waivers.
   */
  readonly awsOrgId?: string | null | undefined;
  readonly breakGlass?: BreakGlassInput | undefined;
  readonly scopes: TScopes;
}

/**
 * Handle returned by {@link defineOrg}, providing typed `org.scopes.<name>` handles
 * and the normalized {@link OrgGraph}.
 */
export interface OrgHandle<TScopeName extends string = string> {
  readonly scopes: Readonly<{ [K in TScopeName]: ScopeHandle<K> }>;
  readonly graph: OrgGraph;
  toOrgGraph(): OrgGraph;
}

function normalizeBreakGlass(input?: BreakGlassInput | undefined): BreakGlassConfig {
  const config: BreakGlassConfig = {
    awsPrincipalArns: input?.awsPrincipalArns ? [...input.awsPrincipalArns] : [],
    azurePrincipalIds: input?.azurePrincipalIds ? [...input.azurePrincipalIds] : [],
    gcpPrincipals: input?.gcpPrincipals ? [...input.gcpPrincipals] : [],
  };
  // Omitted unless enabled, matching the Rust IR's `skip_serializing_if = "is_false"`.
  if (input?.protectAwsRoleCreation === true) {
    config.protectAwsRoleCreation = true;
  }
  return config;
}

function normalizeTargets(input: ScopeInput): CloudTargets {
  const src: CloudTargetsInput = "targets" in input && input.targets !== undefined ? input.targets : input;
  return {
    aws: src.aws ? src.aws.map((t) => ({ id: t.id, kind: t.kind })) : [],
    azure: src.azure ? src.azure.map((t) => ({ id: t.id, kind: t.kind })) : [],
    gcp: src.gcp ? src.gcp.map((t) => ({ id: t.id, kind: t.kind })) : [],
  };
}

function makeScopeHandle<TName extends string>(name: TName): ScopeHandle<TName> {
  return Object.freeze({
    [SCOPE_HANDLE_SYMBOL]: true as const,
    name,
  });
}

/**
 * Defines a cloud-agnostic organizational hierarchy (`OrgGraph`) and returns strongly-typed
 * branded scope handles (`org.scopes.<name>`) for use in `policy(...).in(...)` and `.exempt(...)`.
 */
export function defineOrg<TScopes extends Record<string, ScopeInput>>(
  input: OrgInput<TScopes>,
): OrgHandle<Extract<keyof TScopes, string>> {
  type ScopeName = Extract<keyof TScopes, string>;

  const scopeNames = (Object.keys(input.scopes) as ScopeName[]).sort((a, b) =>
    a < b ? -1 : a > b ? 1 : 0,
  );

  const scopeNodes: Record<string, ScopeNode> = {};
  const handles = {} as { [K in ScopeName]: ScopeHandle<K> };

  for (const name of scopeNames) {
    const scopeInput = input.scopes[name];
    if (scopeInput === undefined) {
      continue;
    }
    setOwnProperty(scopeNodes, name, {
      parent: scopeInput.parent ?? null,
      targets: normalizeTargets(scopeInput),
    });
    setOwnProperty(handles as Record<string, unknown>, name, makeScopeHandle(name));
  }

  const normalized: OrgGraph = {
    breakGlass: normalizeBreakGlass(input.breakGlass),
    scopes: scopeNodes,
  };
  if (input.awsOrgId != null) {
    normalized.awsOrgId = input.awsOrgId;
  }
  const graph: OrgGraph = canonicalizeJson(normalized);

  const frozenHandles = Object.freeze(handles) as Readonly<{ [K in ScopeName]: ScopeHandle<K> }>;

  return Object.freeze({
    scopes: frozenHandles,
    graph,
    toOrgGraph(): OrgGraph {
      return canonicalizeJson(graph);
    },
  });
}
