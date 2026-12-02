import { canonicalizeJson } from "./canonical.ts";
import type { EscapeHatchForCloud } from "./escape-hatch.ts";
import type {
  Cloud,
  ControlIntent,
  EnforcementMode,
  EscapeHatch,
  PartialPolicyBehavior,
  PolicyDefinition,
  PolicyMetadata,
  PolicySpec,
  SourceSpan,
  UnsupportedPolicyBehavior,
  Waiver,
} from "./generated/policy-spec.ts";
import type { OrgHandle, ScopeHandle } from "./org.ts";
import { captureSourceSpan } from "./source-span.ts";
import { buildWaiverFromTarget, type ExemptionOptions, type PrincipalTarget } from "./waiver.ts";

/**
 * Canonical `PolicySpec` schema version emitted by `@polyscript/dsl`.
 */
export const POLICY_SPEC_VERSION = "policy-spec.v1" as const;

/**
 * Input shape accepted by `policy(...).metadata(...)`.
 */
export interface PolicyMetadataInput {
  readonly frameworks?: readonly string[] | undefined;
  readonly owner?: string | null | undefined;
  readonly tags?: Readonly<Record<string, string>> | undefined;
}

interface PolicyState {
  readonly id: string;
  readonly description: string;
  readonly metadata: PolicyMetadata;
  readonly scopes: readonly string[];
  readonly clouds: readonly Cloud[];
  readonly mode: EnforcementMode;
  readonly onPartial: PartialPolicyBehavior;
  readonly onUnsupported: UnsupportedPolicyBehavior;
  readonly intent: ControlIntent | undefined;
  readonly escapeHatches: Readonly<Partial<Record<Cloud, EscapeHatch>>>;
  readonly waivers: readonly Waiver[];
  readonly sourceSpan: SourceSpan | undefined;
}

function appendUnique<T>(existing: readonly T[], additions: readonly T[]): T[] {
  const seen = new Set<T>(existing);
  const next = [...existing];
  for (const item of additions) {
    if (!seen.has(item)) {
      seen.add(item);
      next.push(item);
    }
  }
  return next;
}

/**
 * Immutable fluent builder for a single preventive governance {@link PolicyDefinition}.
 *
 * The `TScope` type parameter tracks every scope referenced via `.in(...)` and `.exempt(...)`
 * so `definePolicySet` can verify at compile time that all referenced scopes belong to the target org.
 */
export class PolicyBuilder<TScope extends string = never> {
  /** Phantom covariant type marker for scope checking. */
  readonly _scopeBrand?: TScope;

  readonly #state: PolicyState;

  constructor(state: PolicyState) {
    this.#state = state;
  }

  #with(patch: Partial<PolicyState>): PolicyBuilder<TScope> {
    return new PolicyBuilder<TScope>({
      ...this.#state,
      ...patch,
    });
  }

  /**
   * Sets the human-readable description for this policy.
   */
  description(text: string): PolicyBuilder<TScope> {
    return this.#with({ description: text });
  }

  /**
   * Attaches compliance frameworks, owner, and arbitrary metadata tags.
   */
  metadata(meta: PolicyMetadataInput): PolicyBuilder<TScope> {
    const nextMeta: PolicyMetadata = {
      frameworks:
        meta.frameworks !== undefined
          ? [...meta.frameworks]
          : [...(this.#state.metadata.frameworks ?? [])],
      tags:
        meta.tags !== undefined
          ? { ...meta.tags }
          : { ...(this.#state.metadata.tags ?? {}) },
    };

    const resolvedOwner =
      meta.owner !== undefined ? meta.owner : this.#state.metadata.owner;
    if (resolvedOwner != null) {
      nextMeta.owner = resolvedOwner;
    }

    return this.#with({ metadata: canonicalizeJson(nextMeta) });
  }

  /**
   * Binds this policy to one or more typed {@link ScopeHandle}s from `defineOrg`.
   */
  in<S extends string>(...scopes: ReadonlyArray<ScopeHandle<S>>): PolicyBuilder<TScope | S> {
    const names = scopes.map((scope) => scope.name);
    return new PolicyBuilder<TScope | S>({
      ...this.#state,
      scopes: appendUnique(this.#state.scopes, names),
    });
  }

  /**
   * Selects the target cloud providers for this policy.
   */
  clouds(...clouds: ReadonlyArray<Cloud>): PolicyBuilder<TScope> {
    return this.#with({
      clouds: appendUnique(this.#state.clouds, clouds),
    });
  }

  /**
   * Sets the enforcement mode (`"enforce"` by default; `"audit"` is rejected by v0.1 core with `E_PREVENTIVE_ONLY`).
   */
  mode(mode: EnforcementMode): PolicyBuilder<TScope> {
    return this.#with({ mode });
  }

  /**
   * Controls how the compiler reacts when a target cloud only supports this control partially.
   */
  onPartial(behavior: PartialPolicyBehavior): PolicyBuilder<TScope> {
    return this.#with({ onPartial: behavior });
  }

  /**
   * Controls how the compiler reacts when a target cloud does not support this control preventively.
   */
  onUnsupported(behavior: UnsupportedPolicyBehavior): PolicyBuilder<TScope> {
    return this.#with({ onUnsupported: behavior });
  }

  /**
   * Sets the portable cloud-agnostic {@link ControlIntent} (built via `controls.*`).
   */
  prevent(intent: ControlIntent): PolicyBuilder<TScope> {
    return this.#with({ intent: canonicalizeJson(intent) });
  }

  /**
   * Attaches a provider-native {@link EscapeHatch} (built via `escapeHatch.*`) for a specific cloud.
   */
  escapeHatch<C extends Cloud>(
    cloud: C,
    hatch: EscapeHatchForCloud<C>,
  ): PolicyBuilder<TScope> {
    return this.#with({
      escapeHatches: canonicalizeJson({
        ...this.#state.escapeHatches,
        [cloud]: hatch,
      }),
    });
  }

  /**
   * Adds a time-bound waiver exempting a typed scope (`org.scopes.<name>`) or an explicit
   * principal (`{ principal: "arn:..." }`) from this policy. Raw strings are rejected at
   * compile time so a scope name can never be silently treated as a principal.
   * Requires mandatory `owner`, `reason`, and RFC 3339 `until` expiry timestamp.
   */
  exempt<S extends string>(
    scope: ScopeHandle<S>,
    options: ExemptionOptions,
  ): PolicyBuilder<TScope | S>;
  exempt(principal: PrincipalTarget, options: ExemptionOptions): PolicyBuilder<TScope>;
  exempt<S extends string>(
    scopeOrPrincipal: ScopeHandle<S> | PrincipalTarget,
    options: ExemptionOptions,
  ): PolicyBuilder<TScope | S> {
    const nextWaiver = buildWaiverFromTarget(
      this.#state.id,
      scopeOrPrincipal,
      options,
      this.#state.waivers.length,
    );
    return new PolicyBuilder<TScope | S>({
      ...this.#state,
      waivers: [...this.#state.waivers, nextWaiver],
    });
  }

  /**
   * Attaches a pre-built {@link Waiver} created via `waiver(...)`.
   */
  waiver(entry: Waiver): PolicyBuilder<TScope> {
    return this.#with({
      waivers: [...this.#state.waivers, canonicalizeJson(entry)],
    });
  }

  /**
   * Overrides or clears the automatically captured call-site {@link SourceSpan}.
   */
  sourceSpan(span: SourceSpan | null): PolicyBuilder<TScope> {
    return this.#with({
      sourceSpan: span ?? undefined,
    });
  }

  /**
   * Finalizes this builder into a canonical {@link PolicyDefinition} with no `undefined` properties.
   */
  build(): PolicyDefinition {
    const escapeHatches: Record<string, EscapeHatch> = {};
    for (const [cloud, hatch] of Object.entries(this.#state.escapeHatches)) {
      if (hatch !== undefined) {
        escapeHatches[cloud] = hatch;
      }
    }

    const definition: PolicyDefinition = {
      id: this.#state.id,
      description: this.#state.description,
      metadata: this.#state.metadata,
      scopes: [...this.#state.scopes],
      clouds: [...this.#state.clouds],
      mode: this.#state.mode,
      onPartial: this.#state.onPartial,
      onUnsupported: this.#state.onUnsupported,
      escapeHatches,
      waivers: [...this.#state.waivers],
    };

    if (this.#state.intent !== undefined) {
      definition.intent = this.#state.intent;
    }

    if (this.#state.sourceSpan !== undefined) {
      definition.sourceSpan = {
        file: this.#state.sourceSpan.file,
        line: this.#state.sourceSpan.line,
        col: this.#state.sourceSpan.col,
      };
    }

    return canonicalizeJson(definition);
  }
}

/**
 * Starts a fluent preventive policy definition and captures its call-site `sourceSpan`.
 */
export function policy(id: string): PolicyBuilder<never> {
  const capturedSpan = captureSourceSpan();
  return new PolicyBuilder<never>({
    id,
    description: "",
    metadata: { frameworks: [], tags: {} },
    scopes: [],
    clouds: [],
    mode: "enforce",
    onPartial: "allow_with_warning",
    onUnsupported: "error",
    intent: undefined,
    escapeHatches: {},
    waivers: [],
    sourceSpan: capturedSpan,
  });
}

/**
 * Input configuration accepted by {@link definePolicySet}.
 */
export interface PolicySetInput<TScope extends string> {
  readonly org: OrgHandle<TScope>;
  readonly policies: ReadonlyArray<PolicyBuilder<NoInfer<TScope>> | PolicyDefinition>;
}

/**
 * Combines an organization graph and a list of policy definitions into a canonical
 * `policy-spec.v1` {@link PolicySpec} ready for serialization and compilation.
 */
export function definePolicySet<TScope extends string>(
  input: PolicySetInput<TScope>,
): PolicySpec {
  const policies: PolicyDefinition[] = input.policies.map((entry) =>
    entry instanceof PolicyBuilder ? entry.build() : canonicalizeJson(entry),
  );

  return canonicalizeJson<PolicySpec>({
    schemaVersion: POLICY_SPEC_VERSION,
    org: input.org.toOrgGraph(),
    policies,
  });
}
