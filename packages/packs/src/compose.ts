import { PolicyBuilder, type ExemptionOptions, type ScopeHandle } from "@poly/dsl";

/**
 * A named, versioned, immutable bundle of preventive policies (e.g. a compliance baseline).
 *
 * `TScope` is the union of every scope name the pack's policies reference via `.in(...)` /
 * `.exempt(...)`, so `definePolicySet({ org, policies: composePacks(pack) })` still proves at
 * compile time that the pack only targets scopes declared in `org`.
 */
export interface PolicyPack<TScope extends string = string> {
  readonly id: string;
  readonly name: string;
  readonly version: string;
  /** Compliance frameworks this pack maps to (e.g. `FINOS-CCC`, `CIS-AWS-3.0`). */
  readonly frameworks: readonly string[];
  readonly policies: readonly PolicyBuilder<TScope>[];
}

/** Input accepted by {@link definePack}. */
export interface PolicyPackInput<TScope extends string> {
  readonly id: string;
  readonly name: string;
  readonly version: string;
  readonly frameworks?: readonly string[] | undefined;
  readonly policies: readonly PolicyBuilder<TScope>[];
}

/** Anything {@link composePacks} can flatten into a policy list. */
export type PackItem<TScope extends string = string> =
  | PolicyPack<TScope>
  | PolicyBuilder<TScope>
  | readonly PolicyBuilder<TScope>[];

/** Scope-name union carried by a {@link PackItem}. */
export type ScopeOfItem<I> =
  I extends PolicyPack<infer S>
    ? S
    : I extends PolicyBuilder<infer S>
      ? S
      : I extends readonly PolicyBuilder<infer S>[]
        ? S
        : never;

/** Waiver options for {@link withScopeWaiver}; ids are derived per policy so they stay unique. */
export type PackWaiverOptions = Omit<ExemptionOptions, "id">;

/** The policy id of a builder (builders keep their state private, so read it from `build()`). */
export function policyId(builder: PolicyBuilder<string>): string {
  return builder.build().id;
}

function assertUniqueIds(policies: readonly PolicyBuilder<string>[], context: string): void {
  const seen = new Map<string, number>();
  policies.forEach((builder, index) => {
    const id = policyId(builder);
    const first = seen.get(id);
    if (first !== undefined) {
      throw new Error(
        `${context}: duplicate policy id "${id}" (entries #${first + 1} and #${index + 1}). ` +
          `Use excludePolicies(...) or overridePolicy(...) instead of listing the same policy twice.`,
      );
    }
    seen.set(id, index);
  });
}

function freezePack<TScope extends string>(pack: PolicyPack<TScope>): PolicyPack<TScope> {
  return Object.freeze({
    id: pack.id,
    name: pack.name,
    version: pack.version,
    frameworks: Object.freeze([...pack.frameworks]),
    policies: Object.freeze([...pack.policies]),
  });
}

/**
 * Declares an immutable {@link PolicyPack}. Throws when two policies share an id.
 */
export function definePack<TScope extends string>(
  input: PolicyPackInput<TScope>,
): PolicyPack<TScope> {
  if (input.id.trim() === "") {
    throw new Error("definePack: `id` must be a non-empty string");
  }
  assertUniqueIds(input.policies, `definePack("${input.id}")`);
  return freezePack({
    id: input.id,
    name: input.name,
    version: input.version,
    frameworks: input.frameworks ?? [],
    policies: input.policies,
  });
}

function isPack(item: PackItem<string>): item is PolicyPack<string> {
  return !(item instanceof PolicyBuilder) && !Array.isArray(item);
}

/**
 * Flattens packs, single policies, and policy arrays (in order) into one policy list for
 * `definePolicySet({ org, policies })`. Duplicate policy ids are an error — never silently dropped.
 */
export function composePacks<const TItems extends readonly PackItem<string>[]>(
  ...items: TItems
): readonly PolicyBuilder<ScopeOfItem<TItems[number]>>[] {
  const out: PolicyBuilder<string>[] = [];
  for (const item of items) {
    if (item instanceof PolicyBuilder) {
      out.push(item);
    } else if (isPack(item)) {
      out.push(...item.policies);
    } else {
      out.push(...item);
    }
  }
  assertUniqueIds(out, "composePacks");
  return Object.freeze(out) as readonly PolicyBuilder<ScopeOfItem<TItems[number]>>[];
}

function assertKnownIds(pack: PolicyPack<string>, ids: readonly string[], fn: string): void {
  const known = new Set(pack.policies.map(policyId));
  const unknown = ids.filter((id) => !known.has(id));
  if (unknown.length > 0) {
    throw new Error(
      `${fn}: pack "${pack.id}" has no polic${unknown.length === 1 ? "y" : "ies"} ` +
        `${unknown.map((id) => JSON.stringify(id)).join(", ")} (available: ${[...known].join(", ")})`,
    );
  }
}

/**
 * Returns a copy of `pack` without the named policies. Unknown ids throw (typos never silently
 * keep a control you meant to drop).
 */
export function excludePolicies<TScope extends string>(
  pack: PolicyPack<TScope>,
  ids: readonly string[],
): PolicyPack<TScope> {
  assertKnownIds(pack, ids, "excludePolicies");
  const drop = new Set(ids);
  return freezePack({ ...pack, policies: pack.policies.filter((p) => !drop.has(policyId(p))) });
}

/**
 * Returns a copy of `pack` where the policy whose id matches `replacement`'s id is swapped for
 * `replacement` (same position). Throws when the pack has no such policy.
 */
export function overridePolicy<TScope extends string, TReplacement extends string>(
  pack: PolicyPack<TScope>,
  replacement: PolicyBuilder<TReplacement>,
): PolicyPack<TScope | TReplacement> {
  const id = policyId(replacement);
  assertKnownIds(pack, [id], "overridePolicy");
  const policies: PolicyBuilder<TScope | TReplacement>[] = pack.policies.map((p) =>
    policyId(p) === id ? replacement : p,
  );
  return freezePack<TScope | TReplacement>({ ...pack, policies });
}

/**
 * Returns a copy of `pack` with a time-bound `.exempt(scope, options)` waiver applied to every
 * policy, or only to `policyIds` when given. The original pack is never mutated.
 */
export function withScopeWaiver<TScope extends string, TWaived extends string>(
  pack: PolicyPack<TScope>,
  scope: ScopeHandle<TWaived>,
  options: PackWaiverOptions,
  policyIds?: readonly string[],
): PolicyPack<TScope | TWaived> {
  if (policyIds !== undefined) {
    assertKnownIds(pack, policyIds, "withScopeWaiver");
  }
  const targets = policyIds === undefined ? undefined : new Set(policyIds);
  const policies: PolicyBuilder<TScope | TWaived>[] = pack.policies.map((p) =>
    targets === undefined || targets.has(policyId(p))
      ? p.exempt(scope, { owner: options.owner, reason: options.reason, until: options.until })
      : p,
  );
  return freezePack<TScope | TWaived>({ ...pack, policies });
}
