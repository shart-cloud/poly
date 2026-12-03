import { policy, type Cloud, type PolicyBuilder, type ScopeHandle } from "@poly/dsl";

/** Every cloud a multi-cloud baseline targets by default. */
export const ALL_CLOUDS: readonly Cloud[] = Object.freeze(["aws", "azure", "gcp"]);

const KNOWN_CLOUDS = new Set<string>(ALL_CLOUDS);

/** Validates and de-duplicates a `clouds` option (order-preserving). */
export function normalizeClouds(packId: string, clouds: readonly Cloud[] | undefined): Cloud[] {
  const requested = clouds ?? ALL_CLOUDS;
  const out: Cloud[] = [];
  for (const cloud of requested) {
    if (!KNOWN_CLOUDS.has(cloud)) {
      throw new Error(`${packId}: unknown cloud ${JSON.stringify(cloud)} (expected aws, azure, or gcp)`);
    }
    if (!out.includes(cloud)) {
      out.push(cloud);
    }
  }
  if (out.length === 0) {
    throw new Error(`${packId}: \`clouds\` must name at least one cloud`);
  }
  return out;
}

export interface PackPolicyInput<S extends string> {
  readonly id: string;
  readonly description: string;
  readonly frameworks: readonly string[];
  readonly owner: string;
  readonly pack: string;
  readonly tier: string;
  readonly scope: ScopeHandle<S>;
  readonly clouds: readonly Cloud[];
}

/**
 * Starts a pack policy with the metadata, scope, and clouds every pack control shares.
 *
 * Pack policies carry no `sourceSpan`: the call site would be this package (not the author's
 * file) and would vary with the working directory, breaking byte-stable spec fixtures.
 */
export function packPolicy<S extends string>(input: PackPolicyInput<S>): PolicyBuilder<S> {
  return policy(input.id)
    .sourceSpan(null)
    .description(input.description)
    .metadata({
      frameworks: input.frameworks,
      owner: input.owner,
      tags: { pack: input.pack, tier: input.tier },
    })
    .in(input.scope)
    .clouds(...input.clouds);
}
