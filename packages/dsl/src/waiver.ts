import { canonicalizeJson } from "./canonical.ts";
import type { Waiver } from "./generated/policy-spec.ts";
import { isScopeHandle, type ScopeHandle } from "./org.ts";

/**
 * Explicit principal target wrapper for `.exempt(...)`.
 */
export interface PrincipalTarget {
  readonly principal: string;
}

/**
 * Mandatory justification and expiry metadata for `.exempt(...)`.
 */
export interface ExemptionOptions {
  /**
   * Optional explicit waiver ID. Defaults to a deterministic ID derived from the policy and target.
   */
  readonly id?: string | undefined;
  /**
   * Accountable owner (email, team, or handle).
   */
  readonly owner: string;
  /**
   * Business/security rationale for the time-bound exemption.
   */
  readonly reason: string;
  /**
   * RFC 3339 UTC timestamp (e.g., `"2026-09-01T00:00:00Z"`).
   */
  readonly until: string;
}

/**
 * Input options for the standalone {@link waiver} helper.
 */
export type WaiverInput<TScope extends string = string> =
  | {
      readonly id: string;
      readonly scope: ScopeHandle<TScope>;
      readonly principal?: string | undefined;
      readonly owner: string;
      readonly reason: string;
      readonly until: string;
    }
  | {
      readonly id: string;
      readonly scope?: undefined;
      readonly principal: string;
      readonly owner: string;
      readonly reason: string;
      readonly until: string;
    };

/**
 * Generates a deterministic waiver ID when the author omits `id` in `.exempt(...)`.
 */
export function defaultWaiverId(policyId: string, target: string, existingCount: number): string {
  const slug =
    target
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 32) || "exemption";
  return `wv-${policyId}-${slug}-${existingCount + 1}`;
}

/**
 * Builds a canonical {@link Waiver} from a scope handle or principal target.
 */
export function buildWaiverFromTarget(
  policyId: string,
  target: ScopeHandle<string> | PrincipalTarget,
  options: ExemptionOptions,
  existingCount: number,
): Waiver {
  if (
    typeof target !== "object" ||
    target === null ||
    (!isScopeHandle(target) && typeof (target as { principal?: unknown }).principal !== "string")
  ) {
    // Untyped JS callers: refuse to guess whether a raw string or malformed object is a scope or principal.
    throw new TypeError(
      `policy "${policyId}".exempt(...) requires a ScopeHandle (org.scopes.<name>) or { principal }, got ${JSON.stringify(target)}`,
    );
  }
  const out: Waiver = {
    id:
      options.id ??
      defaultWaiverId(
        policyId,
        isScopeHandle(target) ? target.name : target.principal,
        existingCount,
      ),
    owner: options.owner,
    reason: options.reason,
    expiresAt: options.until,
  };

  if (isScopeHandle(target)) {
    out.scope = target.name;
  } else {
    out.principal = target.principal;
  }

  return canonicalizeJson(out);
}

/**
 * Standalone builder for a time-bound {@link Waiver} declaration.
 */
export function waiver<TScope extends string = string>(input: WaiverInput<TScope>): Waiver {
  const out: Waiver = {
    id: input.id,
    owner: input.owner,
    reason: input.reason,
    expiresAt: input.until,
  };
  if (input.scope !== undefined) {
    out.scope = input.scope.name;
  }
  if (input.principal !== undefined) {
    out.principal = input.principal;
  }
  return canonicalizeJson(out);
}
