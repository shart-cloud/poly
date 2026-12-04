import { controls, type Cloud, type PolicyBuilder, type ScopeHandle } from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const STARTUP_PACK_ID = "poly-startup";
export const STARTUP_PACK_VERSION = "0.1.0";
export const STARTUP_FRAMEWORK = "POLY-STARTUP-BASELINE";

export interface StartupBaselineOptions<S extends string> {
  /** Target scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Approved regions. When supplied, adds `startup-restrict-regions`; omitted means no region fence. */
  readonly regions?: readonly string[] | undefined;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
  /** AWS only: also deny `kms:PutKeyPolicy` by non-break-glass principals (default `false`). */
  readonly protectKeyPolicy?: boolean | undefined;
  /**
   * IMDSv2 PUT response hop limit (default `2`, AWS's recommendation so containers/EKS pods on EC2
   * keep working; pass `1` for strict non-container hosts; `null` emits no hop limit).
   */
  readonly maxImdsHopLimit?: number | null | undefined;
  /** Also confine S3 access to the AWS org perimeter with an RCP; needs `awsOrgId` (default `false`). */
  readonly requireOrgPerimeterRcp?: boolean | undefined;
}

/**
 * Opinionated Day-1 cloud security baseline: the 7 (or 8 with `regions`) preventive controls that
 * stop the most common cloud breaches (public buckets, exposed VMs/databases, SSRF credential theft,
 * leaked static keys, log tampering, key destruction) with zero compliance ceremony. Internet
 * gateways stay allowed so ordinary public-facing apps keep working. Needs no `awsOrgId` by default.
 */
export function startupBaseline<S extends string>(options: StartupBaselineOptions<S>): PolicyPack<S> {
  const clouds = normalizeClouds("startupBaseline", options.clouds);
  if (options.regions?.length === 0) {
    throw new Error("startupBaseline: `regions` must name at least one region (omit it to skip the region fence)");
  }
  const maxHopLimit = options.maxImdsHopLimit === undefined ? 2 : options.maxImdsHopLimit;
  const common = {
    owner: options.owner ?? "platform-security",
    pack: STARTUP_PACK_ID,
    tier: "day-1",
    scope: options.scope,
    clouds,
    frameworks: [STARTUP_FRAMEWORK],
  } as const;

  const policies: PolicyBuilder<S>[] = [];
  if (options.regions !== undefined) {
    policies.push(
      packPolicy({
        ...common,
        id: "startup-restrict-regions",
        description: "Restrict resource deployment and API usage to the regions you actually run in",
      })
        .onPartial("allow_with_warning")
        .prevent(controls.restrictRegions({ regions: options.regions })),
    );
  }

  policies.push(
    packPolicy({
      ...common,
      id: "startup-block-public-storage",
      description: "Block public access to object storage buckets and containers (the #1 cloud data leak)",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.blockPublicStorage({
          storageTypes: ["object"],
          requireOrgPerimeterRcp: options.requireOrgPerimeterRcp ?? false,
        }),
      ),

    packPolicy({
      ...common,
      id: "startup-block-public-network",
      description: "Block public IPs on VMs and databases; expose apps through load balancers instead",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database"] })),

    packPolicy({
      ...common,
      id: "startup-require-imdsv2",
      description:
        "Require IMDSv2 token-authenticated instance metadata to stop SSRF credential theft; Azure and GCP metadata servers already require a header and are reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2({ maxHopLimit })),

    packPolicy({
      ...common,
      id: "startup-restrict-static-credentials",
      description: "Block root-user usage, long-lived access keys, and storage shared-key access",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials()),

    packPolicy({
      ...common,
      id: "startup-protect-audit-logging",
      description: "Prevent disabling or tampering with audit trails, activity logs, and log sinks",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "startup-protect-kms-keys",
      description: "Prevent scheduling deletion of, disabling, or bypassing deletion protection on encryption keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys({ protectKeyPolicy: options.protectKeyPolicy ?? false })),

    packPolicy({
      ...common,
      id: "startup-harden-compute-runtime",
      description: "Block default VPCs and public snapshot/disk export, and require Shielded VMs where supported",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.hardenComputeRuntime()),
  );

  return definePack({
    id: STARTUP_PACK_ID,
    name: "Poly Startup — Day-1 cloud security baseline",
    version: STARTUP_PACK_VERSION,
    frameworks: [STARTUP_FRAMEWORK],
    policies,
  });
}
