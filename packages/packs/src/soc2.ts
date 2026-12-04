import {
  controls,
  type Cloud,
  type PolicyBuilder,
  type ScopeHandle,
  type TagConstraintInput,
} from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES } from "./finos-ccc.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const SOC2_PACK_ID = "soc2";
export const SOC2_PACK_VERSION = "0.1.0";
export const SOC2_FRAMEWORK = "AICPA-SOC2";

export const SOC2_DEFAULT_REQUIRED_TAGS: Readonly<Record<string, TagConstraintInput>> = Object.freeze({
  owner: Object.freeze({}),
  env: Object.freeze({ allowedValues: Object.freeze(["prod", "staging", "dev"]) }),
});

export interface Soc2BaselineOptions<S extends string> {
  /** Target scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Approved regions. When supplied, adds `soc2-restrict-regions` (`SOC2-CC6.1-GEO`). */
  readonly regions?: readonly string[] | undefined;
  /** Mandatory tags (default `owner`, `env` ∈ {prod, staging, dev}). */
  readonly requiredTags?: Readonly<Record<string, TagConstraintInput>> | undefined;
  /** Resource types that must carry `requiredTags` (default EC2 instances, buckets, RDS). */
  readonly taggedResourceTypes?: readonly string[] | undefined;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
  /**
   * AWS Organizations IDs for the data perimeter. Supplying this or `allowedDomains` adds
   * `soc2-enforce-data-perimeter`.
   */
  readonly allowedOrgIds?: readonly string[] | undefined;
  /** GCP Cloud Identity customer IDs (`C0xxxxxxx`); the perimeter targets GCP only when set. */
  readonly allowedDomains?: readonly string[] | undefined;
  /** Optional IMDSv2 PUT response hop limit (default: no limit). */
  readonly maxImdsHopLimit?: number | null | undefined;
}

/**
 * AICPA SOC 2 (Type II) preventive baseline for the Trust Services Criteria a cloud control plane
 * can enforce: logical access (CC6.1), boundary protection (CC6.6), data in transit and at rest
 * (CC6.7), monitoring (CC7.2), and change management / asset inventory (CC8.1). 10 controls,
 * plus region and data-perimeter controls when `regions` / `allowedOrgIds` / `allowedDomains` are
 * supplied. Internet gateways stay allowed so customer-facing SaaS keeps working.
 */
export function soc2Baseline<S extends string>(options: Soc2BaselineOptions<S>): PolicyPack<S> {
  const clouds = normalizeClouds("soc2Baseline", options.clouds);
  if (options.regions?.length === 0) {
    throw new Error("soc2Baseline: `regions` must name at least one region (omit it to skip the region fence)");
  }
  const owner = options.owner ?? "platform-security";
  const common = { owner, pack: SOC2_PACK_ID, tier: "type-ii", scope: options.scope, clouds } as const;
  const hasDomains = (options.allowedDomains?.length ?? 0) > 0;
  const hasPerimeter = hasDomains || (options.allowedOrgIds?.length ?? 0) > 0;
  const perimeterClouds = hasDomains ? clouds : clouds.filter((c) => c !== "gcp");

  const policies: PolicyBuilder<S>[] = [
    packPolicy({
      ...common,
      id: "soc2-restrict-static-credentials",
      frameworks: ["SOC2-CC6.1"],
      description: "CC6.1 logical access: block root-user usage, long-lived access keys, and storage shared keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials()),

    packPolicy({
      ...common,
      id: "soc2-require-imdsv2",
      frameworks: ["SOC2-CC6.1"],
      description:
        "CC6.1 logical access: require IMDSv2 so workload credentials cannot be stolen via SSRF; Azure and GCP are reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2({ maxHopLimit: options.maxImdsHopLimit })),
  ];

  if (options.regions !== undefined) {
    policies.push(
      packPolicy({
        ...common,
        id: "soc2-restrict-regions",
        frameworks: ["SOC2-CC6.1-GEO"],
        description: "CC6.1 logical access: restrict resource deployment to approved regions (data residency)",
      })
        .onPartial("allow_with_warning")
        .prevent(controls.restrictRegions({ regions: options.regions })),
    );
  }

  policies.push(
    packPolicy({
      ...common,
      id: "soc2-block-public-storage",
      frameworks: ["SOC2-CC6.6"],
      description: "CC6.6 boundary protection: block public access to object storage buckets and containers",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),

    packPolicy({
      ...common,
      id: "soc2-block-public-network",
      frameworks: ["SOC2-CC6.6"],
      description: "CC6.6 boundary protection: block public IPs on VMs and databases",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database"] })),

    packPolicy({
      ...common,
      id: "soc2-harden-compute-runtime",
      frameworks: ["SOC2-CC6.6"],
      description: "CC6.6 boundary protection: block default VPCs and public snapshot/disk export; require Shielded VMs",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.hardenComputeRuntime()),
  );

  if (hasPerimeter && perimeterClouds.length > 0) {
    policies.push(
      packPolicy({
        ...common,
        clouds: perimeterClouds,
        id: "soc2-enforce-data-perimeter",
        frameworks: ["SOC2-CC6.6"],
        description:
          "CC6.6 boundary protection: only principals from approved organizations/domains may access data, over secure transport",
      })
        .onPartial("allow_with_warning")
        .prevent(
          controls.enforceDataPerimeter({
            allowedOrgIds: options.allowedOrgIds,
            allowedDomains: options.allowedDomains,
            requireSecureTransport: true,
          }),
        ),
    );
  }

  policies.push(
    packPolicy({
      ...common,
      id: "soc2-require-tls-in-transit",
      frameworks: ["SOC2-CC6.7"],
      description: "CC6.7 data in transit: require TLS >= 1.2 for object storage and database connections",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireTlsInTransit({
          services: ["object_storage", "database"],
          minTlsVersion: "1.2",
          enforceRcp: true,
        }),
      ),

    packPolicy({
      ...common,
      id: "soc2-require-cmk-encryption",
      frameworks: ["SOC2-CC6.7"],
      description: "CC6.7 data at rest: require customer-managed encryption keys for object storage and databases",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.requireCmkEncryption({ scopes: ["object_storage", "database"] })),

    packPolicy({
      ...common,
      id: "soc2-protect-kms-keys",
      frameworks: ["SOC2-CC6.7"],
      description: "CC6.7 data at rest: prevent deleting, disabling, or bypassing deletion protection on encryption keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys()),

    packPolicy({
      ...common,
      id: "soc2-protect-audit-logging",
      frameworks: ["SOC2-CC7.2"],
      description: "CC7.2 monitoring: prevent disabling or tampering with audit trails, activity logs, and log sinks",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "soc2-require-tags-on-create",
      frameworks: ["SOC2-CC8.1"],
      description:
        "CC8.1 change management: require ownership and environment tags at resource creation; GCP has no preventive create-time tag primitive and is reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(
        controls.requireTagsOnCreate({
          requiredTags: options.requiredTags ?? SOC2_DEFAULT_REQUIRED_TAGS,
          resourceTypes: options.taggedResourceTypes ?? FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES,
        }),
      ),
  );

  return definePack({
    id: SOC2_PACK_ID,
    name: "AICPA SOC 2 Type II — Trust Services Criteria preventive baseline",
    version: SOC2_PACK_VERSION,
    frameworks: [SOC2_FRAMEWORK],
    policies,
  });
}
