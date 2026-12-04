import {
  controls,
  type Cloud,
  type PolicyBuilder,
  type ScopeHandle,
  type TagConstraintInput,
} from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES, type FinosCccServiceOptions } from "./finos-ccc.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const NIST_800_53_PACK_ID = "nist-800-53";
export const NIST_800_53_PACK_VERSION = "0.1.0";
export const NIST_800_53_FRAMEWORK = "NIST-SP-800-53-R5";

/** Default inventory tags (CM-8): owner, environment, and FIPS 199 impact level. */
export const NIST_800_53_DEFAULT_REQUIRED_TAGS: Readonly<Record<string, TagConstraintInput>> = Object.freeze({
  owner: Object.freeze({}),
  env: Object.freeze({ allowedValues: Object.freeze(["prod", "staging", "dev"]) }),
  "fips-199-impact": Object.freeze({ allowedValues: Object.freeze(["low", "moderate", "high"]) }),
});

export interface Nist80053BaseOptions<S extends string> {
  /** Authorization-boundary scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Approved regions inside the authorization boundary (required, non-empty). */
  readonly regions: readonly string[];
  /**
   * AWS Organizations IDs allowed by the data perimeter. Optional when `defineOrg({ awsOrgId })`
   * is set (the compiler defaults to it); with neither, AWS fails closed at compile time.
   */
  readonly allowedOrgIds?: readonly string[] | undefined;
  /** GCP Cloud Identity customer IDs (`C0xxxxxxx`); the perimeter targets GCP only when set. */
  readonly allowedDomains?: readonly string[] | undefined;
  /** Mandatory inventory tags (default `owner`, `env`, `fips-199-impact` ∈ {low, moderate, high}). */
  readonly requiredTags?: Readonly<Record<string, TagConstraintInput>> | undefined;
  /** Resource types that must carry `requiredTags` (default EC2 instances, buckets, RDS). */
  readonly taggedResourceTypes?: readonly string[] | undefined;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
  /** Optional IMDSv2 PUT response hop limit (default: no limit). */
  readonly maxImdsHopLimit?: number | null | undefined;
}

/**
 * Options for {@link nist80053Baseline}. Passing `deniedServices` *or* `allowedServices` adds
 * `nist-restrict-services` (AC-6 least privilege).
 */
export type Nist80053Options<S extends string> = Nist80053BaseOptions<S> & FinosCccServiceOptions;

/**
 * NIST SP 800-53 Rev. 5 preventive subset (the FedRAMP Moderate/High controls a cloud control plane
 * can enforce): access enforcement and information flow (AC-3/AC-4/AC-6), audit protection (AU-9),
 * least functionality and inventory (CM-7/CM-8), boundary protection (SC-7), transmission
 * confidentiality (SC-8), and key management / protection at rest (SC-12/SC-28). 12 controls, or
 * 13 with a service list.
 */
export function nist80053Baseline<S extends string>(options: Nist80053Options<S>): PolicyPack<S> {
  if (options.deniedServices !== undefined && options.allowedServices !== undefined) {
    throw new Error("nist80053Baseline: pass deniedServices or allowedServices, not both");
  }
  if (options.regions.length === 0) {
    throw new Error("nist80053Baseline: `regions` must name at least one approved region");
  }
  const clouds = normalizeClouds("nist80053Baseline", options.clouds);
  const common = {
    owner: options.owner ?? "platform-security",
    pack: NIST_800_53_PACK_ID,
    tier: "moderate-high",
    scope: options.scope,
    clouds,
  } as const;
  const perimeterClouds =
    (options.allowedDomains?.length ?? 0) > 0 ? clouds : clouds.filter((c) => c !== "gcp");

  const policies: PolicyBuilder<S>[] = [];

  if (perimeterClouds.length > 0) {
    policies.push(
      packPolicy({
        ...common,
        clouds: perimeterClouds,
        id: "nist-enforce-data-perimeter",
        frameworks: ["NIST-800-53-AC-3", "NIST-800-53-AC-4"],
        description:
          "AC-3/AC-4: only principals from approved organizations/domains may access data, over secure transport",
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
      id: "nist-restrict-static-credentials",
      frameworks: ["NIST-800-53-AC-6"],
      description: "AC-6 least privilege: block root-user usage, long-lived access keys, and storage shared keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials()),
  );

  const services =
    options.deniedServices !== undefined
      ? ({ deniedServices: options.deniedServices } as const)
      : options.allowedServices !== undefined
        ? ({ allowedServices: options.allowedServices } as const)
        : undefined;
  if (services !== undefined) {
    policies.push(
      packPolicy({
        ...common,
        id: "nist-restrict-services",
        frameworks: ["NIST-800-53-AC-6"],
        description:
          services.deniedServices !== undefined
            ? `AC-6 least privilege: deny unapproved cloud services: ${services.deniedServices.join(", ")}`
            : `AC-6 least privilege: allow only approved cloud services: ${services.allowedServices.join(", ")}`,
      })
        .onPartial("allow_with_warning")
        .prevent(controls.restrictServices(services)),
    );
  }

  policies.push(
    packPolicy({
      ...common,
      id: "nist-protect-audit-logging",
      frameworks: ["NIST-800-53-AU-9"],
      description: "AU-9 protection of audit information: prevent disabling or tampering with audit trails and log sinks",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "nist-require-imdsv2",
      frameworks: ["NIST-800-53-CM-7"],
      description:
        "CM-7 least functionality: disable IMDSv1 in favour of token-authenticated IMDSv2; Azure and GCP are reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2({ maxHopLimit: options.maxImdsHopLimit })),

    packPolicy({
      ...common,
      id: "nist-harden-compute-runtime",
      frameworks: ["NIST-800-53-CM-7"],
      description: "CM-7 least functionality: block default VPCs and public snapshot/disk export; require Shielded VMs",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.hardenComputeRuntime()),

    packPolicy({
      ...common,
      id: "nist-require-tags-on-create",
      frameworks: ["NIST-800-53-CM-8"],
      description:
        "CM-8 system component inventory: require owner, environment, and FIPS 199 impact tags at creation; GCP has no preventive create-time tag primitive and is reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(
        controls.requireTagsOnCreate({
          requiredTags: options.requiredTags ?? NIST_800_53_DEFAULT_REQUIRED_TAGS,
          resourceTypes: options.taggedResourceTypes ?? FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES,
        }),
      ),

    packPolicy({
      ...common,
      id: "nist-block-public-network",
      frameworks: ["NIST-800-53-SC-7"],
      description: "SC-7 boundary protection: block public IPs on VMs and databases and new internet gateways",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] })),

    packPolicy({
      ...common,
      id: "nist-block-public-storage",
      frameworks: ["NIST-800-53-SC-7"],
      description: "SC-7 boundary protection: block public access to object storage buckets and containers",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),

    packPolicy({
      ...common,
      id: "nist-restrict-regions",
      frameworks: ["NIST-800-53-SC-7"],
      description: "SC-7 boundary protection: keep resources inside the approved regions of the authorization boundary",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictRegions({ regions: options.regions })),

    packPolicy({
      ...common,
      id: "nist-require-tls-in-transit",
      frameworks: ["NIST-800-53-SC-8"],
      description: "SC-8 transmission confidentiality: require TLS >= 1.2 for object storage and database connections",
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
      id: "nist-require-cmk-encryption",
      frameworks: ["NIST-800-53-SC-12", "NIST-800-53-SC-28"],
      description: "SC-12/SC-28: require customer-managed keys for storage, disks, and databases at rest",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.requireCmkEncryption({ scopes: ["object_storage", "block_storage", "database"] })),

    packPolicy({
      ...common,
      id: "nist-protect-kms-keys",
      frameworks: ["NIST-800-53-SC-12", "NIST-800-53-SC-28"],
      description: "SC-12/SC-28: prevent key destruction, disabling, deletion-protection bypass, and key-policy rewrites",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys({ protectKeyPolicy: true })),
  );

  return definePack({
    id: NIST_800_53_PACK_ID,
    name: "NIST SP 800-53 Rev. 5 — FedRAMP Moderate/High preventive subset",
    version: NIST_800_53_PACK_VERSION,
    frameworks: [NIST_800_53_FRAMEWORK],
    policies,
  });
}
