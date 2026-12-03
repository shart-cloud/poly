import {
  controls,
  type Cloud,
  type MinTlsVersion,
  type PolicyBuilder,
  type ScopeHandle,
  type TagConstraintInput,
} from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const FINOS_CCC_PACK_ID = "finos-ccc";
export const FINOS_CCC_PACK_VERSION = "0.1.0";

/** Deny-list XOR allow-list of services (never both) — mirrors `controls.restrictServices`. */
export type FinosCccServiceOptions =
  | { readonly deniedServices?: undefined; readonly allowedServices?: undefined }
  | { readonly deniedServices: readonly string[]; readonly allowedServices?: undefined }
  | { readonly allowedServices: readonly string[]; readonly deniedServices?: undefined };

export interface FinosCccBaseOptions<S extends string> {
  /** Target scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Approved regions (default `["us-east-1", "us-west-2", "eu-west-1"]`). */
  readonly regions?: readonly string[] | undefined;
  /**
   * AWS Organizations IDs allowed by the data perimeter. Optional when `defineOrg({ awsOrgId })`
   * is set (the compiler defaults to it); with neither, AWS fails closed at compile time.
   */
  readonly allowedOrgIds?: readonly string[] | undefined;
  /**
   * GCP Cloud Identity customer IDs (`C0xxxxxxx`) allowed by the data perimeter
   * (`iam.allowedPolicyMemberDomains`). When omitted, `ccc-enforce-data-perimeter` does **not**
   * target GCP (there is nothing honest to enforce); every other control still does.
   */
  readonly allowedDomains?: readonly string[] | undefined;
  /** Mandatory tags (default `Environment` ∈ {prod, staging, dev}, `Owner`, `CostCenter`). */
  readonly requiredTags?: Readonly<Record<string, TagConstraintInput>> | undefined;
  /** Resource types that must carry `requiredTags` (default EC2 instances, buckets, RDS). */
  readonly taggedResourceTypes?: readonly string[] | undefined;
  /** Optional KMS key ARN pattern for `ccc-require-cmk-encryption`. */
  readonly kmsKeyPattern?: string | undefined;
  /** Minimum TLS version in transit (default `"1.2"`). */
  readonly minTlsVersion?: MinTlsVersion | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
}

/**
 * Options for {@link finosCccBaseline}. Passing `deniedServices` *or* `allowedServices` adds
 * `ccc-restrict-services`, completing all 10 controls.
 */
export type FinosCccOptions<S extends string> = FinosCccBaseOptions<S> & FinosCccServiceOptions;

export const FINOS_CCC_DEFAULT_REGIONS: readonly string[] = Object.freeze([
  "us-east-1",
  "us-west-2",
  "eu-west-1",
]);

export const FINOS_CCC_DEFAULT_REQUIRED_TAGS: Readonly<Record<string, TagConstraintInput>> =
  Object.freeze({
    Environment: Object.freeze({ allowedValues: Object.freeze(["prod", "staging", "dev"]) }),
    Owner: Object.freeze({}),
    CostCenter: Object.freeze({}),
  });

export const FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES: readonly string[] = Object.freeze([
  "ec2_instance",
  "storage_bucket",
  "rds_instance",
]);

/**
 * FINOS Common Cloud Controls preventive baseline: 9 controls, or all 10 when a service
 * deny/allow list is supplied. Every policy is honest about partial coverage
 * (`onPartial: "allow_with_warning"`) and `ccc-require-tags-on-create` skips GCP, which has no
 * preventive create-time tag primitive (`onUnsupported: "skip"` → reported as `Skipped`).
 */
export function finosCccBaseline<S extends string>(options: FinosCccOptions<S>): PolicyPack<S> {
  if (options.deniedServices !== undefined && options.allowedServices !== undefined) {
    throw new Error("finosCccBaseline: pass deniedServices or allowedServices, not both");
  }
  const clouds = normalizeClouds("finosCccBaseline", options.clouds);
  const owner = options.owner ?? "platform-security";
  const common = { owner, pack: FINOS_CCC_PACK_ID, scope: options.scope, clouds } as const;
  const perimeterClouds =
    options.allowedDomains !== undefined && options.allowedDomains.length > 0
      ? clouds
      : clouds.filter((c) => c !== "gcp");

  const policies: PolicyBuilder<S>[] = [
    packPolicy({
      ...common,
      id: "ccc-restrict-regions",
      tier: "foundational",
      frameworks: ["FINOS-CCC-GEO-01"],
      description: "Restrict resource deployment and API usage to approved regions (data residency)",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictRegions({ regions: options.regions ?? FINOS_CCC_DEFAULT_REGIONS })),

    packPolicy({
      ...common,
      id: "ccc-block-public-storage",
      tier: "foundational",
      frameworks: ["FINOS-CCC-OBJ-01"],
      description:
        "Block public access to object storage and confine S3 access to the organization perimeter (RCP)",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"], requireOrgPerimeterRcp: true })),

    packPolicy({
      ...common,
      id: "ccc-require-tags-on-create",
      tier: "foundational",
      frameworks: ["FINOS-CCC-GOV-01"],
      description:
        "Require ownership and cost-allocation tags at resource creation; GCP has no preventive create-time tag primitive and is reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(
        controls.requireTagsOnCreate({
          requiredTags: options.requiredTags ?? FINOS_CCC_DEFAULT_REQUIRED_TAGS,
          resourceTypes: options.taggedResourceTypes ?? FINOS_CCC_DEFAULT_TAGGED_RESOURCE_TYPES,
        }),
      ),

    packPolicy({
      ...common,
      id: "ccc-require-cmk-encryption",
      tier: "foundational",
      frameworks: ["FINOS-CCC-ENC-01"],
      description: "Require customer-managed encryption keys for object storage and databases at rest",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireCmkEncryption({
          scopes: ["object_storage", "database"],
          kmsKeyPattern: options.kmsKeyPattern,
        }),
      ),

    packPolicy({
      ...common,
      id: "ccc-protect-audit-logging",
      tier: "foundational",
      frameworks: ["FINOS-CCC-LOG-01"],
      description: "Prevent disabling or tampering with organization audit trails and log sinks",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "ccc-require-tls-in-transit",
      tier: "foundational",
      frameworks: ["FINOS-CCC-NET-01"],
      description: `Require TLS >= ${options.minTlsVersion ?? "1.2"} in transit for object storage and databases`,
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireTlsInTransit({
          services: ["object_storage", "database"],
          minTlsVersion: options.minTlsVersion ?? "1.2",
          enforceRcp: true,
        }),
      ),

    packPolicy({
      ...common,
      id: "ccc-block-public-network",
      tier: "foundational",
      frameworks: ["FINOS-CCC-NET-02"],
      description: "Block public IPs on VMs and databases and the creation of internet gateways",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] })),

    packPolicy({
      ...common,
      id: "ccc-restrict-static-credentials",
      tier: "foundational",
      frameworks: ["FINOS-CCC-IAM-01"],
      description: "Block root-user usage, long-lived access keys, and storage shared-key access",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.restrictStaticCredentials({
          blockRootUsage: true,
          blockLongLivedKeys: true,
          blockStorageSharedKeys: true,
        }),
      ),

    packPolicy({
      ...common,
      clouds: perimeterClouds,
      id: "ccc-enforce-data-perimeter",
      tier: "extended",
      frameworks: ["FINOS-CCC-PER-01"],
      description:
        "Only principals from approved organizations/domains may access data, over secure transport only",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.enforceDataPerimeter({
          allowedOrgIds: options.allowedOrgIds,
          allowedDomains: options.allowedDomains,
          requireSecureTransport: true,
        }),
      ),
  ];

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
        id: "ccc-restrict-services",
        tier: "extended",
        frameworks: ["FINOS-CCC-SRV-01"],
        description:
          services.deniedServices !== undefined
            ? `Deny unapproved cloud services: ${services.deniedServices.join(", ")}`
            : `Allow only approved cloud services: ${services.allowedServices.join(", ")}`,
      })
        .onPartial("allow_with_warning")
        .prevent(controls.restrictServices(services)),
    );
  }

  return definePack({
    id: FINOS_CCC_PACK_ID,
    name: "FINOS Common Cloud Controls — preventive baseline",
    version: FINOS_CCC_PACK_VERSION,
    frameworks: ["FINOS-CCC"],
    policies,
  });
}
