import { controls, type Cloud, type MinTlsVersion, type PolicyBuilder, type ScopeHandle } from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const CIS_FOUNDATIONS_PACK_ID = "cis-foundations";
export const CIS_FOUNDATIONS_PACK_VERSION = "0.1.0";

/** CIS Foundations Benchmark versions each cloud's controls map to. */
export const CIS_BENCHMARKS: Readonly<Record<Cloud, string>> = Object.freeze({
  aws: "CIS-AWS-3.0",
  azure: "CIS-Azure-2.1",
  gcp: "CIS-GCP-3.0",
});

export interface CisFoundationsOptions<S extends string> {
  /** Target scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Minimum TLS version in transit (default `"1.2"`). */
  readonly minTlsVersion?: MinTlsVersion | undefined;
  /** Optional KMS key ARN pattern for `cis-require-cmk-encryption`. */
  readonly kmsKeyPattern?: string | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
}

/**
 * Focused 6-control preventive slice of the CIS Foundations Benchmarks (AWS 3.0, Azure 2.1,
 * GCP 3.0): the benchmark recommendations that can be *prevented* org-wide rather than only
 * detected. Needs no `awsOrgId` (no org-perimeter RCP), so it drops into any org graph.
 */
export function cisFoundationsBaseline<S extends string>(
  options: CisFoundationsOptions<S>,
): PolicyPack<S> {
  const clouds = normalizeClouds("cisFoundationsBaseline", options.clouds);
  const frameworks = clouds.map((cloud) => CIS_BENCHMARKS[cloud]);
  const minTls = options.minTlsVersion ?? "1.2";
  const common = {
    owner: options.owner ?? "platform-security",
    pack: CIS_FOUNDATIONS_PACK_ID,
    tier: "level-1",
    scope: options.scope,
    clouds,
    frameworks,
  } as const;

  const policies: PolicyBuilder<S>[] = [
    packPolicy({
      ...common,
      id: "cis-restrict-static-credentials",
      description:
        "CIS IAM: eliminate root-user usage, user access keys, and storage shared-key authorization",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials({})),

    packPolicy({
      ...common,
      id: "cis-protect-audit-logging",
      description: "CIS Logging: keep audit trails, activity logs, and log sinks enabled and untampered",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "cis-block-public-storage",
      description: "CIS Storage: block public access to object storage buckets and containers",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),

    packPolicy({
      ...common,
      id: "cis-require-tls-in-transit",
      description: `CIS Storage/Database: require TLS >= ${minTls} for object storage and database connections`,
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireTlsInTransit({
          services: ["object_storage", "database"],
          minTlsVersion: minTls,
          // Preventive org-wide form of "S3 bucket policies deny HTTP requests".
          enforceRcp: true,
        }),
      ),

    packPolicy({
      ...common,
      id: "cis-block-public-network",
      description: "CIS Networking: block public IPs on VMs and databases and new internet gateways",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] })),

    packPolicy({
      ...common,
      id: "cis-require-cmk-encryption",
      description: "CIS Storage/Database: require customer-managed keys for storage, disks, and databases",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireCmkEncryption({
          scopes: ["object_storage", "block_storage", "database"],
          kmsKeyPattern: options.kmsKeyPattern,
        }),
      ),
  ];

  return definePack({
    id: CIS_FOUNDATIONS_PACK_ID,
    name: "CIS Foundations Benchmarks — preventive baseline",
    version: CIS_FOUNDATIONS_PACK_VERSION,
    frameworks,
    policies,
  });
}
