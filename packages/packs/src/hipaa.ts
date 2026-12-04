import { controls, type Cloud, type PolicyBuilder, type ScopeHandle } from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const HIPAA_PACK_ID = "hipaa";
export const HIPAA_PACK_VERSION = "0.1.0";
export const HIPAA_FRAMEWORK = "HIPAA-SECURITY-RULE";

/** US regions used when `regions` is omitted (ePHI residency default). */
export const HIPAA_DEFAULT_REGIONS: readonly string[] = Object.freeze(["us-east-1", "us-west-2"]);

export interface HipaaBaselineOptions<S extends string> {
  /** ePHI scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Approved ePHI regions (default `["us-east-1", "us-west-2"]`). */
  readonly regions?: readonly string[] | undefined;
  /**
   * AWS Organizations IDs allowed by the data perimeter. Optional when `defineOrg({ awsOrgId })`
   * is set (the compiler defaults to it); with neither, AWS fails closed at compile time.
   */
  readonly allowedOrgIds?: readonly string[] | undefined;
  /** GCP Cloud Identity customer IDs (`C0xxxxxxx`); the perimeter targets GCP only when set. */
  readonly allowedDomains?: readonly string[] | undefined;
  /** Target clouds (default `["aws", "azure", "gcp"]`). */
  readonly clouds?: readonly Cloud[] | undefined;
  /** Accountable owner recorded on every policy (default `"platform-security"`). */
  readonly owner?: string | undefined;
}

/**
 * HIPAA Security Rule preventive baseline for electronic protected health information (ePHI):
 * risk management via data residency (45 CFR 164.308(a)(1)), access control (164.312(a)(1)),
 * encryption at rest (164.312(a)(2)(iv)), audit controls (164.312(b)), and transmission security
 * (164.312(e)(1)). 10 controls.
 */
export function hipaaBaseline<S extends string>(options: HipaaBaselineOptions<S>): PolicyPack<S> {
  const clouds = normalizeClouds("hipaaBaseline", options.clouds);
  const regions = options.regions ?? HIPAA_DEFAULT_REGIONS;
  if (regions.length === 0) {
    throw new Error("hipaaBaseline: `regions` must name at least one approved ePHI region");
  }
  const common = {
    owner: options.owner ?? "platform-security",
    pack: HIPAA_PACK_ID,
    tier: "security-rule",
    scope: options.scope,
    clouds,
  } as const;
  const perimeterClouds =
    (options.allowedDomains?.length ?? 0) > 0 ? clouds : clouds.filter((c) => c !== "gcp");

  const policies: PolicyBuilder<S>[] = [
    packPolicy({
      ...common,
      id: "hipaa-restrict-regions",
      frameworks: ["HIPAA-164.308(a)(1)"],
      description: "164.308(a)(1) risk management: keep ePHI workloads in approved regions",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictRegions({ regions })),

    packPolicy({
      ...common,
      id: "hipaa-block-public-storage",
      frameworks: ["HIPAA-164.312(a)(1)"],
      description: "164.312(a)(1) access control: block public access to object storage holding ePHI",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),

    packPolicy({
      ...common,
      id: "hipaa-block-public-network",
      frameworks: ["HIPAA-164.312(a)(1)"],
      description: "164.312(a)(1) access control: block public IPs on VMs and databases and new internet gateways",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] })),

    packPolicy({
      ...common,
      id: "hipaa-restrict-static-credentials",
      frameworks: ["HIPAA-164.312(a)(1)"],
      description: "164.312(a)(1) access control: block root-user usage, long-lived access keys, and storage shared keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials()),

    packPolicy({
      ...common,
      id: "hipaa-require-imdsv2",
      frameworks: ["HIPAA-164.312(a)(1)"],
      description:
        "164.312(a)(1) access control: require IMDSv2 so workload credentials cannot be stolen via SSRF; Azure and GCP are reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2()),
  ];

  if (perimeterClouds.length > 0) {
    policies.push(
      packPolicy({
        ...common,
        clouds: perimeterClouds,
        id: "hipaa-enforce-data-perimeter",
        frameworks: ["HIPAA-164.312(a)(1)"],
        description:
          "164.312(a)(1) access control: only principals from approved organizations/domains may access ePHI, over secure transport",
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
      id: "hipaa-require-cmk-encryption",
      frameworks: ["HIPAA-164.312(a)(2)(iv)"],
      description: "164.312(a)(2)(iv) encryption: require customer-managed keys for ePHI in storage, disks, and databases",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.requireCmkEncryption({ scopes: ["object_storage", "block_storage", "database"] })),

    packPolicy({
      ...common,
      id: "hipaa-protect-kms-keys",
      frameworks: ["HIPAA-164.312(a)(2)(iv)"],
      description: "164.312(a)(2)(iv) encryption: prevent deleting, disabling, or bypassing deletion protection on keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys()),

    packPolicy({
      ...common,
      id: "hipaa-protect-audit-logging",
      frameworks: ["HIPAA-164.312(b)"],
      description: "164.312(b) audit controls: keep audit trails, activity logs, and log sinks enabled and untampered",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),

    packPolicy({
      ...common,
      id: "hipaa-require-tls-in-transit",
      frameworks: ["HIPAA-164.312(e)(1)"],
      description: "164.312(e)(1) transmission security: require TLS >= 1.2 for object storage and database connections",
    })
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireTlsInTransit({
          services: ["object_storage", "database"],
          minTlsVersion: "1.2",
          enforceRcp: true,
        }),
      ),
  );

  return definePack({
    id: HIPAA_PACK_ID,
    name: "HIPAA Security Rule — ePHI preventive baseline",
    version: HIPAA_PACK_VERSION,
    frameworks: [HIPAA_FRAMEWORK],
    policies,
  });
}
