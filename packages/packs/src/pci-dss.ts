import { controls, type Cloud, type PolicyBuilder, type ScopeHandle } from "@poly/dsl";

import { definePack, type PolicyPack } from "./compose.ts";
import type { FinosCccServiceOptions } from "./finos-ccc.ts";
import { normalizeClouds, packPolicy } from "./shared.ts";

export const PCI_DSS_PACK_ID = "pci-dss";
export const PCI_DSS_PACK_VERSION = "0.1.0";
export const PCI_DSS_FRAMEWORK = "PCI-DSS-4.0";

export interface PciDssBaseOptions<S extends string> {
  /** Cardholder Data Environment scope (`org.scopes.<name>`); raw strings are rejected at compile time. */
  readonly scope: ScopeHandle<S>;
  /** Approved CDE regions (required, non-empty). */
  readonly regions: readonly string[];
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
  /**
   * IMDSv2 PUT response hop limit (default `2`, AWS's recommendation so containers/EKS pods on EC2
   * keep working; pass `1` for strict non-container hosts; `null` emits no hop limit).
   */
  readonly maxImdsHopLimit?: number | null | undefined;
}

/**
 * Options for {@link pciDssBaseline}. Passing `deniedServices` *or* `allowedServices` adds
 * `pci-restrict-services` (Req. 2.2 — only necessary services enabled).
 */
export type PciDssOptions<S extends string> = PciDssBaseOptions<S> & FinosCccServiceOptions;

/**
 * PCI DSS v4.0 preventive baseline for a Cardholder Data Environment: strict network segmentation
 * (Req. 1.3/1.4, including no new internet gateways), secure configuration (2.2), key management
 * (3.5/3.6), strong cryptography in transit (4.2), least-privilege access and authentication
 * (7.2/8.3), and tamper-proof audit trails (10.2/10.3). 11 controls, or 12 with a service list.
 */
export function pciDssBaseline<S extends string>(options: PciDssOptions<S>): PolicyPack<S> {
  if (options.deniedServices !== undefined && options.allowedServices !== undefined) {
    throw new Error("pciDssBaseline: pass deniedServices or allowedServices, not both");
  }
  if (options.regions.length === 0) {
    throw new Error("pciDssBaseline: `regions` must name at least one approved CDE region");
  }
  const clouds = normalizeClouds("pciDssBaseline", options.clouds);
  const maxHopLimit = options.maxImdsHopLimit === undefined ? 2 : options.maxImdsHopLimit;
  const common = {
    owner: options.owner ?? "platform-security",
    pack: PCI_DSS_PACK_ID,
    tier: "cde",
    scope: options.scope,
    clouds,
  } as const;
  const perimeterClouds =
    (options.allowedDomains?.length ?? 0) > 0 ? clouds : clouds.filter((c) => c !== "gcp");

  const policies: PolicyBuilder<S>[] = [
    packPolicy({
      ...common,
      id: "pci-block-public-network",
      frameworks: ["PCI-DSS-1.3", "PCI-DSS-1.4"],
      description:
        "Req. 1.3/1.4: block public IPs on VMs and databases and new internet gateways inside the CDE",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] })),

    packPolicy({
      ...common,
      id: "pci-block-public-storage",
      frameworks: ["PCI-DSS-1.3", "PCI-DSS-1.4"],
      description: "Req. 1.3/1.4: block public access to object storage holding cardholder data",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] })),

    packPolicy({
      ...common,
      id: "pci-harden-compute-runtime",
      frameworks: ["PCI-DSS-1.3", "PCI-DSS-1.4"],
      description: "Req. 1.3/1.4: block default VPCs and public snapshot/disk export; require Shielded VMs",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.hardenComputeRuntime()),

    packPolicy({
      ...common,
      id: "pci-restrict-regions",
      frameworks: ["PCI-DSS-2.2"],
      description: "Req. 2.2: confine the CDE to approved regions",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictRegions({ regions: options.regions })),

    packPolicy({
      ...common,
      id: "pci-require-imdsv2",
      frameworks: ["PCI-DSS-2.2"],
      description:
        "Req. 2.2: require IMDSv2 token-authenticated instance metadata; Azure and GCP are reported as Skipped",
    })
      .onPartial("allow_with_warning")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2({ maxHopLimit })),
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
        id: "pci-restrict-services",
        frameworks: ["PCI-DSS-2.2"],
        description:
          services.deniedServices !== undefined
            ? `Req. 2.2: deny unnecessary cloud services in the CDE: ${services.deniedServices.join(", ")}`
            : `Req. 2.2: allow only necessary cloud services in the CDE: ${services.allowedServices.join(", ")}`,
      })
        .onPartial("allow_with_warning")
        .prevent(controls.restrictServices(services)),
    );
  }

  policies.push(
    packPolicy({
      ...common,
      id: "pci-require-cmk-encryption",
      frameworks: ["PCI-DSS-3.5", "PCI-DSS-3.6"],
      description: "Req. 3.5/3.6: require customer-managed keys for stored account data (storage, disks, databases)",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.requireCmkEncryption({ scopes: ["object_storage", "block_storage", "database"] })),

    packPolicy({
      ...common,
      id: "pci-protect-kms-keys",
      frameworks: ["PCI-DSS-3.5", "PCI-DSS-3.6"],
      description:
        "Req. 3.5/3.6: prevent key destruction, disabling, deletion-protection bypass, and key-policy rewrites",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys({ protectKeyPolicy: true })),

    packPolicy({
      ...common,
      id: "pci-require-tls-in-transit",
      frameworks: ["PCI-DSS-4.2"],
      description: "Req. 4.2: require strong cryptography (TLS >= 1.2) for object storage and database connections",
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
      id: "pci-restrict-static-credentials",
      frameworks: ["PCI-DSS-7.2", "PCI-DSS-8.3"],
      description: "Req. 7.2/8.3: block root-user usage, long-lived access keys, and storage shared keys",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.restrictStaticCredentials()),
  );

  if (perimeterClouds.length > 0) {
    policies.push(
      packPolicy({
        ...common,
        clouds: perimeterClouds,
        id: "pci-enforce-data-perimeter",
        frameworks: ["PCI-DSS-7.2", "PCI-DSS-8.3"],
        description:
          "Req. 7.2/8.3: only principals from approved organizations/domains may access cardholder data, over secure transport",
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
      id: "pci-protect-audit-logging",
      frameworks: ["PCI-DSS-10.2", "PCI-DSS-10.3"],
      description: "Req. 10.2/10.3: keep audit trails, activity logs, and log sinks enabled and tamper-proof",
    })
      .onPartial("allow_with_warning")
      .prevent(controls.protectAuditLogging({ targets: ["cloud_trail", "activity_log", "audit_log_sink"] })),
  );

  return definePack({
    id: PCI_DSS_PACK_ID,
    name: "PCI DSS v4.0 — Cardholder Data Environment preventive baseline",
    version: PCI_DSS_PACK_VERSION,
    frameworks: [PCI_DSS_FRAMEWORK],
    policies,
  });
}
