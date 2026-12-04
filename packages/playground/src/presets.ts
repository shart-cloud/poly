/**
 * Editable TypeScript DSL presets. Presets 01–05 reproduce the Golden 5 fixtures under
 * `tests/golden/*` (verified semantically by `dsl-runner.test.ts`) and pair each with its
 * conformance suite under `conformance/`. Preset 06 is intentionally broken so the compiler's
 * fail-closed diagnostics are visible (and fixable) live. Presets 07–11 cover the five v0.2
 * controls (each paired with its conformance suite), and preset 12 composes all ten controls
 * from the `@poly/packs` FINOS CCC baseline (mirroring `tests/v02-controls/spec-finos-ccc-baseline.json`).
 * Preset 13 showcases v0.4: Azure subscription targets, `breakGlass.protectAwsRoleCreation`,
 * type-scoped `requireTagsOnCreate`, and `W_WAIVER_NOT_ENFORCEABLE` for principal-only waivers.
 */

/** Every conformance suite the playground loads (one per control, `conformance/*.json`). */
export const CONFORMANCE_SUITES = Object.freeze([
  "restrict_regions.json",
  "block_public_storage.json",
  "require_tags_on_create.json",
  "require_cmk_encryption.json",
  "protect_audit_logging.json",
  "require_tls_in_transit.json",
  "block_public_network.json",
  "restrict_static_credentials.json",
  "restrict_services.json",
  "enforce_data_perimeter.json",
  "protect_kms_keys.json",
  "require_imdsv2.json",
  "harden_compute_runtime.json",
] as const);

export interface Preset {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  /** Display file name used for errors and `sourceSpan.file`. */
  readonly fileName: string;
  /** Conformance suite file name under `conformance/` (null when the preset is not meant to compile). */
  readonly conformance: string | null;
  /** Golden fixture this preset mirrors (relative to repo root), when there is one. */
  readonly golden: string | null;
  readonly source: string;
}

/** Shared org graph (AWS root/OUs, Azure management groups, GCP org/folders) used by every preset. */
function orgBlock(options: {
  readonly sandbox: boolean;
  readonly prod?: boolean;
  /** Needed for the S3 org-perimeter RCP and scope (OU) waivers (`aws:PrincipalOrgPaths`). */
  readonly awsOrgId?: boolean;
}): string {
  const prod = options.prod ?? true;
  const lines = [
    "const org = defineOrg({",
    ...(options.awsOrgId ?? true ? ['  awsOrgId: "o-org1234567",'] : []),
    "  breakGlass: {",
    '    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],',
    '    azurePrincipalIds: ["11111111-2222-3333-4444-555555555555"],',
    '    gcpPrincipals: ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"],',
    "  },",
    "  scopes: {",
    "    root: {",
    '      aws: [{ kind: "root", id: "r-ab12" }],',
    '      azure: [{ kind: "management_group", id: "mg-root" }],',
    '      gcp: [{ kind: "organization", id: "organizations/123456789" }],',
    "    },",
  ];
  if (prod) {
    lines.push(
      "    prod: {",
      '      parent: "root",',
      '      aws: [{ kind: "ou", id: "ou-ab12-prod0001" }],',
      '      azure: [{ kind: "management_group", id: "mg-prod" }],',
      '      gcp: [{ kind: "folder", id: "folders/987654321" }],',
      "    },",
    );
  }
  if (options.sandbox) {
    lines.push(
      "    sandbox: {",
      '      parent: "root",',
      '      aws: [{ kind: "ou", id: "ou-ab12-sand0002" }],',
      '      azure: [{ kind: "management_group", id: "mg-sandbox" }],',
      '      gcp: [{ kind: "folder", id: "folders/111222333" }],',
      "    },",
    );
  }
  lines.push("  },", "});");
  return lines.join("\n");
}

const RESTRICT_REGIONS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// Golden 01 — one portable intent, lowered to an AWS SCP (aws:RequestedRegion), an Azure
// built-in "Allowed locations" assignment, and GCP gcp.resourceLocations org policies.
export default definePolicySet({
  org,
  policies: [
    policy("restrict-regions-global")
      .description("Restrict organization root deployments to approved US and EU regions")
      .metadata({
        frameworks: ["FINOS-CCC-GEO-01", "ISO-27001-A.5.31"],
        owner: "cloud-sec@example.com",
        tags: { tier: "baseline" },
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "us-west-2", "eu-west-1"] }))
      // Toggle the top-bar clock to "After Waiver" to watch sandbox vectors flip to DENY.
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-regions",
        owner: "platform-sec@example.com",
        reason: "Sandbox APAC region testing window",
        until: "2027-06-01T00:00:00Z",
      }),

    policy("restrict-regions-prod-us-eu")
      .description("Restrict production scope to approved US and EU regions")
      .metadata({ frameworks: ["FINOS-CCC-GEO-01"], owner: "cloud-sec@example.com", tags: { tier: "prod" } })
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "us-west-2", "eu-west-1"] })),

    // GCP-only data-residency overlay: the compiler intersects both allowlists on the prod
    // folder (us-east-1 ∩ eu-west-1). Make the intersection empty to see E_GCP_CONSTRAINT_CONFLICT.
    policy("restrict-regions-prod-data-residency")
      .description(
        "Overlay data residency allowlist on GCP prod folder to demonstrate deterministic GCP region intersection",
      )
      .metadata({ frameworks: ["GDPR-ART-44"], owner: "privacy-eng@example.com", tags: { tier: "prod" } })
      .in(org.scopes.prod)
      .clouds("gcp")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "eu-west-1", "ap-southeast-1"] })),
  ],
});
`;

const BLOCK_PUBLIC_STORAGE = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// Golden 02 — AWS SCP (S3 Block Public Access + public canned ACLs) plus an org-perimeter RCP,
// an Azure built-in Deny assignment, and the GCP managed storage.publicAccessPrevention constraint.
export default definePolicySet({
  org,
  policies: [
    policy("block-public-storage")
      .description("Prevent public object storage access and enforce S3 organization perimeter RCP")
      .metadata({
        frameworks: ["FINOS-CCC-OBJ-01", "CIS-AWS-2.1.5", "CIS-AZURE-3.7", "CIS-GCP-5.1"],
        owner: "storage-sec@example.com",
        tags: { domain: "data-protection" },
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"], requireOrgPerimeterRcp: true }))
      // Waivers become DateGreaterThan SCP statements, Azure exemptions, and GCP CEL conditions.
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-demo",
        owner: "platform-sec@example.com",
        reason: "Public static demo assets in isolated sandbox scope",
        until: "2027-06-01T00:00:00Z",
      }),
  ],
});
`;

const REQUIRE_TAGS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: false, awsOrgId: false })}

// Golden 03 — AWS SCP on aws:RequestTag (partial fidelity), Azure Initiative of built-in
// "Require a tag" definitions, and GCP: no preventive create-time tag primitive exists.
export default definePolicySet({
  org,
  policies: [
    policy("require-tags-on-create")
      .description("Require mandatory owner and env tags at resource creation time; skip GCP where unsupported")
      .metadata({
        frameworks: ["FINOS-CCC-GOV-03"],
        owner: "finops-platform@example.com",
        tags: { domain: "governance" },
      })
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      // Fail-closed by default: flip "skip" to "error" and GCP becomes E_UNSUPPORTED_CONTROL —
      // the compiler refuses to emit a bundle rather than silently dropping the control.
      .onUnsupported("skip")
      .prevent(
        controls.requireTagsOnCreate({
          requiredTags: { env: { allowedValues: ["prod"] }, owner: {} },
          resourceTypes: ["ec2_instance", "storage_bucket"],
        }),
      )
      .exempt(
        { principal: "arn:aws:iam::222233334444:role/SandboxDev" },
        {
          id: "wv-sandboxdev-tags",
          owner: "finops-platform@example.com",
          reason: "Legacy SandboxDev role migration window for mandatory create tags",
          until: "2027-06-01T00:00:00Z",
        },
      ),
  ],
});
`;

const REQUIRE_CMK = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: false, awsOrgId: false })}

// Golden 04 — AWS SCP on s3/ec2 KMS condition keys, an Azure *custom* Deny definition (the
// built-in is Audit-only, and Poly never downgrades enforce -> audit), and a GCP
// Custom Org Policy constraint written in CEL.
export default definePolicySet({
  org,
  policies: [
    policy("require-cmk-encryption")
      .description("Require customer-managed KMS encryption keys for production object and block storage")
      .metadata({
        frameworks: ["FINOS-CCC-ENC-02", "PCI-DSS-3.5"],
        owner: "crypto-sec@example.com",
        tags: { domain: "encryption" },
      })
      .in(org.scopes.prod)
      .clouds("aws", "azure", "gcp")
      .prevent(
        controls.requireCmkEncryption({
          scopes: ["object_storage", "block_storage"],
          kmsKeyPattern: "arn:aws:kms:us-east-1:111122223333:key/*",
        }),
      )
      .exempt(
        { principal: "arn:aws:iam::222233334444:role/SandboxDev" },
        {
          id: "wv-sandboxdev-cmk",
          owner: "crypto-sec@example.com",
          reason: "Legacy SandboxDev role migration window for EBS/S3 CMK enforcement",
          until: "2027-06-01T00:00:00Z",
        },
      ),
  ],
});
`;

const PROTECT_AUDIT = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// Golden 05 — protect CloudTrail / org membership (AWS SCP), Azure diagnostic settings (custom
// Deny), and GCP log sinks (Custom Org Policy CEL). Break-glass principals from defineOrg are
// excluded everywhere (ArnNotLike) so the guardrail can never lock out incident response.
export default definePolicySet({
  org,
  policies: [
    policy("protect-audit-logging")
      .description(
        "Prevent tampering with org audit logging trails and organization membership with break-glass safety and active sandbox waiver",
      )
      .metadata({
        frameworks: ["FINOS-CCC-LOG-01", "CIS-AWS-3.1", "CIS-AZURE-5.1", "CIS-GCP-2.2"],
        owner: "secops@example.com",
        tags: { domain: "audit" },
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(
        controls.protectAuditLogging({
          targets: ["cloud_trail", "activity_log", "audit_log_sink", "org_membership"],
        }),
      )
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-audit-test",
        owner: "secops@example.com",
        reason: "Temporary sandbox log-sink rotation testing",
        until: "2027-03-01T00:00:00Z",
      }),
  ],
});
`;

const FAIL_CLOSED_DEMO = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true, prod: false })}

// Fail-closed demo: this spec is *meant* to be rejected. Poly never silently downgrades
// or drops a guardrail — it refuses to emit a bundle and tells you exactly why.
export default definePolicySet({
  org,
  policies: [
    // error[E_PREVENTIVE_ONLY]: v0.1 compiles preventive guardrails only.
    // Fix: change "audit" to "enforce" (or delete the .mode(...) line).
    policy("audit-mode-rejected")
      .description("Requests mode=audit, which the preventive-only v0.1 compiler rejects")
      .metadata({ owner: "cloud-sec@example.com" })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .mode("audit")
      .prevent(controls.restrictRegions({ regions: ["us-east-1", "eu-west-1"] })),

    // error[E_WAIVER_EXPIRED]: this waiver expired before the top-bar UTC clock.
    // Fix: delete the .exempt(...) block, or renew "until" (e.g. "2027-06-01T00:00:00Z").
    policy("block-public-storage-expired-waiver")
      .description("Contains a waiver that expired before the reference clock")
      .metadata({ frameworks: ["FINOS-CCC-OBJ-01"], owner: "storage-sec@example.com" })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.blockPublicStorage({ storageTypes: ["object"] }))
      .exempt(org.scopes.sandbox, {
        id: "wv-expired-demo",
        owner: "legacy-team@example.com",
        reason: "Legacy migration window that expired in June 2026",
        until: "2026-06-01T00:00:00Z",
      }),
  ],
});
`;

/** Shared sandbox waiver block for the v0.2 presets (expires after the reference clock). */
function sandboxWaiver(id: string, reason: string): string {
  return [
    "      .exempt(org.scopes.sandbox, {",
    `        id: "${id}",`,
    '        owner: "platform-security",',
    `        reason: "${reason}",`,
    '        until: "2027-06-01T00:00:00Z",',
    "      }),",
  ].join("\n");
}

const REQUIRE_TLS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.2 — AWS SCP on aws:SecureTransport / s3:TlsVersion plus an RCP (enforceRcp) so even
// cross-account plaintext S3 access is denied; Azure Deny on HTTPS-only + minimum TLS for Storage
// Accounts; GCP Custom Org Policy CEL on Cloud SQL requireSsl. Coverage is honest: database TLS is
// partial on AWS/Azure (watch the W_PARTIAL_ENFORCEMENT warnings).
export default definePolicySet({
  org,
  policies: [
    policy("v02-require-tls-in-transit")
      .description("Require TLS >= 1.2 in transit across object storage and databases.")
      .metadata({ frameworks: ["FINOS-CCC-NET-01"], owner: "platform-security", tags: { tier: "v0.2" } })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(
        controls.requireTlsInTransit({
          services: ["object_storage", "database"],
          minTlsVersion: "1.2",
          enforceRcp: true,
        }),
      )
${sandboxWaiver("waive-sandbox-tls", "Legacy sandbox demo site migration")}
  ],
});
`;

const BLOCK_PUBLIC_NETWORK = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.2 — AWS SCP denying Internet Gateway create/attach and Elastic IP association; Azure
// built-in "Network interfaces should not have public IPs"; GCP managed constraints
// compute.vmExternalIpAccess + sql.restrictPublicIp. Each cloud covers a different subset of the
// three targets, so every cloud is reported as partial rather than over-claimed.
export default definePolicySet({
  org,
  policies: [
    policy("v02-block-public-network")
      .description("Block public network exposure across VMs, databases, and IGWs.")
      .metadata({ frameworks: ["FINOS-CCC-NET-02"], owner: "platform-security", tags: { tier: "v0.2" } })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(controls.blockPublicNetwork({ targets: ["compute_vm", "database", "internet_gateway"] }))
${sandboxWaiver("waive-sandbox-net", "Temporary sandbox egress lab")}
  ],
});
`;

const RESTRICT_STATIC_CREDENTIALS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.2 — AWS SCP denying root-user actions and iam:CreateAccessKey (break-glass excluded);
// Azure Deny on Storage Account shared-key access; GCP iam.disableServiceAccountKeyCreation.
export default definePolicySet({
  org,
  policies: [
    policy("v02-restrict-static-creds")
      .description("Block root usage, long-lived keys, and storage shared keys.")
      .metadata({ frameworks: ["FINOS-CCC-IAM-01"], owner: "platform-security", tags: { tier: "v0.2" } })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(
        controls.restrictStaticCredentials({
          blockRootUsage: true,
          blockLongLivedKeys: true,
          blockStorageSharedKeys: true,
        }),
      )
${sandboxWaiver("waive-sandbox-creds", "Temporary sandbox migration key")}
  ],
});
`;

const RESTRICT_SERVICES = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.2 — one portable service name lowered to an AWS SCP (rds:*), an Azure "Not allowed resource
// types" assignment (Microsoft.Sql/*, ...), and GCP gcp.restrictServiceUsage (sqladmin, ...).
// deniedServices and allowedServices are mutually exclusive at the type level: try passing both.
export default definePolicySet({
  org,
  policies: [
    policy("v02-restrict-services")
      .description("Deny unapproved relational database services across clouds.")
      .metadata({ frameworks: ["FINOS-CCC-SRV-01"], owner: "platform-security", tags: { tier: "v0.2" } })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .prevent(controls.restrictServices({ deniedServices: ["relational_database"] }))
${sandboxWaiver("waive-sandbox-svc", "Sandbox DB prototyping")}
  ],
});
`;

const ENFORCE_DATA_PERIMETER = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.2 — AWS RCP: only principals from the org (aws:PrincipalOrgID, defaulting to awsOrgId above)
// or AWS services may touch S3/KMS data, over TLS only; Azure Storage network perimeter (partial);
// GCP iam.allowedPolicyMemberDomains restricted to the Cloud Identity customer ID below.
export default definePolicySet({
  org,
  policies: [
    policy("v02-enforce-data-perimeter")
      .description("Enforce organization identity and storage network data perimeter.")
      .metadata({ frameworks: ["FINOS-CCC-PER-01"], owner: "platform-security", tags: { tier: "v0.2" } })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(
        controls.enforceDataPerimeter({
          allowedDomains: ["C03abc123"],
          requireSecureTransport: true,
        }),
      ),
  ],
});
`;

const FINOS_CCC_BASELINE = `import { defineOrg, definePolicySet } from "@poly/dsl";
import { composePacks, finosCccBaseline, withScopeWaiver } from "@poly/packs";

${orgBlock({ sandbox: true })}

// All ten FINOS Common Cloud Controls as one reusable, typed pack: regions, public storage, tags,
// CMK, audit logging, TLS, public network, static credentials, data perimeter, and services —
// lowered to AWS SCPs + RCPs, an Azure Initiative, and GCP org policies + custom CEL constraints.
// GCP has no create-time tag primitive, so the pack marks it onUnsupported("skip") and the
// Coverage tab reports it as Skipped instead of silently pretending.
const baseline = finosCccBaseline({
  scope: org.scopes.root,
  allowedDomains: ["C03abc123"], // GCP data perimeter (Cloud Identity customer ID)
  deniedServices: ["relational_database"], // adds ccc-restrict-services: all 10 controls
  minTlsVersion: "1.2",
  owner: "platform-security",
});

export default definePolicySet({
  org,
  policies: composePacks(
    // One time-bound sandbox waiver applied to every control in the pack.
    withScopeWaiver(baseline, org.scopes.sandbox, {
      owner: "platform-sec@example.com",
      reason: "Sandbox lab environment for baseline exceptions",
      until: "2027-06-01T00:00:00Z",
    }),
  ),
});
`;

const SUBSCRIPTIONS_AND_BREAKGLASS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

// v0.4 — Azure subscriptions as first-class targets and break-glass role protection.
const org = defineOrg({
  awsOrgId: "o-org1234567",
  breakGlass: {
    awsPrincipalArns: ["arn:aws:iam::*:role/OrgBreakGlass*"],
    azurePrincipalIds: ["11111111-2222-3333-4444-555555555555"],
    gcpPrincipals: ["serviceAccount:org-breakglass@security-admin.iam.gserviceaccount.com"],
    // Emits a ProtectBreakGlassRoles SCP: only break-glass principals may create or modify
    // roles matching role/OrgBreakGlass*, so nobody can mint a lookalike to dodge every Deny.
    protectAwsRoleCreation: true,
  },
  scopes: {
    root: {
      aws: [{ kind: "root", id: "r-ab12" }],
      azure: [{ kind: "management_group", id: "mg-root" }],
      gcp: [{ kind: "organization", id: "organizations/123456789" }],
    },
    payments: {
      parent: "root",
      aws: [{ kind: "ou", id: "ou-ab12-pay00001" }],
      // A bare subscription (no management group of its own) -> azurerm_subscription_policy_assignment.
      azure: [{ kind: "subscription", id: "00000000-1111-2222-3333-444444444444" }],
      gcp: [{ kind: "folder", id: "folders/555666777" }],
    },
  },
});

export default definePolicySet({
  org,
  policies: [
    // Type-scoped tags: only storage accounts and VMs need the tags, so Azure gets a custom
    // mode "Indexed" definition filtered to those ARM types, assigned at the subscription.
    // Azure-only: AWS has no creation-API mapping for compute_vm (it uses ec2_instance) — add
    // "aws" to .clouds(...) to see E_UNSUPPORTED_CONTROL fail the compile closed.
    policy("v04-payments-require-tags")
      .description("Require owner and data-class tags on payments storage accounts and VMs")
      .metadata({ frameworks: ["FINOS-CCC-GOV-03"], owner: "finops-platform@example.com", tags: { tier: "v0.4" } })
      .in(org.scopes.payments)
      .clouds("azure")
      .prevent(
        controls.requireTagsOnCreate({
          requiredTags: { owner: {}, "data-class": { allowedValues: ["pci", "internal"] } },
          resourceTypes: ["storage_bucket", "compute_vm"],
        }),
      ),

    // A principal-only waiver is honest about where it can actually be enforced: AWS excludes
    // the role from every SCP Deny (ArnNotLike), while Azure Policy and GCP Org Policy cannot
    // exempt individual principals, so they stay enforced and report W_WAIVER_NOT_ENFORCEABLE.
    policy("v04-payments-require-cmk")
      .description("Require customer-managed keys for payments object and block storage")
      .metadata({ frameworks: ["FINOS-CCC-ENC-02", "PCI-DSS-3.5"], owner: "crypto-sec@example.com", tags: { tier: "v0.4" } })
      .in(org.scopes.payments)
      .clouds("aws", "azure", "gcp")
      .prevent(
        controls.requireCmkEncryption({
          scopes: ["object_storage", "block_storage"],
          kmsKeyPattern: "arn:aws:kms:us-east-1:111122223333:key/*",
        }),
      )
      .exempt(
        { principal: "arn:aws:iam::444455556666:role/PaymentsMigration" },
        {
          id: "wv-payments-migration-cmk",
          owner: "crypto-sec@example.com",
          reason: "Payments data migration role re-encrypting legacy volumes",
          until: "2027-06-01T00:00:00Z",
        },
      ),
  ],
});
`;

const PROTECT_KMS_KEYS = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.7 — Prevent cryptographic key destruction / ransomware wipeout across all 3 clouds:
// AWS KMS SCP (ScheduleKeyDeletion, DisableKey, DisableKeyRotation, DeleteImportedKeyMaterial,
// PutKeyPolicy), Azure Key Vault soft-delete + purge-protection Deny, and GCP
// cloudkms.disableBeforeDestroy (partial per ADR 0004: it cannot block disabling keys).
export default definePolicySet({
  org,
  policies: [
    policy("protect-kms-keys")
      .description("Prevent disabling, scheduling deletion of, or weakening cryptographic keys")
      .metadata({
        frameworks: ["SOC2-CC6.7", "PCI-DSS-3.6", "NIST-800-53-SC-12"],
        owner: "cloud-sec@example.com",
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(controls.protectKmsKeys({ protectKeyPolicy: true }))
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-kms",
        owner: "platform-sec@example.com",
        reason: "Sandbox key lifecycle testing window",
        until: "2027-06-01T00:00:00Z",
      }),
  ],
});
`;

const REQUIRE_IMDSV2 = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.7 — Require IMDSv2 token-authenticated metadata on EC2 (blocks SSRF credential theft).
// Honestly skipped on Azure (Metadata: true header) and GCP (Metadata-Flavor: Google) per ADR 0004.
export default definePolicySet({
  org,
  policies: [
    policy("require-imdsv2")
      .description("Require IMDSv2 with hop limit <= 2 on all EC2 instances")
      .metadata({
        frameworks: ["SOC2-CC6.1", "PCI-DSS-2.2", "NIST-800-53-CM-7"],
        owner: "cloud-sec@example.com",
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onUnsupported("skip")
      .prevent(controls.requireImdsv2({ maxHopLimit: 2 }))
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-imds",
        owner: "platform-sec@example.com",
        reason: "Sandbox legacy AMI migration window",
        until: "2027-06-01T00:00:00Z",
      }),
  ],
});
`;

const HARDEN_COMPUTE_RUNTIME = `import { defineOrg, definePolicySet, policy, controls } from "@poly/dsl";

${orgBlock({ sandbox: true })}

// v0.7 — Harden compute runtime defaults across AWS, Azure, and GCP:
// block default VPCs, block public disk/snapshot exports, and require Shielded VMs.
export default definePolicySet({
  org,
  policies: [
    policy("harden-compute-runtime")
      .description("Harden compute defaults: no default VPCs, no public disk/snapshot exports, Shielded VMs")
      .metadata({
        frameworks: ["SOC2-CC6.6", "PCI-DSS-1.3", "NIST-800-53-CM-7"],
        owner: "cloud-sec@example.com",
      })
      .in(org.scopes.root)
      .clouds("aws", "azure", "gcp")
      .onPartial("allow_with_warning")
      .prevent(
        controls.hardenComputeRuntime({
          blockDefaultVpc: true,
          blockPublicSnapshots: true,
          requireShieldedVm: true,
        }),
      )
      .exempt(org.scopes.sandbox, {
        id: "wv-sandbox-compute",
        owner: "platform-sec@example.com",
        reason: "Sandbox compute testing window",
        until: "2027-06-01T00:00:00Z",
      }),
  ],
});
`;

const SOC2_AND_V07_CONTROLS = `import { defineOrg, definePolicySet } from "@poly/dsl";
import { soc2Baseline, withScopeWaiver } from "@poly/packs";

${orgBlock({ sandbox: true })}

// Preset 17 — SOC 2 Type II baseline (@poly/packs) including the v0.7 controls:
// protect_kms_keys, require_imdsv2, and harden_compute_runtime. Toggle --balance
// in the toolbar to distribute AWS SCP headroom evenly across slots.
const soc2 = withScopeWaiver(
  soc2Baseline({
    scope: org.scopes.root,
    regions: ["us-east-1", "us-west-2", "eu-west-1"],
    allowedDomains: ["C03abc123"],
    maxImdsHopLimit: 2,
  }),
  org.scopes.sandbox,
  {
    id: "wv-sandbox-soc2",
    owner: "platform-sec@example.com",
    reason: "Sandbox experimentation window",
    until: "2027-06-01T00:00:00Z",
  },
);

export default definePolicySet({
  org,
  policies: soc2.policies,
});
`;

export const PRESETS: readonly Preset[] = Object.freeze([
  {
    id: "01-restrict-regions",
    title: "01 · Restrict regions",
    summary: "Multi-cloud region allowlist + GCP folder intersection + sandbox OU waiver",
    fileName: "policies/01-restrict-regions.ts",
    conformance: "restrict_regions.json",
    golden: "tests/golden/01-restrict-regions/spec.json",
    source: RESTRICT_REGIONS,
  },
  {
    id: "02-block-public-storage",
    title: "02 · Block public storage",
    summary: "AWS SCP + org-perimeter RCP, Azure built-in, GCP managed constraint, sandbox waiver",
    fileName: "policies/02-block-public-storage.ts",
    conformance: "block_public_storage.json",
    golden: "tests/golden/02-block-public-storage/spec.json",
    source: BLOCK_PUBLIC_STORAGE,
  },
  {
    id: "03-require-tags",
    title: "03 · Require tags on create",
    summary: "AWS partial + Azure Initiative + GCP onUnsupported(\"skip\")",
    fileName: "policies/03-require-tags-on-create.ts",
    conformance: "require_tags_on_create.json",
    golden: "tests/golden/03-require-tags-on-create/spec.json",
    source: REQUIRE_TAGS,
  },
  {
    id: "04-require-cmk",
    title: "04 · Require CMK encryption",
    summary: "AWS KMS keys + Azure custom Deny + GCP custom CEL constraint + principal waiver",
    fileName: "policies/04-require-cmk-encryption.ts",
    conformance: "require_cmk_encryption.json",
    golden: "tests/golden/04-require-cmk-encryption/spec.json",
    source: REQUIRE_CMK,
  },
  {
    id: "05-protect-audit",
    title: "05 · Protect audit logging",
    summary: "CloudTrail / diagnostic settings / log sinks + break-glass + sandbox waiver",
    fileName: "policies/05-protect-audit-logging.ts",
    conformance: "protect_audit_logging.json",
    golden: "tests/golden/05-org-edge-cases/spec-break-glass-and-waivers.json",
    source: PROTECT_AUDIT,
  },
  {
    id: "06-fail-closed-demo",
    title: "06 · Fail-closed demo",
    summary: "mode(\"audit\") -> E_PREVENTIVE_ONLY and an expired waiver -> E_WAIVER_EXPIRED",
    fileName: "policies/06-fail-closed-demo.ts",
    conformance: null,
    golden: null,
    source: FAIL_CLOSED_DEMO,
  },
  {
    id: "07-require-tls-in-transit",
    title: "07 · Require TLS in transit",
    summary: "AWS SCP + RCP (aws:SecureTransport, s3:TlsVersion), Azure HTTPS-only/min TLS, GCP Cloud SQL requireSsl",
    fileName: "policies/07-require-tls-in-transit.ts",
    conformance: "require_tls_in_transit.json",
    golden: null,
    source: REQUIRE_TLS,
  },
  {
    id: "08-block-public-network",
    title: "08 · Block public network",
    summary: "AWS IGW/EIP SCP, Azure NIC public-IP Deny, GCP vmExternalIpAccess + sql.restrictPublicIp",
    fileName: "policies/08-block-public-network.ts",
    conformance: "block_public_network.json",
    golden: null,
    source: BLOCK_PUBLIC_NETWORK,
  },
  {
    id: "09-restrict-static-credentials",
    title: "09 · Restrict static credentials",
    summary: "AWS root + access-key SCP, Azure shared-key Deny, GCP disableServiceAccountKeyCreation",
    fileName: "policies/09-restrict-static-credentials.ts",
    conformance: "restrict_static_credentials.json",
    golden: null,
    source: RESTRICT_STATIC_CREDENTIALS,
  },
  {
    id: "10-restrict-services",
    title: "10 · Restrict services",
    summary: "Portable service deny-list: AWS SCP, Azure not-allowed resource types, GCP restrictServiceUsage",
    fileName: "policies/10-restrict-services.ts",
    conformance: "restrict_services.json",
    golden: null,
    source: RESTRICT_SERVICES,
  },
  {
    id: "11-enforce-data-perimeter",
    title: "11 · Enforce data perimeter",
    summary: "AWS org-identity RCP over TLS, Azure Storage network perimeter, GCP allowedPolicyMemberDomains",
    fileName: "policies/11-enforce-data-perimeter.ts",
    conformance: "enforce_data_perimeter.json",
    golden: null,
    source: ENFORCE_DATA_PERIMETER,
  },
  {
    id: "12-finos-ccc-baseline",
    title: "12 · FINOS CCC baseline (@poly/packs)",
    summary: "All 10 controls from finosCccBaseline(...) + one withScopeWaiver(...) sandbox waiver",
    fileName: "policies/12-finos-ccc-baseline.ts",
    conformance: null,
    golden: "tests/v02-controls/spec-finos-ccc-baseline.json",
    source: FINOS_CCC_BASELINE,
  },
  {
    id: "13-v04-subscriptions-and-breakglass",
    title: "13 · Azure subscriptions & break-glass (v0.4)",
    summary:
      "Azure subscription target, ProtectBreakGlassRoles SCP, type-scoped Indexed tag policy, principal waiver honesty",
    fileName: "policies/13-v04-subscriptions-and-breakglass.ts",
    conformance: null,
    golden: null,
    source: SUBSCRIPTIONS_AND_BREAKGLASS,
  },
  {
    id: "14-protect-kms-keys",
    title: "14 · Protect KMS keys",
    summary:
      "AWS KMS key-destruction SCP, Azure Key Vault deletion-protection Deny, GCP cloudkms.disableBeforeDestroy",
    fileName: "policies/14-protect-kms-keys.ts",
    conformance: "protect_kms_keys.json",
    golden: null,
    source: PROTECT_KMS_KEYS,
  },
  {
    id: "15-require-imdsv2",
    title: "15 · Require IMDSv2",
    summary:
      "AWS EC2 IMDSv2 + hop-limit SCP (honestly skipped on Azure/GCP per ADR 0004)",
    fileName: "policies/15-require-imdsv2.ts",
    conformance: "require_imdsv2.json",
    golden: null,
    source: REQUIRE_IMDSV2,
  },
  {
    id: "16-harden-compute-runtime",
    title: "16 · Harden compute runtime",
    summary:
      "AWS default-VPC/EBS-defaults SCP, Azure disk public-access Deny, GCP skipDefaultNetwork + Shielded VM",
    fileName: "policies/16-harden-compute-runtime.ts",
    conformance: "harden_compute_runtime.json",
    golden: null,
    source: HARDEN_COMPUTE_RUNTIME,
  },
  {
    id: "17-soc2-and-v07-controls",
    title: "17 · SOC 2 Type II baseline (@poly/packs)",
    summary:
      "soc2Baseline(...) with protect_kms_keys, require_imdsv2, and harden_compute_runtime (toggle --balance!)",
    fileName: "policies/17-soc2-and-v07-controls.ts",
    conformance: null,
    golden: null,
    source: SOC2_AND_V07_CONTROLS,
  },
]);

export const DEFAULT_PRESET_ID = "02-block-public-storage";

export function findPreset(id: string): Preset | undefined {
  return PRESETS.find((preset) => preset.id === id);
}
