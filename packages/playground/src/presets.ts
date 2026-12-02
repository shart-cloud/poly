/**
 * Editable TypeScript DSL presets. Presets 01–05 reproduce the Golden 5 fixtures under
 * `tests/golden/*` (verified semantically by `dsl-runner.test.ts`) and pair each with its
 * conformance suite under `conformance/`. Preset 06 is intentionally broken so the compiler's
 * fail-closed diagnostics are visible (and fixable) live.
 */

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

const RESTRICT_REGIONS = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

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

const BLOCK_PUBLIC_STORAGE = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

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

const REQUIRE_TAGS = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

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

const REQUIRE_CMK = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

${orgBlock({ sandbox: false, awsOrgId: false })}

// Golden 04 — AWS SCP on s3/ec2 KMS condition keys, an Azure *custom* Deny definition (the
// built-in is Audit-only, and Polyscript never downgrades enforce -> audit), and a GCP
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

const PROTECT_AUDIT = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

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

const FAIL_CLOSED_DEMO = `import { defineOrg, definePolicySet, policy, controls } from "@polyscript/dsl";

${orgBlock({ sandbox: true, prod: false })}

// Fail-closed demo: this spec is *meant* to be rejected. Polyscript never silently downgrades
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
]);

export const DEFAULT_PRESET_ID = "02-block-public-storage";

export function findPreset(id: string): Preset | undefined {
  return PRESETS.find((preset) => preset.id === id);
}
