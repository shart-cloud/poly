import { canonicalizeJson, setOwnProperty } from "./canonical.ts";
import type {
  AuditTarget,
  ControlIntent,
  EncryptionScope,
  PublicNetworkTarget,
  StorageType,
  TagConstraint,
  TlsService,
} from "./generated/policy-spec.ts";

export type RestrictRegionsIntent = Extract<ControlIntent, { kind: "restrict_regions" }>;
export type BlockPublicStorageIntent = Extract<ControlIntent, { kind: "block_public_storage" }>;
export type RequireTagsOnCreateIntent = Extract<ControlIntent, { kind: "require_tags_on_create" }>;
export type RequireCmkEncryptionIntent = Extract<ControlIntent, { kind: "require_cmk_encryption" }>;
export type ProtectAuditLoggingIntent = Extract<ControlIntent, { kind: "protect_audit_logging" }>;
export type RequireTlsInTransitIntent = Extract<ControlIntent, { kind: "require_tls_in_transit" }>;
export type BlockPublicNetworkIntent = Extract<ControlIntent, { kind: "block_public_network" }>;
export type RestrictStaticCredentialsIntent = Extract<
  ControlIntent,
  { kind: "restrict_static_credentials" }
>;
export type RestrictServicesIntent = Extract<ControlIntent, { kind: "restrict_services" }>;
export type EnforceDataPerimeterIntent = Extract<ControlIntent, { kind: "enforce_data_perimeter" }>;
export type ProtectKmsKeysIntent = Extract<ControlIntent, { kind: "protect_kms_keys" }>;
export type RequireImdsv2Intent = Extract<ControlIntent, { kind: "require_imdsv2" }>;
export type HardenComputeRuntimeIntent = Extract<ControlIntent, { kind: "harden_compute_runtime" }>;

export interface RestrictRegionsOptions {
  readonly regions: readonly string[];
  readonly exemptGlobalServices?: boolean | undefined;
}

export interface BlockPublicStorageOptions {
  readonly storageTypes: readonly StorageType[];
  readonly requireOrgPerimeterRcp?: boolean | undefined;
}

export interface TagConstraintInput {
  readonly allowedValues?: readonly string[] | null | undefined;
}

export interface RequireTagsOnCreateOptions {
  readonly requiredTags: Readonly<Record<string, TagConstraintInput>>;
  readonly resourceTypes: readonly string[];
}

export interface RequireCmkEncryptionOptions {
  readonly scopes: readonly EncryptionScope[];
  readonly kmsKeyPattern?: string | null | undefined;
}

export interface ProtectAuditLoggingOptions {
  readonly targets: readonly AuditTarget[];
}

/** Minimum TLS protocol versions accepted by `require_tls_in_transit`. */
export type MinTlsVersion = "1.2" | "1.3";

export interface RequireTlsInTransitOptions {
  readonly services: readonly TlsService[];
  readonly minTlsVersion?: MinTlsVersion | null | undefined;
  /** AWS only: also emit an RCP denying non-TLS access on RCP-supported services. */
  readonly enforceRcp?: boolean | undefined;
}

export interface BlockPublicNetworkOptions {
  readonly targets: readonly PublicNetworkTarget[];
}

export interface RestrictStaticCredentialsOptions {
  readonly blockRootUsage?: boolean | undefined;
  readonly blockLongLivedKeys?: boolean | undefined;
  readonly blockStorageSharedKeys?: boolean | undefined;
}

/** Deny-list XOR allow-list of cloud services (never both). */
export type RestrictServicesOptions =
  | {
      readonly deniedServices: readonly string[];
      readonly allowedServices?: undefined;
    }
  | {
      readonly allowedServices: readonly string[];
      readonly deniedServices?: undefined;
    };

export interface EnforceDataPerimeterOptions {
  /** AWS Organizations IDs (`o-...`); defaults to `org.awsOrgId` when empty. */
  readonly allowedOrgIds?: readonly string[] | undefined;
  /** GCP `iam.allowedPolicyMemberDomains` values (Cloud Identity customer IDs, e.g. `C0xxxxxxx`). */
  readonly allowedDomains?: readonly string[] | undefined;
  /** Optional provider service prefixes (e.g. `s3`, `kms`); empty means all supported services. */
  readonly services?: readonly string[] | undefined;
  readonly requireSecureTransport?: boolean | undefined;
}

export interface ProtectKmsKeysOptions {
  /** AWS only: additionally deny `kms:PutKeyPolicy` by non-break-glass principals (default `false`). */
  readonly protectKeyPolicy?: boolean | undefined;
}

export interface RequireImdsv2Options {
  /**
   * Optional maximum PUT response hop limit (`ec2:MetadataHttpPutResponseHopLimit`, e.g. 1 or 2).
   * Must be a non-negative 32-bit integer; omitted from the intent when `null`/`undefined`.
   */
  readonly maxHopLimit?: number | null | undefined;
}

export interface HardenComputeRuntimeOptions {
  /** Block default VPCs / default networks (default `true`). */
  readonly blockDefaultVpc?: boolean | undefined;
  /** Block public snapshots, AMIs, and disk/image export (default `true`). */
  readonly blockPublicSnapshots?: boolean | undefined;
  /** Require Shielded VM / Trusted Launch on new VMs (default `true`). */
  readonly requireShieldedVm?: boolean | undefined;
}

const MAX_UINT32 = 0xffff_ffff;

/**
 * Strongly-typed builders for the preventive `ControlIntent` primitives (Golden 5 + v0.2 + v0.7).
 */
export const controls = Object.freeze({
  /**
   * Restrict cloud resource creation / API calls to approved regions/locations.
   */
  restrictRegions(options: RestrictRegionsOptions): RestrictRegionsIntent {
    return canonicalizeJson({
      kind: "restrict_regions",
      regions: [...options.regions],
      exemptGlobalServices: options.exemptGlobalServices ?? true,
    });
  },

  /**
   * Prevent public access to storage services (and optionally enforce an AWS org perimeter RCP).
   */
  blockPublicStorage(options: BlockPublicStorageOptions): BlockPublicStorageIntent {
    return canonicalizeJson({
      kind: "block_public_storage",
      storageTypes: [...options.storageTypes],
      requireOrgPerimeterRcp: options.requireOrgPerimeterRcp ?? false,
    });
  },

  /**
   * Require mandatory tags/labels at resource creation time.
   */
  requireTagsOnCreate(options: RequireTagsOnCreateOptions): RequireTagsOnCreateIntent {
    // Tag keys are user data: define them as own properties so `"__proto__"` is kept, not swallowed.
    const normalizedTags: Record<string, TagConstraint> = {};
    for (const [key, constraint] of Object.entries(options.requiredTags)) {
      const normalized: TagConstraint =
        constraint.allowedValues != null ? { allowedValues: [...constraint.allowedValues] } : {};
      setOwnProperty(normalizedTags, key, normalized);
    }
    return canonicalizeJson({
      kind: "require_tags_on_create",
      requiredTags: normalizedTags,
      resourceTypes: [...options.resourceTypes],
    });
  },

  /**
   * Require customer-managed encryption keys (CMK/KMS) for targeted scopes.
   */
  requireCmkEncryption(options: RequireCmkEncryptionOptions): RequireCmkEncryptionIntent {
    const intent: RequireCmkEncryptionIntent = {
      kind: "require_cmk_encryption",
      scopes: [...options.scopes],
    };
    if (options.kmsKeyPattern != null) {
      intent.kmsKeyPattern = options.kmsKeyPattern;
    }
    return canonicalizeJson(intent);
  },

  /**
   * Prevent disabling or tampering with organization audit logging and governance trails.
   */
  protectAuditLogging(options: ProtectAuditLoggingOptions): ProtectAuditLoggingIntent {
    return canonicalizeJson({
      kind: "protect_audit_logging",
      targets: [...options.targets],
    });
  },

  /**
   * Require encrypted transport (TLS) for data-plane access to targeted services.
   */
  requireTlsInTransit(options: RequireTlsInTransitOptions): RequireTlsInTransitIntent {
    const intent: RequireTlsInTransitIntent = {
      kind: "require_tls_in_transit",
      services: [...options.services],
      enforceRcp: options.enforceRcp ?? false,
    };
    if (options.minTlsVersion != null) {
      intent.minTlsVersion = options.minTlsVersion;
    }
    return canonicalizeJson(intent);
  },

  /**
   * Prevent workloads from acquiring public internet-facing network endpoints.
   */
  blockPublicNetwork(options: BlockPublicNetworkOptions): BlockPublicNetworkIntent {
    return canonicalizeJson({
      kind: "block_public_network",
      targets: [...options.targets],
    });
  },

  /**
   * Prevent creation/use of long-lived static credentials (root usage, access keys, shared keys).
   */
  restrictStaticCredentials(
    options: RestrictStaticCredentialsOptions = {},
  ): RestrictStaticCredentialsIntent {
    return canonicalizeJson({
      kind: "restrict_static_credentials",
      blockRootUsage: options.blockRootUsage ?? true,
      blockLongLivedKeys: options.blockLongLivedKeys ?? true,
      blockStorageSharedKeys: options.blockStorageSharedKeys ?? true,
    });
  },

  /**
   * Deny-list or allow-list cloud services (mutually exclusive).
   */
  restrictServices(options: RestrictServicesOptions): RestrictServicesIntent {
    return canonicalizeJson({
      kind: "restrict_services",
      deniedServices: [...(options.deniedServices ?? [])],
      allowedServices: [...(options.allowedServices ?? [])],
    });
  },

  /**
   * Enforce an identity/data perimeter: only principals from approved orgs/domains may access data.
   */
  enforceDataPerimeter(options: EnforceDataPerimeterOptions = {}): EnforceDataPerimeterIntent {
    return canonicalizeJson({
      kind: "enforce_data_perimeter",
      allowedOrgIds: [...(options.allowedOrgIds ?? [])],
      allowedDomains: [...(options.allowedDomains ?? [])],
      services: [...(options.services ?? [])],
      requireSecureTransport: options.requireSecureTransport ?? true,
    });
  },

  /**
   * Prevent cryptographic key destruction, disabling, or deletion-protection bypass
   * (optionally also key-policy rewrites on AWS).
   */
  protectKmsKeys(options: ProtectKmsKeysOptions = {}): ProtectKmsKeysIntent {
    return canonicalizeJson({
      kind: "protect_kms_keys",
      protectKeyPolicy: options.protectKeyPolicy ?? false,
    });
  },

  /**
   * Require IMDSv2 token-authenticated instance metadata (prevents SSRF credential theft),
   * optionally capping the PUT response hop limit.
   */
  requireImdsv2(options: RequireImdsv2Options = {}): RequireImdsv2Intent {
    const intent: RequireImdsv2Intent = { kind: "require_imdsv2" };
    if (options.maxHopLimit != null) {
      const hops = options.maxHopLimit;
      if (!Number.isInteger(hops) || hops < 0 || hops > MAX_UINT32) {
        throw new RangeError(
          `controls.requireImdsv2: maxHopLimit must be a non-negative integer, got ${String(hops)}`,
        );
      }
      intent.maxHopLimit = hops;
    }
    return canonicalizeJson(intent);
  },

  /**
   * Harden compute runtime defaults: block default VPCs, public snapshots/disk export,
   * and require Shielded VMs. Every safeguard defaults to on.
   */
  hardenComputeRuntime(options: HardenComputeRuntimeOptions = {}): HardenComputeRuntimeIntent {
    return canonicalizeJson({
      kind: "harden_compute_runtime",
      blockDefaultVpc: options.blockDefaultVpc ?? true,
      blockPublicSnapshots: options.blockPublicSnapshots ?? true,
      requireShieldedVm: options.requireShieldedVm ?? true,
    });
  },
});
