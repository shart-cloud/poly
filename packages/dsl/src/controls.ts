import { canonicalizeJson } from "./canonical.ts";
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

/**
 * Strongly-typed builders for the preventive `ControlIntent` primitives (Golden 5 + v0.2).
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
    const normalizedTags: Record<string, TagConstraint> = {};
    for (const [key, constraint] of Object.entries(options.requiredTags)) {
      if (constraint.allowedValues != null) {
        normalizedTags[key] = { allowedValues: [...constraint.allowedValues] };
      } else {
        normalizedTags[key] = {};
      }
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
});
