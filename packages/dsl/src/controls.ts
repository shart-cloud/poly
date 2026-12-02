import { canonicalizeJson } from "./canonical.ts";
import type {
  AuditTarget,
  ControlIntent,
  EncryptionScope,
  StorageType,
  TagConstraint,
} from "./generated/policy-spec.ts";

export type RestrictRegionsIntent = Extract<ControlIntent, { kind: "restrict_regions" }>;
export type BlockPublicStorageIntent = Extract<ControlIntent, { kind: "block_public_storage" }>;
export type RequireTagsOnCreateIntent = Extract<ControlIntent, { kind: "require_tags_on_create" }>;
export type RequireCmkEncryptionIntent = Extract<ControlIntent, { kind: "require_cmk_encryption" }>;
export type ProtectAuditLoggingIntent = Extract<ControlIntent, { kind: "protect_audit_logging" }>;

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

/**
 * Strongly-typed builders for the Golden 5 preventive `ControlIntent` primitives.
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
});
