# Golden 04: `require_cmk_encryption`

## Scenario
Requires customer-managed KMS encryption keys (CMK/CMEK) for production object and block storage across AWS, Azure, and GCP. Exercises custom Azure Policy alias validation and live GCP Custom Org Policy CEL validation.

## What Is Exercised
- **AWS (`preventive_partial`)**: SCP enforcing verified condition keys:
  - `s3:PutObject` with `s3:x-amz-server-side-encryption == "aws:kms"` and `s3:x-amz-server-side-encryption-aws-kms-key-id` matching `arn:aws:kms:us-east-1:111122223333:key/*`.
  - `ec2:CreateVolume` and `ec2:RunInstances` with `ec2:Encrypted != false`.
  - Structural `ArnNotLike` break-glass exclusion on every `Deny` statement.
- **Azure (`preventive_partial`)**: Emits a custom `Deny` Azure Policy Definition (`az_def_require_cmk_encryption`) using verified ARM aliases `type` and `Microsoft.Storage/storageAccounts/encryption.keySource` (since built-in `6fac406b-40ca-413b-bf8e-0bf964659c25` is Audit-only).
- **GCP (`preventive_partial`)**: Emits a `GcpCustomConstraint` (`organizations/123456789/customConstraints/custom.requireCmkStorageBucket`) targeting verified resource `storage.googleapis.com/Bucket` (`CREATE`, `UPDATE`) with a CEL expression referencing verified field `resource.encryption.defaultKmsKeyName`, bound via `GcpOrgPolicy` on `folders/987654321`.

## Reference Clock
`2026-12-02T00:00:00Z`
