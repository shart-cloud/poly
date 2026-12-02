# Golden 02: `block_public_storage`

## Scenario
Enforces preventive public object-storage blocking across AWS, Azure, and GCP with an active time-bound waiver (`wv-sandbox-demo`, expiring `2027-06-01T00:00:00Z`) on the `sandbox` child scope.

## What Is Exercised
- **AWS (`preventive_partial`)**:
  - **SCP**: Denies modifying S3 Account/Bucket/AccessPoint Public Access Block (`s3:PutAccountPublicAccessBlock`, `s3:PutBucketPublicAccessBlock`, `s3:PutAccessPointPublicAccessBlock`) and setting public canned ACLs (`s3:PutBucketAcl`, `s3:PutObjectAcl` with `s3:x-amz-acl`), with `ArnNotLike` break-glass exclusion and time-bounded `aws:PrincipalOrgPaths` + `aws:CurrentTime` waiver handling for `ou-ab12-sand0002`.
  - **RCP**: Emits a `RESOURCE_CONTROL_POLICY` on verified RCP service `s3` enforcing `aws:PrincipalOrgID` perimeter (`BoolIfExists` on `aws:PrincipalIsAWSService`).
  - Classified `preventive_partial` (emits `W_PARTIAL_ENFORCEMENT`) because SCP/RCP cannot retroactively remediate pre-existing public bucket policies.
- **Azure (`preventive_full`)**:
  - Built-in `Storage accounts should disable public network access` (`b2982f36-99f2-4db5-8eff-283140c09693`) with `effect: "Deny"` assigned to `mg-root`, plus `AzureExemption` on `mg-sandbox` expiring `2027-06-01T00:00:00Z`.
- **GCP (`preventive_full`)**:
  - Managed boolean constraint `constraints/storage.publicAccessPrevention` (`enforce: true`) at `organizations/123456789`, plus a time-bound conditional override (`request.time < timestamp('2027-06-01T00:00:00Z')`) on `folders/111222333`.

## Reference Clock
`2026-12-02T00:00:00Z`
