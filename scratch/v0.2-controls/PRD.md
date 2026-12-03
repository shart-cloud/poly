# PRD: Polyscript v0.2 Track 2 — Five New Preventive Controls

Status: **Done** (all 5 controls lowered across AWS, Azure, and GCP; 119/119 conformance vectors passing across all 10 controls; 17/17 Terraform roots passing offline `tofu validate` with 0 errors and 0 warnings)
Milestone: `v0.2-controls`

## Goal

Grow the portable `ControlIntent` catalog from the Golden 5 to 10 preventive controls, while
keeping every v0.1 invariant: Sans-IO core (ADR 0001), `PolicyBundle` M+N split (ADR 0002),
live-schema ground truth (ADR 0003), and fail-closed honesty (ADR 0004).

## The five new controls

| Slug | DSL builder | Intent |
| --- | --- | --- |
| `require_tls_in_transit` | `controls.requireTlsInTransit({ services, minTlsVersion?, enforceRcp? })` | Data-plane access must use TLS (optionally ≥ 1.2 / 1.3). |
| `block_public_network` | `controls.blockPublicNetwork({ targets })` | No public IPs on VMs/NICs, no public DB endpoints, no IGW / EIP attachment. |
| `restrict_static_credentials` | `controls.restrictStaticCredentials({ blockRootUsage?, blockLongLivedKeys?, blockStorageSharedKeys? })` | No root usage, no long-lived access/SA keys, no storage shared keys. All default `true`. |
| `restrict_services` | `controls.restrictServices({ deniedServices } \| { allowedServices })` | Deny-list XOR allow-list of cloud services. |
| `enforce_data_perimeter` | `controls.enforceDataPerimeter({ allowedOrgIds?, allowedDomains?, services?, requireSecureTransport? })` | Only principals from trusted orgs/domains reach data; `requireSecureTransport` defaults `true`. |

New shared enums (`polyscript-ir::common`): `TlsService` (`object_storage`, `database`, `api`) and
`PublicNetworkTarget` (`compute_vm`, `database`, `internet_gateway`).

## Structural validation (`polyscript-core::validate`, `E_INVALID_SPEC`)

- `require_tls_in_transit`: `services` non-empty; `minTlsVersion` ∈ {`"1.2"`, `"1.3"`} when set.
- `block_public_network`: `targets` non-empty.
- `restrict_static_credentials`: at least one of the three flags is `true`.
- `restrict_services`: exactly one of `deniedServices` / `allowedServices` is non-empty; no blank names.
- `enforce_data_perimeter`: when the intent lowers on AWS, `allowedOrgIds` non-empty **or**
  `org.awsOrgId` set, and every entry is a valid `o-…` ID; when it lowers on GCP, `allowedDomains`
  non-empty. (Clouds covered by an escape hatch are exempt.)

## Capability matrix (`polyscript-core::capability::intent_fidelity`)

| Control | AWS | Azure | GCP |
| --- | --- | --- | --- |
| `require_tls_in_transit` | Full if only `object_storage`, else Partial | Full if only `object_storage`, else Partial | Partial if `database` (Cloud SQL `requireSsl` CEL), else **Unsupported** |
| `block_public_network` | Partial if `internet_gateway`/`compute_vm` (else Unsupported) | Full if `[compute_vm]`, Partial if `compute_vm`+other, else Unsupported | Full if `compute_vm`/`database` without `internet_gateway`, Partial if combined with `internet_gateway`, else Unsupported |
| `restrict_static_credentials` | Full if `blockRootUsage \|\| blockLongLivedKeys`, else Unsupported | Full if only `blockStorageSharedKeys`, Partial if combined, else Unsupported | Full if `blockLongLivedKeys`, else Unsupported |
| `restrict_services` | Full | Full | Full |
| `enforce_data_perimeter` | Full (RCP `aws:PrincipalOrgID` on RCP-supported services) | Partial (Storage network / public-blob perimeter; Entra cross-tenant access outside ARM Policy) | Full (`iam.allowedPolicyMemberDomains`) |

## Live schema additions (ADR 0003) — fetched by `make schemas-live`

Azure built-ins (`schemas/sources.toml`):

| Key | GUID | Display name | Params |
| --- | --- | --- | --- |
| `network_public_ip_nic_deny` | `83a86a26-fd1f-447c-b59d-e51f44264114` | Network interfaces should not have public IPs | — |
| `storage_allow_shared_key_audit` | `8c6a50c6-9ffd-4ae7-986f-5fa6111f9a54` | Storage accounts should prevent shared key access | `effect`, `excludedManagedByResourceProviders` |
| `storage_min_tls_audit` | `fe83a0eb-a853-422d-aac2-1bffd182c5d0` | Storage accounts should have the specified minimum TLS version | `effect`, `minimumTlsVersion` |
| `storage_https_only_audit` | `404c3081-a854-4457-ae30-26a93ef643f9` | Secure transfer to storage accounts should be enabled | `effect` |

New live aliases surfaced: `Microsoft.Network/networkInterfaces/ipconfigurations[*].publicIpAddress.id`,
`Microsoft.Storage/storageAccounts/{allowSharedKeyAccess,minimumTlsVersion,supportsHttpsTrafficOnly}`.

GCP managed constraints: `constraints/gcp.restrictServiceUsage` (list),
`constraints/iam.allowedPolicyMemberDomains` (list), `constraints/sql.restrictPublicIp` (boolean).
Custom resource field: `sqladmin.googleapis.com/Instance` → `resource.settings.ipConfiguration.requireSsl`.

## Conformance vectors (`conformance/*.json`)

| Suite | Vectors | Allow / Deny |
| --- | --- | --- |
| `require_tls_in_transit` | 13 | 6 / 7 |
| `block_public_network` | 13 | 6 / 7 |
| `restrict_static_credentials` | 10 | 5 / 5 |
| `restrict_services` | 10 | 5 / 5 |
| `enforce_data_perimeter` | 9 | 4 / 5 |

Each suite covers AWS, Azure, and GCP. The AWS SCP suites carry break-glass (allow) and
sandbox-OU waiver before/after-expiry pairs (`ou-ab12-sand0002`, expires `2027-06-01T00:00:00Z`),
matching the Golden 5 org fixture.

## Execution phases

```text
Wave 2A (done): IR + codegen, live schemas, DSL, validation, capability matrix,
                fail-closed placeholder lowering arms, conformance vectors.
Wave 2B (parallel per cloud): lowering/{aws,azure,gcp}.rs + per-cloud lowering tests,
                Golden 06..10 specs/expected bundles, polyscript-sim hooks, PAIRS/vector
                counts in conformance_oracle.rs and cli_e2e.rs.
```

## Notes for Wave 2B

- **Placeholders fail closed.** All three lowering arms currently refuse the 5 new intents with
  `E_UNSUPPORTED_CONTROL` (AWS via the existing empty-statement guard; Azure via `cx.diag`; GCP via
  `unsupported(..)`). Replace them; do not make them silently no-op.
- **Sim hooks needed.** `polyscript-sim` has no hooks yet for `compute.vmExternalIpAccess`,
  `sql.restrictPublicIp`, `iam.disableServiceAccountKeyCreation`, `gcp.restrictServiceUsage`,
  `iam.allowedPolicyMemberDomains`, or the four new Azure built-in GUIDs. Unsimulated artifacts
  fail closed, so the vectors stay red until those hooks land.
- **GCP vector input shapes** (proposed, adjust together with the sim hooks):
  VM external IP = `networkInterfaces[*].accessConfigs[*]`; Cloud SQL = `settings.ipConfiguration.{ipv4Enabled,requireSsl}`;
  service usage = `serviceusage.googleapis.com/Service` with `resource.service`;
  member domains = `SET_IAM_POLICY` with `resource.memberCustomerIds`.
- **`allowedDomains` holds Cloud Identity customer IDs** (`C0…`). `iam.allowedPolicyMemberDomains`
  matches on customer ID, not DNS domain.
- **Azure built-ins added here are Audit-default.** Shared key, min TLS, and HTTPS-only built-ins
  take an `effect` parameter. Lowering must either assign them with `Deny` (when the published
  `allowedValues` permit it) or emit a custom Deny definition, as `require_cmk_encryption` does.
- **AWS service names.** `restrict_services` / `enforce_data_perimeter.services` use IAM service
  prefixes (`rds`, `s3`, `kms`). The SAR snapshot covers 9 services; widen `[aws.sar].services`
  before lowering against others.
- **Capability simplifications to revisit.** `restrict_static_credentials` is classified Full on
  GCP even when only `blockRootUsage` is set (GCP has no root user). Likewise
  `block_public_network` on Azure is Full for the `database` target. Wave 2B should either narrow
  these per-flag/per-target or fail closed in lowering when nothing applies.
