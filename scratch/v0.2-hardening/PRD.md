# PRD: Polyscript v0.2 Track 1 — Production Hardening, Real-Provider Validation & Drift CI

Status: **Active**
Milestone: `v0.2-hardening`

## Goal

Close every concrete semantic and verification gap surfaced during v0.1 before expanding the control catalog in Track 2:
1. Real offline `tofu validate` verification across all emitted AWS/Azure/GCP Terraform roots + migration off deprecated `azurerm_policy_set_definition` (`management_group_id`).
2. Prevent GCP child folders from silently widening allowed regions past ancestor org/folder allowlists.
3. Wire AWS CloudWatch Logs protection (`logs:DeleteLogGroup`, `logs:DeleteRetentionPolicy`) for `AuditTarget::AuditLogSink`.
4. Support Azure Initiative member-level exemptions (`policyDefinitionReferenceIds`) so waivered policies can share an Initiative safely.
5. Add GitHub Actions CI (`make verify` + `make verify-tf` + `make playground-build`) and a weekly Layer 5 Live-Schema Drift Watchdog (`make schemas-live`).

## Execution Phases

```text
Phase 1A (parallel, zero file overlap):
  02-gcp-hierarchy-region-guard   (lowering/gcp.rs + tests/gcp_lowering.rs)
  03-aws-audit-log-sink           (lowering/aws.rs + tests/aws_lowering.rs + Golden 05 + conformance)
  05-github-actions-ci-and-drift  (.github/workflows/ci.yml + schema-drift.yml)

Phase 1B (sequential after 1A):
  04-azure-member-level-exemptions (IR -> codegen -> lowering/azure -> sim/azure -> emit-tf/pulumi/alchemy)
  01-tofu-validate-and-azurerm-v5  (azurerm_management_group_policy_set_definition + scripts/verify-tf.sh)
```
