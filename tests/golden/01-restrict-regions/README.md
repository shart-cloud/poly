# Golden 01: `restrict_regions`

## Scenario
Clean 1:1 multi-cloud baseline restricting cloud API/resource creation to approved US and EU regions across AWS, Azure, and GCP, plus a second overlapping GCP policy on the `prod` folder to exercise deterministic GCP list-constraint intersection.

## What Is Exercised
- **AWS**: Service Control Policies (`SERVICE_CONTROL_POLICY`) using `NotAction` over the live-verified `SchemaPack.aws.globalServicePrefixes` list (`budgets:*` .. `waf:*`), `StringNotEquals` on `aws:RequestedRegion`, and structural `ArnNotLike` break-glass exclusion (`arn:aws:iam::*:role/OrgBreakGlass*`).
- **Azure**: Built-in `Allowed locations` policy referenced by verified GUID `e56962a6-4747-49cd-b67b-bf8b01975c4c` with verified parameters `effect: "Deny"` and `listOfAllowedLocations`.
- **GCP**: Managed list constraint `constraints/gcp.resourceLocations`:
  - At `organizations/123456789` (`root`): `["in:europe-west1-locations", "in:us-east1-locations", "in:us-west2-locations"]`.
  - At `folders/987654321` (`prod`): `restrict-regions-prod-us-eu` (`{us-east1, us-west2, europe-west1}`) intersected with `restrict-regions-prod-data-residency` (`{us-east1, europe-west1, asia-southeast1}`) deterministically merges into a single `GcpOrgPolicy` allowing `["in:europe-west1-locations", "in:us-east1-locations"]`.
- **Fidelity**: `preventive_full` across all three clouds.

## Reference Clock
`2026-12-02T00:00:00Z`
