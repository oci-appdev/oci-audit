# CM11 V2 — Auditor test plan

Status: proposed test plan; no tenancy policy, AD membership, role or federation change has been made.

## Identity and access

Confirm the actual deployed mapping for the SCCA design's `Compliance-Auditors` group with directory and OCI IAM owners. SCCA design requires AD_SYNC, not JIT; see [F07 runbook](AD-FEDERATION-VERIFICATION.md). Record its exact group name/identifier, mapped OCI identity domain/group, federation rules, scope, reviewer, and test account. Do not assume any particular existing group name. Do not assign Administrators or an installer group. Use a dedicated test auditor and approved least-privilege read access. OCI access and Identity Domains directory access are separate boundaries; verify both and avoid broad identity-domain administrator roles.

Review these generated read calls with the IAM owner and derive the minimal policy statements for the actual realm and service availability:

| Surface | Operations |
|---|---|
| Scope and inherited policies | get_compartment, list_compartments, list_policies |
| Classic IAM | list_users, list_groups, list_user_group_memberships, list_dynamic_groups |
| Identity Domains | list_domains; SCIM list_users/list_groups/list_dynamic_resource_groups |
| Compute and boot volume lineage | list_instances, get_image, get_boot_volume |
| OSMH | list_managed_instances, list_managed_instance_installed_packages, list_software_sources, list_managed_instance_groups, list_lifecycle_environments, list_scheduled_jobs |
| OCIR | list_container_repositories, list_container_images |

These are required evidence reads, not a deployable IAM policy. Validate permission mappings against Oracle IAM documentation, your identity domain configuration and approved SCCA policy catalog. Some reads are tenancy or domain-wide, including ancestors of workload targets. Review whether the auditor is allowed that visibility; if not, mark coverage incomplete and request a separately authorized evidence export.

## Acceptance checklist

1. Confirm federated test user signs in and resolves to only the expected auditor groups; retain approved group mapping evidence.
2. Confirm permitted list/get operations across the approved region and scope; compare known objects with inventory, and record the exact run, commit and request IDs.
3. Verify prohibited write permissions through policy review, a sandbox or authorized negative test plan. Do not attempt production changes merely to test denial.
4. Exercise scope refusal, incorrect OCID, wrong approval value, denied API, empty successful API, and SCIM pagination. Confirm no workload calls/evidence on refusal, and exit 3 with structured gaps on failure.
5. Reconcile authorized installers, approved software and restricted lists; obtain effective-access review, manual host/OKE evidence and ISSO/CCB sign-off.

F02–F05: verify known review gaps produce review_gaps.csv and summary counts without false API errors; terminated instances do not enter current software inventory. A boot-volume launch must retain its source OCID and unknown provenance. Ambiguous image 404 must remain a failed collection read, not a confirmed deletion. Verify domain dynamic group rules by qualified name and OCID, independently review actual resource membership.

## F04 follow-up and mandatory merge gate

Validate GetBootVolume using inspect volumes in the approved source compartment; test known image-derived boot volumes, missing image ID, denied volume read, confirmed deleted source, ambiguous 404 without disposition, and non-404 denial despite a disposition. Compare against owner-approved source evidence and retain original 404 details. F09 live GovCloud validation with the actual auditor identity, known-object comparison, and explicit approval of legacy job migration is mandatory before merging PR #3. See [IMAGE-DISPOSITIONS.md](IMAGE-DISPOSITIONS.md).

F07: use the nine-test federation-verification-template.csv record and verify the actual auditor's user-bound SDK authentication. F08 adds opt-in session-token authentication to CM11; validate actual signer identity independently using the F08 procedure. No administrative credential substitution.

F08: [auditor RBAC verification](AUDITOR-RBAC-VERIFICATION.md) and `auditor-rbac-verification-template.csv` require actual user-bound signed SDK calls, all read surfaces and negative effective-access review. No production mutation tests. F09 is still blocked until F07/F08 acceptance.

F09: follow [GOVCLOUD-ACCEPTANCE.md](GOVCLOUD-ACCEPTANCE.md) and `f09-acceptance-template.csv` for the exact release candidate, independent known-object inventory, live scope, evidence integrity, migration and sign-off. All 19 rows start NOT-RUN. Do not mark the live gate complete on the basis of documentation or mocks.
