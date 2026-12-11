# F08 — Auditor RBAC and federated SDK verification

Status: implementation candidate; live acceptance NOT-RUN. This document does not grant access or authorize a production change.

## Preconditions

Complete the F07 directory and AD FS verification for the intended Compliance-Auditors role. Identify the actual approved user OCID, tenancy, region, identity domain, mapped group OCID, workload scope, image and boot-volume source compartments. Use the actual nonprivileged auditor, not an administrator, instance principal or service account. Confirm the allowed session duration and approved workstation. Obtain separate approval for tenancy-wide identity and ancestor-policy visibility; scope workload and source metadata reads independently.

## 1. User-bound session credentials

Use the organization's approved OCI browser-session issuance process with the dedicated auditor. Oracle documents session credential acquisition using its CLI; that is an operator-side prerequisite, not a collector dependency or collection call. CM11 performs collection exclusively with the official Python SDK. No token acquisition, refresh, browser launch, CLI invocation, or API-key fallback occurs in CM11.

The dedicated named local OCI config profile must reference its security_token_file, matching key_file, and tenancy. Protect the profile, token and private key as credentials. Do not share them or commit them. The collector loads the token and private key using the generated SDK SecurityTokenSigner and passes only the explicit region and signer to clients. An expected auditor OCID is operator-declared, not identity authentication.

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py --selfcheck
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  --auth security-token -p AUDITOR_SESSION \
  --expected-auditor-ocid '<APPROVED_USER_OCID>' \
  -r us-langley-1 -c '<APPROVED_WORKLOAD_COMPARTMENT_OCID>' \
  --inventory-only -o /restricted/evidence/cm11-f08
```

Use the actual region; confirm the displayed scope twice and type exact uppercase YES. The private scan plan records authentication mode, profile name, expected user OCID and PENDING-INDEPENDENT-REVIEW. Confirm the actual signer from OCI Audit service records, including principal OCID, time, operation and approved scope, with independent reviewer approval. Do not treat the profile name or declared OCID as proof of the signing principal. If the security token is invalid, expired or access denied, preserve the refusal/failure and obtain a new approved session externally; never switch to a more privileged profile. Some Identity Domains endpoints may not accept the same user session or may require separate directory grants; prove this in the approved realm.

Oracle references:
- https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/clitoken.htm
- https://docs.oracle.com/en-us/iaas/tools/python/latest/api/signing.html

## 2. Proposed read-only permission baseline

These are minimum documented service permissions to validate, not deployed or guaranteed effective grants. Do not duplicate inherited grants. Check actual conditions, ancestor policies, domain roles and additional memberships. Review exact compartments and use approved change process if a grant is missing.

| SDK operation | Proposed permission baseline | Boundary |
|---|---|---|
| get_compartment, list_compartments | inspect compartments | Approved tenancy inventory |
| list_policies | inspect policies (POLICY_READ) | Approved root and ancestors |
| list_users, list_groups, list_user_group_memberships | inspect users and groups | Classic IAM tenancy |
| list_dynamic_groups | inspect dynamic-groups | Classic IAM tenancy |
| list_domains | inspect domains | Approved directory discovery |
| SCIM list_users, list_groups, list_dynamic_resource_groups | Validate minimal directory-specific read permission separately | Each approved domain; no broad domain admin |
| list_instances | read instances (INSTANCE_READ) | Workload compartment; assess compute-cluster dependency if applicable |
| get_image | inspect instance-images (INSTANCE_IMAGE_INSPECT) | Referenced image compartment |
| get_boot_volume | inspect volumes (VOLUME_INSPECT) | Referenced boot volume compartment |
| list_managed_instances, list_managed_instance_installed_packages | read osmh-managed-instances | Workload compartment |
| list_software_sources | inspect osmh-software-sources | Approved scope |
| list_managed_instance_groups | inspect osmh-managed-instance-groups | Approved scope |
| list_lifecycle_environments | inspect osmh-lifecycle-environments | Approved scope |
| list_scheduled_jobs | inspect osmh-scheduled-jobs | Approved scope |
| list_container_repositories, list_container_images | inspect repos | Approved scope |

Use [IAM-POLICIES.md](IAM-POLICIES.md) for candidate policy syntax. References:
- https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/corepolicyreference_topic-Permissions_Required_for_Each_API_Operation.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/iampolicyreference.htm
- https://docs.oracle.com/en-us/iaas/osmh/doc/policies-reference.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/registrypolicyreference.htm

## 3. Acceptance sequence

1. Verify AD/OCI membership, signed identity mapping and actual auditor login, F07.
2. Verify session credential use, independent Audit principal correlation, and no privileged identity substitution.
3. Compare every required read surface with owner-approved known-object inventory, including pagination and scope boundaries. A successful empty list is not sufficient if objects are expected; a denied call is not an empty inventory. Record request IDs where available and correlate successful operations via approved OCI Audit records.
4. Check the existing auditor group and all other memberships, identity domain roles, inherited policies, conditions and effective privilege review. Verify absence of write grants for software installation, instance provisioning, volume mutation, registry publication, policy/group changes and deployment. No production mutation probe; use approved nonproduction negative tests only if expressly authorized.
5. Validate invalid/expired session, access denial, scope refusal and wrong profile handling without disclosing credential contents. Do not change production policy solely to simulate failure.
6. Obtain owner and independent reviewer sign-off using the evidence template. Each row starts NOT-RUN. Record exact region, scope, test principal, run/commit, observed result, evidence reference and approval. Resolve all missing authorization/visibility with IAM owner; separately approved exports are not proof of auditor SDK access.
7. Proceed to F09 live GovCloud collector acceptance only after F07/F08 gates are approved. PR #3 remains draft; live known-object comparison and scheduled-job migration approval are mandatory merge gates. No ATO compliance claim follows automatically.

No live credential or actual user identity evidence has been accessed by this implementation.
