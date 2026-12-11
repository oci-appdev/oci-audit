# CM11 V2 — proposed least-privilege auditor IAM policy

Not deployed. The intended AD-sourced compliance role is `Compliance-Auditors` per the pinned SCCA design; its actual deployed AD and OCI immutable identifiers and membership are not verified. Replace placeholders only after IAM owner verifies the existing federation mapping. The OCI group name is not an AD group name. Do not grant manage/use, broad domain administrator roles, or installer entitlements.

## Candidate OCI policies

The following examples are a starting point for a dedicated auditor group. Review the tenancy's supported policy syntax, compartment paths, cross-compartment image access and domain visibility before deployment. Repeat compartment-specific statements for the approved workload scope. Identity discovery across all visible compartments is an explicit, separately approved collection boundary.

```text
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect compartments in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect policies in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect users in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect groups in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect dynamic-groups in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect domains in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to read instances in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect instance-images in compartment <IMAGE_COMPARTMENT>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect volumes in compartment <BOOT_VOLUME_COMPARTMENT>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to read osmh-managed-instances in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect osmh-managed-instance-groups in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect osmh-software-sources in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect osmh-lifecycle-environments in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect osmh-scheduled-jobs in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect repos in compartment <WORKLOAD>
```

These are candidate examples, not a verified complete policy bundle. IAM classic membership listing and SCIM users/groups must be validated using the actual principal. Do not assume OCI control-plane policies authorize directory reads; use approved minimal domain access or a separately authorized evidence export. An auditor's existing inherited privileges must also be reviewed. Avoid granting read repos when only list operations are required: inspect covers both registry list operations. OSMH package inventory requires read osmh-managed-instances, not merely inspect. Some image access may require a separate approved scope.

References:
- https://docs.oracle.com/en-us/iaas/osmh/doc/policies-reference.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/registrypolicyreference.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/policyreference.htm
- https://docs.oracle.com/en-us/iaas/Content/Identity/policieshow/Verbs.htm

Record exact AD group SID/GUID/DN, identity provider, OCI domain/group OCID, signed mapping approval, effective access review, positive list/get evidence, and independently reviewed negative write-access evidence. Do not attempt production mutation to test denial. Keep these records out of public Git.

F05: verify the auditor's approved Identity Domains directory read access to SCIM `list_dynamic_resource_groups` in every in-scope domain. Classic `inspect dynamic-groups` does not by itself establish this access. F04 uses GetBootVolume for lineage; Oracle's core IAM reference specifies VOLUME_INSPECT, covered by inspect volumes. Scope to authorized boot-volume compartments; test cross-compartment references. See [IMAGE-DISPOSITIONS.md](IMAGE-DISPOSITIONS.md).

## F07 design baseline

The pinned Stack 03 policy grants inspect all-resources, read audit-events, inspect policies, read log-groups and inspect tag-namespaces in the SCCA home tree. Do not duplicate already-effective inspect privileges; verify F08 gaps for instance/package reads and authorized directory/ancestor/source visibility. See [AD-FEDERATION-VERIFICATION.md](AD-FEDERATION-VERIFICATION.md) for source references and acceptance.

## F08 API-permission refinement

Oracle core IAM reference identifies ListInstances as INSTANCE_READ and GetImage as INSTANCE_IMAGE_INSPECT. GetBootVolume remains VOLUME_INSPECT. Inspect all-resources in the SCCA home tree can cover image/volume metadata there, but not all instance/package reads. Check applicable compute-cluster dependencies and source compartment scope separately. See [RBAC verification](AUDITOR-RBAC-VERIFICATION.md) and https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/corepolicyreference_topic-Permissions_Required_for_Each_API_Operation.htm. No grant is deployed by this PR.
