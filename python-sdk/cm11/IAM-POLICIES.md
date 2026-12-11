# CM11 V2 — proposed least-privilege auditor IAM policy

Not deployed. The actual on-prem AD group and mapped OCI group are not known. Replace placeholders only after IAM owner verifies the existing federation mapping. The OCI group name is not an AD group name. Do not grant manage/use, broad domain administrator roles, or installer entitlements.

## Candidate OCI policies

The following examples are a starting point for a dedicated auditor group. Review the tenancy's supported policy syntax, compartment paths, cross-compartment image access and domain visibility before deployment. Repeat compartment-specific statements for the approved workload scope. Identity discovery across all visible compartments is an explicit, separately approved collection boundary.

```text
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect compartments in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect policies in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect users in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect groups in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect dynamic-groups in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect domains in tenancy
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to inspect instances in compartment <WORKLOAD>
Allow group '<DOMAIN>'/'<AUDITOR_GROUP>' to read instance-images in compartment <IMAGE_COMPARTMENT>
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

Record exact AD group ID, identity provider, OCI domain/group OCID, signed mapping approval, effective access review, positive list/get evidence, and independently reviewed negative write-access evidence. Do not attempt production mutation to test denial. Keep these records out of public Git.

F05: verify the auditor's approved Identity Domains directory read access to SCIM `list_dynamic_resource_groups` in every in-scope domain. Classic `inspect dynamic-groups` does not by itself establish this access. F04 uses GetBootVolume for lineage; Oracle's core IAM reference specifies VOLUME_INSPECT, covered by inspect volumes. Scope to authorized boot-volume compartments; test cross-compartment references. See [IMAGE-DISPOSITIONS.md](IMAGE-DISPOSITIONS.md).
