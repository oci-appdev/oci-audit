# CM11 V2 — Option B existing auditor policy (audit reference only)

**No changes to OCI or AD. Do not apply or extend any policy.** The authoritative design for this audit is Option B v1.3.2, [oci-appdev/scca PR #12](https://github.com/oci-appdev/scca/pull/12), merged 2026-12-09 at bebc7730cf0506a071b2bbb53f2404f2db7b61ab. The earlier mission-owner Compliance-Auditors design is superseded. Actual deployment is not verified.

The existing designed group is `'Default'/'OCI_Auditors'`; the single policy is `OCI-Auditors-ReadOnly`. These statements are shown ONLY as the comparison baseline, not instructions to create or update a policy:

```text
Allow group 'Default'/'OCI_Auditors' to inspect all-resources in compartment SCCA
Allow group 'Default'/'OCI_Auditors' to read instances in compartment SCCA
```

The IAM owner checks the actual policy and effective memberships, inherited grants and directory roles against the approved baseline. Flag deviations; do not remediate them. No tenancy-wide access is assumed.

## Evidence responsibility (split collection)

| Evidence | Existing authorized source |
|---|---|
| Visible SCCA workload metadata | Auditor Console; optional bounded SDK mode only if already authorized |
| Tenancy/root and ancestor policies, classic groups, Identity Domains SCIM | Existing authorized IAM owner |
| OSMH installed packages | Existing authorized service owner (read osmh-managed-instances is not in the auditor baseline) |
| Referenced image and volume metadata whose scope is unknown or outside SCCA | Existing authorized source owner |
| All remaining software/governance evidence | Existing approved owner exports and records |

No supplemental grant is requested. The limited SDK mode defers identity/policy, package and source metadata reads even if a principal might have them; it always returns exit 3. Owner evidence must be independently correlated. Full owner mode only uses already authorized read access and the explicitly approved scope. Report unavailable evidence as gaps.

Oracle's API-permission references (for evaluating existing access, NOT proposed additions): ListInstances requires INSTANCE_READ (read instances); GetImage requires INSTANCE_IMAGE_INSPECT (inspect instance-images); GetBootVolume requires VOLUME_INSPECT (inspect volumes); ListManagedInstanceInstalledPackages requires OSMH_MANAGED_INSTANCE_READ. Identity Domains directory access is separate. Scope and service availability require live review. See [core API permissions](https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/corepolicyreference_topic-Permissions_Required_for_Each_API_Operation.htm) and [OSMH permissions](https://docs.oracle.com/en-us/iaas/osmh/doc/policies-reference.htm).

See [Option B read-only audit](OPTION-B-READ-ONLY-AUDIT.md), [F07](AD-FEDERATION-VERIFICATION.md), [F08](AUDITOR-RBAC-VERIFICATION.md), and [F09](GOVCLOUD-ACCEPTANCE.md). No write probes, group assignment, new credentials, terminal enablement, federation changes or deployment. Missing permissions are audit findings, not change requests.

## Quota policy evidence (owner-side only)

Use existing authorized owner access to list quotas and retrieve their statements. Oracle documents ListQuotas as QUOTA_INSPECT and GetQuota as QUOTA_READ; these are permission requirements for review only, not proposed grants. See https://docs.oracle.com/en-us/iaas/Content/Identity/policyreference/quotaspolicyreference.htm. No quota or IAM updates. Auditor mode defers both policy surfaces.
