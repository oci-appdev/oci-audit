# CM11 Option B read-only split evidence — controlling decision (2026-12-11)

**Do not change anything in OCI or AD. This is a check-and-list audit only.** Option B v1.3.2, [SCCA PR #12](https://github.com/oci-appdev/scca/pull/12), merged December 9, 2026 at bebc7730cf0506a071b2bbb53f2404f2db7b61ab, supersedes the older jvnstudio/scca mission-owner Compliance-Auditors design for this audit. The repository design is not proof of deployed state.

## Authority and baseline

- OCI identity domain Default, group OCI_Auditors, policy OCI-Auditors-ReadOnly.
- Designed baseline: `Allow group 'Default'/'OCI_Auditors' to inspect all-resources in compartment SCCA` and `Allow group 'Default'/'OCI_Auditors' to read instances in compartment SCCA`.
- Console-first, approved PIV/CAC and network boundary. Do not enable terminal access, Cloud Shell, API keys, auth tokens, group memberships, federation settings, policy statements or any other cloud changes. Check existing configuration only. No extra grants requested.
- Split collection (reviewer's option b). Existing authorized IAM/service owners run SDK list/get checks for the global directory/policy and package/source evidence that is unavailable to the auditor. They may run the complete collector under their existing authorized read scope. The auditor reviews restricted evidence in the approved channel and verifies visible workload information in Console. Do not supply an administrator credential to an auditor or conflate owner evidence with auditor access.
- If an approved operator already has an explicitly authorized SDK session path for this role, the optional bounded mode may be used to check workload inventory. The merged Option B console-only acceptance does not establish that authorization. No session issuance command or policy change is part of this audit. Cloud Shell delegation is not supported. If the path is not approved or supported, use Console evidence; mark SDK auditor path NOT-APPLICABLE with owner/reviewer rationale, not PASS.

## Optional restricted SDK workload check

Only after existing authorization is verified. A dedicated named security-token profile references a pre-existing token/key. The local JWT subject must equal the expected OCID, exp must allow at least 15 minutes before starting (checked again after approval); these are unverified local claims, not authenticated identity proof. OCI service signature validation and independent identity evidence remain required. No refresh, fallback, or credential acquisition. Long runs can still expire; retain incomplete output and rerun only within approved existing access.

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  --option-b-workload-only --scca-root-ocid '<APPROVED_SCCA_ROOT_OCID>' \
  -c '<APPROVED_WORKLOAD_OCID>' -r us-langley-1 \
  --auth security-token -p AUDITOR_SESSION \
  --expected-auditor-ocid '<APPROVED_USER_OCID>' \
  --inventory-only -o /restricted/evidence/cm11-option-b
```

Replace placeholders and region with independently approved actual values. Discovery is read-only within the supplied active SCCA root subtree; selected exact workload compartment must be discovered there. This is inventory-only; no tenancy-wide identity, SCIM, ancestor policy, installed-package or referenced image/boot-volume lookup. Those surfaces are explicitly DEFERRED-OWNER-EVIDENCE with review gaps. Referenced launch identifiers are not verified lineage. Other list operations can still be denied and must be reported honestly. A limited run always returns 3 (partial audit or incomplete collection); no false complete result. The expected outputs contain empty identity/policy CSVs by design, not proof of absence. Independently compare discovered scope against the approved reference. No automatic cross-role merge or signed-off control result.

## Owner-side full audit

An existing authorized owner runs the original full collector using an existing approved config, instance or resource principal, only after checking the complete scope and existing authorization. Do not create a credential, change a policy, assign a group, broaden scope, or run a write test to make it pass. If access is not already available, report the exact gap and collect an existing approved export where available. Full runs retain normal exit semantics. Keep owner and auditor evidence separately labeled by actual principal, exact scope, capture time, source hashes and independent review. Signed current organization inputs are required for reconciliation; never treat an absence of evidence as an approval.

## Release and ATO

F07 verifies actual Default/OCI_Auditors mapping, existing synchronization/sign-in controls and membership using existing evidence, not a live membership-change experiment. F08 verifies the baseline, effective-access review and existing approved read paths, not all APIs under the auditor. F09 compares known objects from owner and auditor evidence, records remaining gaps and obtains independent acceptance of the exact candidate. No change or cutover of any OCI/AD resource, policy, user, scheduled job or configuration is in scope. Legacy job migration is a review-only release gate; an operator with separate authorization may decide later. Keep PR #3 draft; live evidence absent. No ATO claim.

## Technical-control evidence clarification

Primary controls are IAM policy and compartment quota policy statements. Existing authorized owner provides both. Optional Option B workload-only mode defers quota statements as well as IAM; no additional permission is requested. The policy-only mode is for existing authorized owners, not the baseline auditor.
