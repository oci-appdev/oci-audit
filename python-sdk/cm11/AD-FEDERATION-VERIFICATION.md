# F07 — AD-to-OCI auditor federation verification

Status: DESIGN VERIFIED; LIVE ACCEPTANCE PENDING. This is an execution runbook, not a completed federation test. No AD, OCI, IdP, Bridge, MFA, or policy changes were performed.

## 1. Verified SCCA design baseline

Source repository: jvnstudio/scca, immutable commit 5001da3e41cf1da0bca1cf00cf582bf003b01da1.

| Design fact | Source |
|---|---|
| Compliance-Auditors is the intended nonprivileged compliance evidence role, source ON_PREM_ACTIVE_DIRECTORY | [Stack 02 AD group manifest](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/2_oci-scca-identity-foundation-orm/ad-group-manifest.csv) |
| Security-Auditors is a separate security visibility role; do not add it as a workaround | Same manifest |
| OCI group principal is the deployed identity-domain name followed by /Compliance-Auditors | [Stack 03 locals](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/3_oci-scca-iam-access-policies-orm/locals.tf) |
| Production provisioning mode is AD_SYNC; all five JIT provisioning/update/group toggles are false | [Stack 04 Terraform](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/4_oci-scca-federation-authentication-orm/main.tf) and [variables](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/4_oci-scca-federation-authentication-orm/variables.tf) |
| SAML NameID correlates to unique primary email; AD/Bridge synchronization supplies users and groups, not SAML claims | [Stack 04 runbook](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/4_oci-scca-federation-authentication-orm/ADFS_FEDERATION_RUNBOOK.md) and [claims contract](https://github.com/jvnstudio/scca/blob/5001da3e41cf1da0bca1cf00cf582bf003b01da1/4_oci-scca-federation-authentication-orm/adfs-claims-contract.csv) |

These are design sources, not deployed Terraform state or live directory data. The exact AD distinguished name, SID, GUID, synchronization mapping, OCI domain OCID/group OCID, deployed IdP and actual membership are unverified. Do not derive the distinguished name or assume the example domain name is production.

## 2. Operator responsibilities

- AD/Bridge owner: confirm exact source group, synchronized population, inclusion filters, nested group handling, last successful synchronization, failures and removal latency.
- AD FS owner: confirm approved relying party, unique email correlation, sign-in policy and required MFA; no changes to claims, trust, JIT or publication.
- OCI IAM owner: confirm deployed domain and group OCIDs, user identity, effective inherited policies, domain roles and applicable group memberships.
- Auditor/ISSO: approve scope, independently witness evidence and disposition discrepancies.
- Test coordinator: use a dedicated approved nonprivileged auditor identity. Any membership changes must use an approved change ticket, authorized owners and an approved test environment; no production write probes.

## 3. Execution checklist (all initially NOT-RUN)

| ID | Test | Pass condition / evidence |
|---|---|---|
| F07-01 | Resolve source AD group | Exact GUID/SID/DN and approved AD group owner match the manifest; current AD membership export includes timestamp, direct/nested distinction and reviewer |
| F07-02 | Resolve OCI destination | Exact tenancy/domain/group OCIDs, SCIM ID, group source/mapping, user OCID and AD-to-OCI immutable identity correlation recorded; no ambiguous duplicate users/groups |
| F07-03 | Verify sync and provisioning | AD_SYNC actually deployed; recent successful Bridge synchronization, filters, latency and exceptions documented; all five JIT switches false; no shadow user or ungoverned group mapping |
| F07-04 | Verify positive federated login | Approved auditor test identity signs in via expected IdP, MFA evidence and primary-email NameID correlation verified; OCI user resolves to the intended mapped group; no unexpected privilege groups or domain roles |
| F07-05 | Compare membership | Reconcile timestamp-aligned AD authoritative export, synchronization results and OCI direct/nested membership export using immutable identifiers; all differences explained and approved; stale or unresolved memberships remain open |
| F07-06 | Verify removal/revocation | In approved test environment only, AD owner executes authorized removal test; witness sync and fresh sign-in/access review; prove removal by configured SLA; existing session/token expiry or revocation checked separately; no assumed immediate revocation |
| F07-07 | Verify negative boundary | Test identity lacks installer/admin/deployment privileges by policy and domain-role review; authorized sandbox tests only if separately approved; no production mutations |
| F07-08 | Bind SDK identity | F08 must demonstrate the actual mapped auditor principal using a supported signed SDK authentication path; do not substitute an admin profile or instance principal for a federated-user test |
| F07-09 | Owner and ISSO acceptance | All tests witnessed, evidence references and hashes retained, exceptions resolved or formally accepted; sign-off from AD/Bridge owner, IAM owner and reviewer |

## 4. Read-only collection and evidence

AD owners export approved group and membership data from their directory tools using exact immutable IDs. Do not export credentials, raw SAML assertions, tokens, private keys, full directory dumps or unrestricted personal data. Document direct versus nested membership explicitly. Store restricted outputs outside Git.

For OCI-side evidence, use the existing official OCI SDK Task 13 collector after independently approving its wider federation scope:

```bash
python3 ia02-01-federation-configuration.py --selfcheck
python3 ia02-01-federation-configuration.py -r us-langley-1 -o /restricted/evidence/f07
```

Use the approved region and supported IAM-owner profile as appropriate. Inspect the complete plan and exact YES gate. Task 13 captures IdP/JIT facts and mapping counts, not a complete external AD membership export; it does not replace owner verification. The Task 13 collector's own evidence/reconciliation requirements are separate from F07.

For CM11, inspect identity_membership.csv, iam_policy_statements.csv and scan_plan.json from the approved run. Match the actual group OCID, not merely the display name. CM11 reports candidate grants, not effective permissions.

### F08 authentication blocker

The shared lib/oci_audit_sdk.py currently supports config/API key, instance principal and resource principal; it does not expose security-token/session-token authentication for federated users. An OCI console sign-in alone does not prove SDK access. Confirm an approved user-bound SDK signing method with IAM owners. If short-lived security-token support is required, implement and verify it as a separate F08 change before the live auditor run. Do not issue new long-lived API keys or change federation to bypass this gate.

## 5. Policy differences to verify in F08

Stack 03 Compliance-Auditors grants inspect all-resources, read audit-events, inspect policies, read log-groups and inspect tag-namespaces under the SCCA home tree. It does not explicitly grant read osmh-managed-instances, read instance-images, or tenancy-wide/domain directory access. Scoped inspect volumes may already be covered by inspect all-resources in the same tree. Cross-compartment source metadata and ancestor/tenancy/domain visibility must be reviewed separately. Do not grant manage/use or broaden the auditor role automatically. See IAM-POLICIES.md for proposed read-only access.

## 6. Acceptance record

Use federation-verification-template.csv in restricted storage; all test rows start NOT-RUN. Attach exact evidence references, capture times, SHA-256 hashes and owner/reviewer decisions. An approved design, mock CI, console sign-in, or successful IAM-owner collection is not proof of the actual auditor's effective access. F07 stays open until witnessed live evidence and sign-off. F08 and F09, including explicit scheduled-job migration approval, remain mandatory merge gates for PR #3.

## F08 implementation update (2026-12-11)

The previously identified missing authentication mode is addressed in the CM11 branch by opt-in security-token support. See [F08 RBAC runbook](AUDITOR-RBAC-VERIFICATION.md). Actual session issuance, signer identity, all service reads and effective access remain unverified. Oracle's operation reference requires read instances for ListInstances and only inspect instance-images for GetImage; the F08 runbook supersedes the earlier proposed image-read/instance-inspect assumptions.
