# F07 — Option B AD federation evidence verification

**READ ONLY — NOT RUN.** The controlling design is [SCCA Option B v1.3.2, PR #12](https://github.com/oci-appdev/scca/pull/12), merged 2026-12-09 at bebc7730cf0506a071b2bbb53f2404f2db7b61ab. Default domain, OCI_Auditors group, OCI-Auditors-ReadOnly policy. The previous jvnstudio/scca mission-owner Compliance-Auditors design does not govern this audit. No actual deployed group DN, SID, GUID, mapping, identity, sign-in or Bridge state has been verified.

## Existing evidence only

| ID | Check | Acceptance evidence |
|---|---|---|
| F07-01 | Source AD group | Actual source group immutable IDs, approved owner and existing membership export |
| F07-02 | OCI destination | Default domain and exact OCI_Auditors group identifiers; immutable user correlation |
| F07-03 | Existing synchronization | Current Bridge status, filters, applicable sync/identity controls and historical logs; no configuration changes |
| F07-04 | Console sign-in | Existing approved auditor sign-in evidence, applicable Auditors-PIV MFA and approved network restriction; no new access |
| F07-05 | Membership comparison | Timestamp-aligned AD/OCI membership evidence with differences reviewed |
| F07-06 | Historical removal/revocation | Existing approved logs/records and SLA; if absent, record gap; do not remove or add a user for testing |
| F07-07 | Negative privilege boundary | Existing effective-access review, no mutation probe |
| F07-08 | Approved access path | Console-first is baseline; separate evidence of approved SDK path only if already permitted; otherwise reviewer-approved NOT-APPLICABLE for SDK path, not PASS |
| F07-09 | Independent acceptance | Actual identity and scope reviewed; evidence hashes and owner/reviewer decision |

AD/Bridge, AD FS and OCI IAM owners supply existing authorized exports/logs and current observed metadata. Use official SDK list/get checks for OCI owner-side collection where already authorized; do not treat an owner session as auditor access. Do not obtain new credentials, modify AD memberships, provision identities, enable JIT, change MFA/rules, change federation, install Bridge, or change any OCI resources. No raw assertions, tokens or secrets in evidence.

Option B is Console-first and does not authorize terminal/Cloud Shell access by itself. The optional bounded SDK mode is conditional on a separately established existing approved path. See [Option B read-only audit](OPTION-B-READ-ONLY-AUDIT.md). Use federation-verification-template.csv; all nine rows remain NOT-RUN. F07 cannot close without independent live/observed evidence and approval.
