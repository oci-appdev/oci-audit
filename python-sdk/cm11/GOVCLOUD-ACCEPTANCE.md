# F09 — GovCloud acceptance and ISSO evidence handoff

**Status: preparation complete; execution NOT-RUN; merge BLOCKED.** This runbook is a proposal for an authorized operator, not evidence of a live run, an ATO decision, or permission to change production. The corrective backlog F01–F09 remains 6/9 (67%); F07 and F08 have implementation/design packages but require live approval. F09 is a mandatory merge gate for draft PR #3.

## 1. Entry criteria and separation of duties

| Gate | Responsible owner | Required before advancing |
|---|---|---|
| Exact release candidate | Development/reviewer | Immutable commit, clean checkout, pinned SDK, successful exact-candidate CI and independent diff review |
| F07 federation | AD/Bridge, AD FS and OCI IAM owners | Approved Compliance-Auditors mapping, actual immutable identities, sync and revocation results, MFA and independently witnessed sign-in |
| F08 auditor RBAC | OCI IAM owner and independent reviewer | Approved read permissions, actual user-bound SDK signer and Audit correlation, known-object checks across the relevant service surfaces and effective-access review |
| Live scope | System owner/ISSO | Exact approved tenancy, region, workload targets, global identity catalog, ancestors and referenced source compartments; separately approve any sensitive data boundary |
| Evidence storage | Evidence custodian | Approved restricted location, access/retention controls, run identifier, source register, SHA-256 and sign-off process |
| Cutover | Operations owner | Inventory of legacy callers, reviewed migration and rollback plan; no silent command or scope conversion |

Design references: [F07](AD-FEDERATION-VERIFICATION.md), [F08](AUDITOR-RBAC-VERIFICATION.md), [IAM policies](IAM-POLICIES.md), [migration](MIGRATION.md). Do not substitute an administrator or service principal for the federated auditor test. If an entry criterion fails, record BLOCKED and stop. Scope-discovery calls may precede the final YES; authorize that read-only discovery separately.

## 2. Exact candidate and test preparation

Use the approved GovCloud workstation and a dedicated named session profile obtained through the enterprise-approved process. Do not store session credentials in the evidence directory. Download the candidate into a separate checkout, verify the approved full commit SHA, inspect the working tree for changes, and install the pinned requirements in an approved isolated environment.

~~~bash
git fetch origin
git checkout --detach <APPROVED_FULL_COMMIT_SHA>
git rev-parse HEAD
git status --porcelain
python3 -m pip install -r requirements-oci-sdk.txt
python3 python-sdk/cm11/tests/verify_sdk_surface.py
python3 python-sdk/cm11/cm11-01-software-installation-control.py --selfcheck
python3 python-sdk/cm11/tests/test_cm11_v2.py
bash tests/run.sh
~~~

Do not execute placeholder commands verbatim. Record actual commit, SDK version and CI run links; if any code, workflow, auth or scope changes after approval, reassess and rerun the applicable gates. The earlier F08 code and documentation head dea14456884cced82408f01a033dc760bf59e340 passed both workflow runs 48823442566 and 48823442602. This is not a substitute for exact candidate CI or live evidence.

Build the independently approved known-object reference before the scan, covering all in-scope compartments and services, including empty compartments. Use exact immutable resource identifiers and expected lifecycle states, image and volume lineage, OSMH package sources and versions, container image digests, policy attachment scopes, and identity domain/group identifiers. Do not use the collector output itself as the independent reference. Capture source, timestamp and reviewer. Compare the same region, identity and observation window; changes during collection must be explained using authoritative records.

## 3. Controlled pilot, then each approved scope

Start with one representative approved workload compartment containing known assets. Use the actual region, user OCID and compartment OCID; us-langley-1 is only an example. Perform F07/F08 witnessed read checks using the exact candidate before proceeding. Do not invoke production mutation APIs even to test denial.

~~~bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  --auth security-token \
  -p AUDITOR_SESSION \
  --expected-auditor-ocid '<APPROVED_USER_OCID>' \
  -r us-langley-1 \
  -c '<APPROVED_WORKLOAD_COMPARTMENT_OCID>' \
  --inventory-only \
  -o /restricted/evidence/cm11-f09/pilot
rc=$?
printf 'Collector exit code: %s\n' "$rc"
~~~

Run only after reviewing the printed scope, identity boundary, ancestors, source lookup boundary and inputs. Confirm each required exact OCID twice and type uppercase YES. Capture the actual exit code separately from console transcript; restrict the transcript and redact credentials. Exit 1 means startup/refusal; exit 3 means incomplete collection; exit 0 means technical collection completion, NOT control compliance. An expired token or denied API must never trigger credential fallback.

Compare pilot results with the reference inventory, then repeat for every explicitly authorized region and workload scope with the appropriate fresh approved session. A tenancy-wide selection includes the root and all discovered active compartments: do not select it merely for convenience. Validate the discovered scope against the independent register; successful visible-only discovery is not proof that all expected compartments were visible. Do not broaden access to make the collector pass.

## 4. Acceptance matrix

Use f09-acceptance-template.csv; all tests start NOT-RUN. For each applicable scope, create a separate record (test ID plus scope and run reference). Use PASS, FAIL, BLOCKED, or NOT-RUN. A genuinely inapplicable scenario must have an owner-approved NOT-APPLICABLE rationale and independent evidence; it cannot replace a mandatory gate. A scenario absent from live inventory may be exercised in an approved test environment plus mock regression; never create, delete or terminate production resources for testing.

| ID | Test | Expected result |
|---|---|---|
| F09-01 | Release candidate | Exact commit, SDK pin, self-check, CI and regression passed |
| F09-02 | F07 acceptance | AD/OCI identity mapping and actual sign-in independently approved |
| F09-03 | F08 acceptance | Actual principal and effective read-only RBAC independently approved |
| F09-04 | Approved scope | Every known expected compartment/domain visible and in the approved plan; no unauthorized workload scope |
| F09-05 | Refusal | Incorrect OCID or final approval refuses without workload collection or evidence output; use authorized safe test |
| F09-06 | Compute inventory | Exact known current Compute resources and lifecycle matches; terminating/terminated excluded from current inventory |
| F09-07 | Image/volume lineage | Known launch and boot-volume image identifiers match; unresolved lineage explicitly flagged |
| F09-08 | Deleted/unreadable image | Unapproved 404 remains error; only valid owner-reviewed exact disposition reclassifies it; preserve original response and provenance gap |
| F09-09 | OSMH inventory | Known enrolled hosts, packages, sources, groups, environments and jobs reconciled; unmanaged or unknown provenance recorded as gaps |
| F09-10 | Registry inventory | Known repositories/images/digests match; availability not misrepresented as deployment |
| F09-11 | IAM and directory | Classic/domain members and dynamic rules, ancestor grants, quoted principal matching and ambiguity handling compared to owner-approved source |
| F09-12 | Pagination and empty results | Complete known-object counts; genuinely empty successful reads distinguished from denial |
| F09-13 | Failed/expired access | Failure retained and exit 3 (or startup 1 before collection); no fallback, no false clean inventory |
| F09-14 | Authoritative inputs | Signed current installer/software/restriction lists bound to recorded hashes; disposition file separately validated if supplied |
| F09-15 | Reconciliation | Candidate entitlement, approval and restriction findings agree with independent reference; restricted/prohibited match takes priority |
| F09-16 | Evidence integrity | Expected artifacts present, private permissions verified, immutable evidence index/hashes reviewed; no credential material |
| F09-17 | Full scope coverage | All approved regions/scopes reconciled, zero unresolved technical errors or identity gaps in accepted final collection runs |
| F09-18 | Safe cutover | All scheduled jobs and consumers inventoried and accepted, test migration completed, rollback approved |
| F09-19 | Independent live acceptance | System owner, IAM owner, independent reviewer and ISSO approve exact release candidate and restricted evidence reference |

Use a read-only independent Audit record review to correlate actual principal and observed operations. The operator-declared expected auditor OCID in scan_plan.json is not authenticated proof. Record API request IDs when available; correlate successful operations using time, exact principal, operation and scope. If a service does not emit sufficiently attributable audit events, document alternate owner-approved evidence and review it independently.

## 5. Final reconciliation

After the inventory pilot, obtain the authoritative lists from their owners using the generated templates. Confirm signatures, approval dates, expirations, scope and exact policy references outside the collector. Never populate an approval from the observed inventory without an actual approval. Use current approved deletion dispositions only where independently substantiated.

~~~bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  --auth security-token -p AUDITOR_SESSION \
  --expected-auditor-ocid '<APPROVED_USER_OCID>' \
  -r us-langley-1 -c '<APPROVED_WORKLOAD_COMPARTMENT_OCID>' \
  -u /restricted/approved/cm11-authorized-installers.csv \
  -a /restricted/approved/cm11-approved-software.csv \
  -x /restricted/approved/cm11-restricted-software.csv \
  -o /restricted/evidence/cm11-f09/final
rc=$?
printf 'Collector exit code: %s\n' "$rc"
~~~

If applicable, add --image-dispositions with the independently approved current file described in IMAGE-DISPOSITIONS.md. Retain source snapshots and hashes and rerun all affected scope approvals if anything changes. Exit 0 must be paired with complete expected scope, zero unresolved collection errors and candidate identity gaps, and independently reviewed findings. Review gaps may remain on exit 0: identify an owner, due date and authoritative disposition. A gap disposition is not proof of software approval.

## 6. ISSO evidence package and boundaries

Keep the actual package in the approved restricted evidence system, never in Git or chat. Suggested structure:

~~~text
CM11-F09/<approved-release>/<run-id>/
  00-approval/       scope, change ticket, version and CI
  01-federation/     F07 signed evidence references
  02-rbac/           F08 actual principal and read-only review
  03-reference/      independent known-object reference and approved inputs
  04-inventory/      original per-scope inventory-only output
  05-final/          original per-scope reconciliation output
  06-manual/         host/runtime/installation governance evidence
  07-acceptance/     F09 test records, differences, cutover and signatures
  evidence-index.csv
~~~

For each completed collection directory require scan_plan.json, coverage.csv, collection_errors.csv, review_gaps.csv, image_dispositions_applied.csv, software_inventory.csv, authorized_installer_template.csv, installer_entitlements.csv, approved_software_template.csv, software_reconciliation.csv, restricted_findings.csv, technical_controls.csv, iam_policy_statements.csv, identity_membership.csv, input_provenance.csv and summary.txt. Partial runs may lack files; preserve them and record the failure instead of fabricating missing rows. Keep original files immutable. Use evidence-index-template.csv to record restricted relative paths, file size, SHA-256, run reference, capture time and reviewer; verify hashes after transfer. Store signed index/approval outside the indexed data set or record its hash in a separate signed receipt; do not create self-referential hashes.

Manual control evidence includes effective IAM review, AD membership and privileged access, SSH/sudo/local admin and Windows application inventory, break-glass, unmanaged hosts, OKE/Functions and deployment pipelines, immutable deployed image digests, package manager enforcement, and approved normal/emergency installation/change samples. Refer to the root Task 7 evidence guide. Technical collector release acceptance is distinct from CM-11 operational-control closure and the ATO decision. No automatic ATO approval follows from CI or collector exit 0.

## 7. Merge, cutover and rollback

Keep PR #3 draft and unmerged until F07, F08 and F09 live acceptance is complete, exact final-head CI and independent review are green, and operations approves the legacy scheduled-job migration. The code retirement guards will return exit 1 at old paths after cutover. Inventory all old CLI and SDK callers and evidence consumers, including external schedulers and runbooks. If none exist, obtain operations' written confirmation. Test the revised command, auth mode, scope approval, output naming and downstream schema in an authorized pilot. Define maintenance window, owner and rollback triggers; pause old jobs before enabling reviewed replacements, avoid duplicate runs, and monitor the first scheduled execution. Rollback should pause/revert the approved deployment and preserve all evidence; do not silently resume obsolete collectors or substitute administrative credentials. A rollback requires operations approval and an explicit evidence plan.

Record separate decisions:
- **Collector release/merge:** APPROVED only after required live gates and migration acceptance.
- **Task 7 operational control:** separately disposition all findings and manual evidence with control owners.
- **ATO:** separately determined by authorized officials.

Until all mandatory live gates pass, report F01–F09 as 6/9 addressed (67%), F07/F08/F09 open, and ATO not established. Do not mark a template row PASS without actual reviewed evidence.
