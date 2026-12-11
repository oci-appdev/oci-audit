# CM11 V2 — Software Installation Control (canonical cutover candidate)

## Primary technical controls (IAM and quota policies)

Technical-control definition correction (2026-12-11): user defines primary technical controls as existing IAM and compartment quota policies. CM11 adds official SDK QuotasClient.list_quotas/get_quota, checks exact returned ID/attachment/lifecycle/statements, preserves statement ordering and records denied/malformed reads as incomplete. New --technical-controls-only lists IAM and quota statements for selected targets and their policy ancestors, no global directory or software/workload collection. technical_controls.csv now contains actual IAM/QUOTA policy statements; quota_policy_statements.csv separates quota rows; former inventory-related controls move to supporting_inventory_controls.csv in full runs. No effective quota calculation, policy application, privilege changes or compliance claim. Option B restricted workload mode defers both IAM and quota evidence to already authorized owners; no extra grants. No live OCI/AD calls. Candidate branch only; main unchanged pending review.

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  --technical-controls-only -r us-langley-1 -c '<APPROVED_COMPARTMENT_OCID>' \
  -o /restricted/evidence/cm11-policies
```

Run with existing approved owner access. The displayed scope includes the selected compartment(s) and ancestor policy attachments, including root. No OCI/AD mutation. Policy-only exit 0 means the scoped policy inventory completed, not effective control compliance. Output schema changes require consumer review; see MIGRATION.md.

**Source publication update — 2026-12-11:** At the user's explicit direction, PR #3 was merged to main at `57c97878dcd193ccca5242f0fc42704d613ad3be`, preserving reviewed collector revision `000636f402be72c96f2bfe056837a53811f6172f` (exact-head SDK verification 48836410957 and full regression 48836411009 passed; 22/22 CM11 tests). This is a source-publication exception to the earlier pre-merge gate, not operational acceptance or deployment. F07–F09 remain NOT-RUN/open; 6/9 corrective items addressed. No OCI/AD operations or configuration changes, new credentials, policy changes, or scheduled-job cutover are authorized. Legacy entry points fail closed; do not automatically switch jobs to this revision. All prior references to draft/unmerged status are historical. Live acceptance and migration review remain prerequisites to operational use.

Status: Option B read-only split audit candidate. **NO changes to OCI or AD.** Start with [controlling Option B decision](OPTION-B-READ-ONLY-AUDIT.md). Earlier mission-owner design notes below are historical, superseded for this audit. Existing authorized owners run the full collector; auditor is Console-first with optional bounded SDK inventory only if already authorized. F07–F09 remain NOT-RUN.

## Run (approved nonproduction or restricted audit environment)

Install the repository-pinned SDK from `requirements-oci-sdk.txt` in an isolated Python environment. No OCI CLI calls or custom REST requests are used.

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py --selfcheck
python3 python-sdk/cm11/tests/test_cm11_v2.py
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  -r us-langley-1 --inventory-only -o /restricted/evidence/cm11
```

Manual runs confirm the exact selected OCID twice and then exact uppercase YES. A tenancy selection expands to discovered root and active compartments. Workload calls are restricted to selected targets, but IAM collection includes ancestor policies, classic tenancy-level identities, and domain discovery across every visible active compartment; the plan displays these broader boundaries before approval. Do not authorize the plan unless this identity scope is approved.

Full reconciliation (all three signed, current sources required; see legacy templates and Task 7 guide):

```bash
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  -r us-langley-1 -o /restricted/evidence/cm11 \
  -u ./approved/cm11-authorized-installers.csv \
  -a ./approved/cm11-approved-software.csv \
  -x ./approved/cm11-restricted-software.csv
```

Explicit approved automation requires -c or -n, --non-interactive, an exact --confirm-scope-ocid for each resolved workload target, and --approve-scan YES. Config profile, instance principal and resource principal auth use shared SDK helpers. CM11 supports short-lived security-token authentication only for the optional Option B bounded inventory mode if already authorized; see [Option B read-only audit](OPTION-B-READ-ONLY-AUDIT.md). Identity-domain access may depend on identity type; validate the actual operator's supported authentication path.

## Evidence and exit codes

Timestamped private directory: scan plan, coverage, error ledger, review_gaps.csv, image_dispositions_applied.csv, image_dispositions_not_applied.csv, policy statements, identity membership, software inventory, technical controls, installer/approved-software templates, reconciliation, restricted findings, input provenance and summary. No live evidence belongs in Git. Exit 0 means collection completed, not compliance. Exit 1 means startup/refusal; exit 3 means failed or incomplete collection/reconciliation or unresolved candidate identity gap. Known host/source review gaps may remain on exit 0. Investigate denied operations and reconcile the scope against an authoritative inventory.

## Remaining gates

- Verify all SDK method signatures and response models on the pinned SDK, mock full successful end-to-end reconciliation, multi-page SCIM, denied group/member cases, provenance, package source ambiguity, malformed responses, and input validity. Run repository regression and review exact branch CI results.
- Validate group ID/name normalization, default-domain and nested membership, all relevant domains, policy syntax and effective permissions with IAM owner. Unresolved or nested SCIM member references remain gaps. Actual on-prem AD federation mappings are not inferred.
- Validate complete package inventory and source provenance, cross-compartment enrollment, boot-volume sources, terminated resources, and actual deployed container digests. OCI Registry evidence is not runtime deployment evidence. Pattern-based software approvals are not immutable digest approval.
- Collect host SSH/sudo, Windows local-admin and installed application, break-glass, OKE/runtime, deployment pipeline, and approved change samples manually. A registry image or an OSMH list is not proof of enforcement.
- Validate governance list dates, restrictions, approval authority, scope and exceptions with control owners; candidate policy analysis is not effective access. Do not make ATO or compliance claims based on exit 0.

See [Auditor test plan](AUDITOR-TEST-PLAN.md). Original guidance: [Task 7](../../TASK7-SOFTWARE-INSTALLATION-CONTROL-EVIDENCE-GUIDE.md).

## Validation update

CM11 V2 validation update (2026-12-11): GitHub Actions run 48807231785 passed the initial seven V2 tests and full repository regression, but skipped SDK-surface verification because OCI was absent. Added a full mocked inventory/reconciliation test (ancestor policy, two-page SCIM, authorized domain group, prohibited software, missing provenance); repository run 48808617382 passed. Dedicated pinned-SDK workflow run 48808697866 on code commit 5794cae6f75ad99252e8404f9158dad6b390e828 installed OCI 2.185.1, passed exact client/method and selected model checks, read-only self-check and all eight V2 tests. This is credential-free validation, not live service or permission proof. Added IAM-POLICIES.md (candidate only). Actual on-prem AD group, domain permission mapping, live GovCloud inventory and ATO sign-off remain unverified; nested/default-domain and multi-source/digest governance limitations remain. No production changes. PR #3 remains draft; final documentation-only head requires its own CI check before merge.

## Independent review corrective gate

Independent review of CM11 V2 identified quoted OCI principal matching as a merge blocker. Reimplemented the described fix because the reviewer patch file was not available in this session: quote-aware principal list splitting, balanced domain/group quote normalization, and case-insensitive ID prefix normalization. Parser change 9b9e59d; regression change 39a3ba1. The end-to-end mock now uses a quoted domain/group policy. CI must pass on corrected code before acceptance. Other review findings remain open: separate review gaps from API errors, exclude terminated Compute, handle boot-volume/deleted-image provenance, domain dynamic groups, consolidate three collectors, verify AD/JIT group mapping and actual auditor privileges. Keep PR #3 draft and main unchanged; no live OCI or AD changes.

## F02–F05 correction

CM11-F02–F05 corrective implementation: review_gaps.csv and summary counts separate known host/package/source gaps from failed or malformed API reads. Exit 0 means technical collection completed, even when review gaps or prohibited software remain; control_result is always REVIEW-REQUIRED. TERMINATING/TERMINATED Compute excluded from current inventory and retained as exclusion controls. source_details image ID takes precedence, bootVolume OCID recorded without claiming image or host provenance; ambiguous image lookup 404 remains an API failure plus review gap because permission denial and deletion are indistinguishable. Added IdentityDomainsClient.list_dynamic_resource_groups via paginated SCIM; qualified/OCID rule resolution with ambiguity and missing-rule guards, no actual dynamic membership evaluation. Tests and pinned SDK surface check expanded to 11 tests; exact-code CI pending at the time of this note. PR #3 stays draft. Collector consolidation, live federated auditor/RBAC test, full host/manual evidence and ATO approval remain open. No OCI writes or AD changes.

## F06 consolidation

F06 consolidation candidate: one active SDK collector, one active reconciler and one active mock suite under python-sdk/cm11/. Replaced both superseded collector entry points, legacy reconciler and CLI fixture with fail-closed retirement guards (exit 1); old test entry point delegates to the sole mock suite. Historical code verified at 8e7add63bf65fc5ceae7a28c5d247b2484e308f1. No silent argument or scope translation; migration requires explicit new command, reapproved identity boundary and evidence-consumer updates. Previous F02–F05 SDK check and 11 tests passed in run 48813764349; repository suite passed in 48813764762. New F06 gates require fresh CI. Main unchanged; live auditor/AD/RBAC and ATO remain pending. See python-sdk/cm11/MIGRATION.md.

## F04 provenance follow-up

Independent review follow-up (F04): added generated BlockstorageClient.get_boot_volume to resolve referenced boot-volume image_id and retain both source OCIDs. Missing lineage remains a review gap, denied/malformed reads remain errors. Optional --image-dispositions accepts a scope-bound exact tenancy/region/instance/image CSV with owner, independent reviewer, approval ID, current dates, restricted reference and SHA-256 pre-scan binding. Only matching fresh image HTTP 404 NotAuthorizedOrNotFound/NotFound is reclassified as a review gap; original response and approval retained in image_dispositions_applied.csv; no implied image approval. The software validates metadata but does not authenticate signatures or verify the owner's deletion claim. Removed orphaned SDK v1 test. Prior F06 14-test and full-suite CI passed at 99033ab; new F04 code requires new CI. Progress measure is corrective backlog F01–F09, not original implementation sprint. F07/F08/F09 remain open; F09 live GovCloud validation and explicit scheduled-job migration approval are mandatory merge gates. Main unchanged; no live tenancy access or IAM modifications.

See [image deletion disposition and boot-volume lineage](IMAGE-DISPOSITIONS.md).

## F07 federation design verification (historical; superseded by Option B)

F07 design verification (2026-12-11): jvnstudio/scca commit 5001da3e41cf1da0bca1cf00cf582bf003b01da1, Stack 02 AD group manifest and Stack 03 policy locals identify Compliance-Auditors as the intended nonprivileged on-prem AD sourced compliance role. Security-Auditors is separate. Stack 04 requires AD_SYNC, disables all five JIT provisioning/group switches and correlates SAML NameID to unique primary email. Actual deployed group SID/GUID, OCI group/domain OCIDs, Bridge sync, IdP settings, user membership, MFA and revocation remain unverified. Added AD-FEDERATION-VERIFICATION.md and nine NOT-RUN evidence rows. Shared SDK helper does not support federated security-token auth; F08 must validate or implement an approved user-bound signing method, not substitute admin/instance credentials. Stack 03 home-tree policy does not explicitly cover OSMH package read, image read or broader directory/ancestor visibility; inspect volumes may already be covered in the home tree. F07 design package complete; live F07 remains open. Corrective backlog remains 6/9 (67%); F08, F09 and scheduled-job migration acceptance remain mandatory merge gates. No deployment or identity changes.

See [F07 verification runbook](AD-FEDERATION-VERIFICATION.md) and [evidence template](federation-verification-template.csv).

## F08 federated SDK and RBAC preparation

F08 implementation (2026-12-11): added opt-in official SDK SecurityTokenSigner support in shared helper, enabled only by CM11 parser; named profile and expected auditor user OCID required. Loads existing approved local session token/key, no token issuance/refresh, CLI, credential fallback or credential content in startup error. Private scan plan marks expected identity PENDING-INDEPENDENT-REVIEW; operator declaration is not proof of principal. Actual Audit correlation and live directory/read permission acceptance are mandatory. Added 21-row NOT-RUN RBAC evidence template and runbook. Oracle API permissions corrected: ListInstances requires INSTANCE_READ (read instances); GetImage requires INSTANCE_IMAGE_INSPECT (inspect instance-images); GetBootVolume VOLUME_INSPECT; ListManagedInstanceInstalledPackages OSMH_MANAGED_INSTANCE_READ. The pinned SCCA home-tree inspect all-resources does not alone establish instance/package reads or all directory/source scope. No production policy changes. Existing F07/F08/F09 live gates and scheduled-job migration approval remain mandatory; corrective backlog remains 6/9 (67%).

See [F08 runbook](AUDITOR-RBAC-VERIFICATION.md) and [RBAC evidence template](auditor-rbac-verification-template.csv).

## F09 acceptance preparation

F09 preparation (2026-12-11): GOVCLOUD-ACCEPTANCE.md and five blank templates cover the exact candidate/CI gate, F07/F08 live acceptance, separately approved discovery and workload/source scopes, pilot and every approved GovCloud region/scope, independent known-object reference, 19 NOT-RUN acceptance checks, signed governance inputs, output integrity, original evidence and hashes, legacy scheduled-job/consumer cutover and rollback, and independent release/operational-control/ATO decisions. Prior exact F08 documentation head dea14456884cced82408f01a033dc760bf59e340 passed SDK CI 48823442566 and repository CI 48823442602; 19/19 regression tests and synthetic pinned SDK signer construction previously passed. No live GovCloud credentials or AD data accessed; no live tests, policy modifications, group assignments, or scheduled-job changes performed. F07/F08/F09 remain open; corrective backlog F01–F09 remains 6/9 (67%). PR #3 is draft and unmerged; no merge until exact final candidate CI, independent review, live F07/F08/F09 approvals and scheduled-job migration acceptance. Collector release is not CM-11 operational closure or ATO approval.

## Controlling correction (supersedes earlier design and permissions notes)

2026-12-11 controlling user instruction: NO CHANGES to OCI or AD; audit check/list only. Independent review identified Option B v1.3.2 as the relevant merged SCCA design (oci-appdev/scca PR #12, merge bebc7730cf0506a071b2bbb53f2404f2db7b61ab, Dec 9). Default/OCI_Auditors and OCI-Auditors-ReadOnly two-statement SCCA-only baseline; older Compliance-Auditors design superseded. Chose split evidence option (b): existing authorized owners supply directory/policies/packages/source metadata, auditor Console-first review; no expanded grants, credentials, group assignment, terminal enablement, federation or schedule changes. Optional already-authorized bounded SDK mode excludes global IAM, packages and source metadata; returns exit 3 with explicit deferred evidence. Session JWT local unverified sub/exp preflight and 15-minute floor (including after approval); OCI validation and independent identity proof still required, no refresh/fallback. Date-ineligible dispositions skipped/logged, structural invalidity and duplicates still refuse; unresolved 404 remains error. F07-F09 live evidence open; 6/9 corrective backlog addressed (67%) before new corrections are independently validated. PR #3 stays draft; no live OCI/AD calls or changes. Previous heads dea1445 and 04d1be7 both passed CI; new code requires fresh CI. See python-sdk/cm11/OPTION-B-READ-ONLY-AUDIT.md.
