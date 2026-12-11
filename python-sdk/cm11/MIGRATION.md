# CM11 collector migration (F06)

**Source publication update — 2026-12-11:** At the user's explicit direction, PR #3 was merged to main at `57c97878dcd193ccca5242f0fc42704d613ad3be`, preserving reviewed collector revision `000636f402be72c96f2bfe056837a53811f6172f` (exact-head SDK verification 48836410957 and full regression 48836411009 passed; 22/22 CM11 tests). This is a source-publication exception to the earlier pre-merge gate, not operational acceptance or deployment. F07–F09 remain NOT-RUN/open; 6/9 corrective items addressed. No OCI/AD operations or configuration changes, new credentials, policy changes, or scheduled-job cutover are authorized. Legacy entry points fail closed; do not automatically switch jobs to this revision. All prior references to draft/unmerged status are historical. Live acceptance and migration review remain prerequisites to operational use.

**Status:** proposed canonical cutover on draft PR #3. Do not deploy or use as evidence of record until reviewed, live-tested and approved. Main is unchanged until the PR is accepted.

## One active implementation

- `python-sdk/cm11/cm11-01-software-installation-control.py` — the sole active cloud collector.
- `python-sdk/cm11/cm11_reconcile.py` — the sole active reconciliation engine.
- `python-sdk/cm11/tests/test_cm11_v2.py` — the active regression suite; pinned SDK model checks are in `tests/verify_sdk_surface.py` within the same folder.

The former root shell script, `cm11-01/cm11-01-software-installation-control.py`, and `lib/cm11-01-reconcile.py` are retirement guards: all invocations return 1 and print migration instructions, even --selfcheck. They never invoke the SDK or CLI and do not generate evidence. The historical shell test path forwards only to the canonical mock suite; the old CLI fixture is retired. No duplicate active implementation is retained.

Original implementations, fixtures and tests remain available at [the verified pre-V2 commit 8e7add63](https://github.com/oci-appdev/oci-audit/tree/8e7add63bf65fc5ceae7a28c5d247b2484e308f1). Inspect history for historical evidence reproduction in an isolated environment; do not resume old production collection or call old evidence equivalent to V2.

## Operator cutover

1. Inventory all scheduled jobs, runbooks and consumers using the old paths. Pause cutover of any job that has not been reviewed by the IAM and control owners. Install the pinned OCI SDK using the repository requirements file.
2. Review the explicit region, configuration profile/authentication and workload target OCIDs. V2 also discovers classic tenancy identities, ancestor policies and Identity Domains in all discovered compartments; approve this additional identity boundary before scanning. Do not translate previous approvals automatically.
3. Run the V2 self-check and a controlled inventory-only run. Use the actual approved GovCloud region; examples use us-langley-1.
4. Obtain authoritative, current installer, software and restriction lists and reconcile all three. The original SDK v1 --approved-sources and -s/--services options are not supported: translate their purpose into the full approved software list and an approved complete scope. An approved source alone is not approval of every package. Do not silently broaden a service-limited job.
5. Update consumers to the new timestamped directory and filename scheme; preserve old evidence unmodified with its collector commit and schema. Compare known assets, IAM grants, findings and gaps against the authorized reference inventory.
6. After CI and independent acceptance, review the proposed revised automation only; do not enable or change it in this audit. For a separately authorized future cutover, use automation with its exact target confirmation and YES approval. Sign/archive the evidence package. Do not merge before the acceptance gates.

```bash
python3 -m pip install -r requirements-oci-sdk.txt
python3 python-sdk/cm11/cm11-01-software-installation-control.py --selfcheck
python3 python-sdk/cm11/cm11-01-software-installation-control.py \
  -r us-langley-1 --inventory-only -o ./evidence/task7
```

See [README](README.md), [auditor test plan](AUDITOR-TEST-PLAN.md), and [Task 7 evidence guide](../../TASK7-SOFTWARE-INSTALLATION-CONTROL-EVIDENCE-GUIDE.md).

## Output mapping (not byte-for-byte compatibility)

| Historical output | Canonical V2 file under cm11-v2-<UTC timestamp>/ |
|---|---|
| cm11-01_software_inventory_<ts>.csv | software_inventory.csv |
| cm11-01_installer_entitlements_<ts>.csv | installer_entitlements.csv |
| cm11-01_authorized_installer_template_<ts>.csv | authorized_installer_template.csv |
| cm11-01_approved_software_template_<ts>.csv | approved_software_template.csv |
| cm11-01_software_reconciliation_<ts>.csv | software_reconciliation.csv |
| cm11-01_restricted_findings_<ts>.csv | restricted_findings.csv |
| cm11-01_technical_controls_<ts>.csv | technical_controls.csv |
| cm11-01_iam_policy_statements_<ts>.csv | iam_policy_statements.csv |
| cm11-01_identity_membership_<ts>.csv | identity_membership.csv |
| cm11-01_input_sources_<ts>.csv | input_provenance.csv |
| cm11-01_coverage_<ts>.csv | coverage.csv |
| cm11-01_collection_errors_<ts>.csv | collection_errors.csv (always present) |
| SDK v1 combined evidence CSV | separate inventory, entitlement and technical-control CSVs; no one-to-one conversion |
| New V2 metadata | scan_plan.json, review_gaps.csv, summary.txt |

Use exit 0 only as technical collection completion. Exit 1 means no collection started (including retired paths); exit 3 means incomplete collection/reconciliation. Review findings and unresolved provenance even on exit 0. No automated conversion of historical evidence is provided. Keep all live evidence in restricted storage, never in Git.

F04 follow-up: approve referenced cross-compartment boot-volume metadata reads, defer referenced image/volume metadata to an existing authorized source owner; do not update auditor policy, and retain `image_dispositions_applied.csv` alongside the input hash in scan_plan.json. See [IMAGE-DISPOSITIONS.md](IMAGE-DISPOSITIONS.md). F09 is a mandatory merge gate, including acceptance of changed scheduled jobs; no old production job can be silently redirected.

F09 cutover: use [GOVCLOUD-ACCEPTANCE.md](GOVCLOUD-ACCEPTANCE.md) and `cutover-register-template.csv` to inventory every legacy caller and downstream consumer, record reviewed scope/auth/schema and pilot evidence, approve rollback and cutover, and obtain explicit confirmation if there are no legacy scheduled jobs. Do not merge before live F07–F09 approval and exact-candidate CI. No replacement enablement or schedule change is authorized in this audit.

**Controlling restriction:** see [Option B read-only audit](OPTION-B-READ-ONLY-AUDIT.md). Migration planning/review only; no cloud or directory changes.

## Technical-control schema revision (candidate)

Technical-control definition correction (2026-12-11): user defines primary technical controls as existing IAM and compartment quota policies. CM11 adds official SDK QuotasClient.list_quotas/get_quota, checks exact returned ID/attachment/lifecycle/statements, preserves statement ordering and records denied/malformed reads as incomplete. New --technical-controls-only lists IAM and quota statements for selected targets and their policy ancestors, no global directory or software/workload collection. technical_controls.csv now contains actual IAM/QUOTA policy statements; quota_policy_statements.csv separates quota rows; former inventory-related controls move to supporting_inventory_controls.csv in full runs. No effective quota calculation, policy application, privilege changes or compliance claim. Option B restricted workload mode defers both IAM and quota evidence to already authorized owners; no extra grants. No live OCI/AD calls. Candidate branch only; main unchanged pending review.

Do not automatically switch consumers or scheduled jobs. The new technical_controls.csv schema is policy statements, not host metadata; previous technical_controls.csv content is now supporting_inventory_controls.csv. Review all consumers before operational use.
