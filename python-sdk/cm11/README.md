# CM11 V2 — Software Installation Control (development candidate)

Status: development candidate; prior quoted-principal code passed nine mocks and pinned SDK checks. New F02–F05 code requires new CI; live GovCloud and auditor validation pending. Existing shell collector and existing SDK collector at `cm11-01/cm11-01-software-installation-control.py` remain unchanged. V2 adds the legacy three-source governance reconciliation to an expanded SDK inventory, including ancestor policies and domain-qualified group membership. It is not a replacement until reviewed and accepted.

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

Explicit approved automation requires -c or -n, --non-interactive, an exact --confirm-scope-ocid for each resolved workload target, and --approve-scan YES. Config profile, instance principal and resource principal auth use shared SDK helpers. Identity-domain access may depend on identity type; validate the actual operator's supported authentication path.

## Evidence and exit codes

Timestamped private directory: scan plan, coverage, error ledger, review_gaps.csv, policy statements, identity membership, software inventory, technical controls, installer/approved-software templates, reconciliation, restricted findings, input provenance and summary. No live evidence belongs in Git. Exit 0 means collection completed, not compliance. Exit 1 means startup/refusal; exit 3 means failed or incomplete collection/reconciliation or unresolved candidate identity/host/provenance gap. Investigate denied operations and reconcile the scope against an authoritative inventory.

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
