# CM11 V2 — Software Installation Control (development candidate)

Status: implementation candidate; regression tests authored, runtime and live GovCloud validation pending. Existing shell collector and existing SDK collector at `cm11-01/cm11-01-software-installation-control.py` remain unchanged. V2 adds the legacy three-source governance reconciliation to an expanded SDK inventory, including ancestor policies and domain-qualified group membership. It is not a replacement until reviewed and accepted.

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

Timestamped private directory: scan plan, coverage, error ledger, policy statements, identity membership, software inventory, technical controls, installer/approved-software templates, reconciliation, restricted findings, input provenance and summary. No live evidence belongs in Git. Exit 0 means collection completed, not compliance. Exit 1 means startup/refusal; exit 3 means failed or incomplete collection/reconciliation or unresolved candidate identity/host/provenance gap. Investigate denied operations and reconcile the scope against an authoritative inventory.

## Remaining gates

- Verify all SDK method signatures and response models on the pinned SDK, mock full successful end-to-end reconciliation, multi-page SCIM, denied group/member cases, provenance, package source ambiguity, malformed responses, and input validity. Run repository regression and review exact branch CI results.
- Validate group ID/name normalization, default-domain and nested membership, all relevant domains, policy syntax and effective permissions with IAM owner. Unresolved or nested SCIM member references remain gaps. Actual on-prem AD federation mappings are not inferred.
- Validate complete package inventory and source provenance, cross-compartment enrollment, boot-volume sources, terminated resources, and actual deployed container digests. OCI Registry evidence is not runtime deployment evidence. Pattern-based software approvals are not immutable digest approval.
- Collect host SSH/sudo, Windows local-admin and installed application, break-glass, OKE/runtime, deployment pipeline, and approved change samples manually. A registry image or an OSMH list is not proof of enforcement.
- Validate governance list dates, restrictions, approval authority, scope and exceptions with control owners; candidate policy analysis is not effective access. Do not make ATO or compliance claims based on exit 0.

See [Auditor test plan](AUDITOR-TEST-PLAN.md). Original guidance: [Task 7](../../TASK7-SOFTWARE-INSTALLATION-CONTROL-EVIDENCE-GUIDE.md).
