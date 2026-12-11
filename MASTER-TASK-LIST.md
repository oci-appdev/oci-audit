# OCS Audit Master Task List

**Last reviewed:** 2026-09-04

**Tracking basis:** repository implementation plus evidence artifacts visible in this repository

**Rule:** a collector is not proof of control operation until it has been run, reviewed and linked to the approved evidence location.

## Status legend

| Status | Meaning |
|---|---|
| Implementation complete | Collector/workflow code is ready for a controlled OCI run; operational evidence is still required |
| Partial | Some technical foundation exists, but material control or evidence requirements remain |
| Not started | No substantive implementation or evidence package exists in this repository |
| N/A | Worksheet marks the item not applicable |

## Worksheet tracker

| # | Worksheet task | Status | Repository coverage | Required next evidence/action |
|---:|---|---|---|---|
| 1 | Backup type/frequency, access and replication for VCN, Shared Services and CD3 | Implementation complete | Canonical `cp09-01`, `cp09-02`, `cp09-03` family; read-only self-checks; failure-aware CSVs; default interactive tenancy/compartment discovery, double-OCID, resolved plan and exact-`YES` gate on all three scripts; refusal/no-workload-call regressions; CP-9 mock suite | Run in every in-scope region and compartment; retain the approved scan plan; review exit codes, coverage, findings, unresolved identities and exceptions; store signed evidence package |
| 2 | Encryption in transit, including IPSec screenshots and overall proof | Implementation complete | Safety-reviewed `sc08-02-in-transit-encryption.sh`; default interactive tenancy/compartment discovery, double-OCID and final scan-summary/`YES` gate; 27 list/get call sites with mutation and PSK-read injection gates; failure-aware/response-shape-validated CSVs; private/formula-safe evidence; LB frontend/backend, NLB, databases, Object Storage, volumes, FSS, API Gateway, OKE, CPE/IPSec tunnels and DRG context; two-tunnel/denied-call gates; safety report and manual checklist | Run in every in-scope region/compartment under a read-only principal; retain approved scan summary; reconcile coverage/findings; require both IPSec tunnels or disposition `IPSEC-TUNNEL-PAIR-INCOMPLETE`; complete screenshots, Base DB `sqlnet.ora`, FSS mounts and NLB backend proof; review and store signed evidence package |
| 3 | Encryption at rest | Implementation complete | Failure-aware `sc28-oci-encryption-at-rest.sh`; default interactive tenancy/compartment discovery, double-OCID, resolved plan and exact-`YES` gate; storage/database key custody; current MySQL/PostgreSQL handling; Vault type/lifecycle/deletion; KMS HSM, AES key shape, automatic rotation and key-version evidence; refusal/no-workload-call, denied-call and rotation regressions; manual evidence checklist | Run in every in-scope region/compartment; retain the approved scan plan; reconcile CMK data stores to keys; resolve non-OK rows and CMK/HSM/rotation findings; complete key-admin, Audit-log, procedure and reviewer evidence; store signed package |
| 4 | N/A | N/A | None required | None |
| 5 | Continuous Monitoring Form review/feedback | Not started | None | Add reviewed form, feedback log, owner, disposition and approval |
| 6 | Ports/protocols/services list, approval proof and restricted list | Partial | `cm07-01-open-ports-protocols-services.sh` has the scope-confirmation, evidence-separation and reconciliation foundation, but controlled use found material cross-compartment coverage and ICMP restricted-match defects; the legacy `cm07-openports.sh` produced useful output while `cm07-ppsm.sh` and `cm07-proof-opened-ports.sh` did not; see `CM07-CORRECTIVE-REVIEW.md` | Patch cross-compartment resolution and portless-protocol matching; add profile support, semantic rule identity and packaged summary; extend regressions; complete known-object compartment and tenancy validation before collecting approval/restricted-list evidence |
| 7 | Software installation control | Existing implementation complete; V2 F02–F05 corrective code committed; new CI and live validation pending | Legacy canonical `cm11-01-software-installation-control.sh`; existing SDK inventory `cm11-01/cm11-01-software-installation-control.py`; candidate expanded SDK workflow `python-sdk/cm11/` (branch only); default tenancy/compartment discovery, exact double-OCID and final `YES`; strict automation confirmation; explicit region; read-only IAM policy/group evidence; candidate entitlement classification for OSMH package install, Compute image provisioning and Container Registry publish; classic group-member expansion plus identity-domain boundary; OSMH installed packages, Compute boot images, container images; generated authorized-installer/approved-software templates; authoritative installer/approval/restricted-list reconciliation; OSMH/repository/image technical-control evidence; source hashes, private/formula-safe outputs, coverage/error ledgers and mock gate | Run inventory-only in every scope; obtain signed authorized-installer, approved-software and current restricted/prohibited lists; export referenced Identity Domains membership; complete SSH/sudo/local-admin, break-glass, unmanaged-host, Windows, Kubernetes/runtime and request/change-sample evidence; rerun reconciliation; disposition prohibited/restricted/unapproved/unauthorized rows and store the signed package |
| 8 | Configuration baseline | Partial | Simplified `cm02-01-configuration-baseline.sh`; one-command read-only technical snapshot; mandatory tenancy/compartment double-OCID, full plan and exact `YES`; strict automation, explicit region and named-profile support; normalized CI/attribute fingerprints; private/formula-safe raw and canonical evidence; explicit coverage/error ledger; exit `0` only when technical collection succeeds; mock safety/failure gate | Run in every exact region/scope and retain the snapshot; separately establish and approve the CI register, System Design Form/configuration baseline and monthly review; reconcile technical values to those approved records; retain change/exception, in-guest and rule-level evidence before representing CM-2 as complete |
| 9 | Hardware/software inventory baseline | Implementation complete | Canonical `cm08-01-component-inventory-baseline.sh`; mandatory tenancy/compartment double-OCID, complete plan, package-volume disclosure and exact `YES`; strict automation, explicit region and named-profile support; corrected failure-aware CM08 engine; stable component keys/fingerprints; generated approved-inventory, change-disposition and count-bound monthly-review templates; `UNCHANGED`/`ADDED`/`REMOVED`/`CHANGED` reconciliation; authoritative ownership/approval and exact disposition validation; unmanaged/in-guest/provider coverage-gap ledger; input SHA-256; private/formula-safe raw and canonical evidence; mock gate | Run inventory-only in every exact region/scope; resolve guest/package/OKE/digest/provider-boundary gaps; approve the inventory; compare to the prior approved month; disposition every addition/removal/change; complete and approve the count-bound monthly review; rerun to exit `0`; sign/archive the package and promote the current snapshot for the next month |
| 10 | Vulnerability tracking | Implementation complete | Canonical `ra05-01-vulnerability-tracking.py` built on Oracle's pinned OCI Python SDK; config/instance/resource-principal auth; SDK pagination/retries and runtime list/get allowlist; mandatory tenancy/compartment double-OCID, complete SDK plan and exact `YES`; Compute/OCIR asset coverage; VSS host/container targets, latest scans and detailed CVE/package rows; conservative cross-compartment target resolution; organization-owned SLA ingestion; stable-key remediation tracker; exception/follow-up validation; snapshot-hash/count-bound monthly review; private/formula-safe evidence, structured coverage/errors and mock gate | Run tenancy-wide in every in-scope region; approve the SLA; complete every remediation owner/ticket/follow-up or approved exception; resolve stale/unscanned/unknown assets and failed calls; add non-VSS/third-party/application coverage; submit and approve the exact monthly review; sign/archive the final package |
| 11 | Configuration change tracking | Implementation complete | Canonical `cm03-01-configuration-change-tracking.py` built on Oracle's pinned OCI Python SDK; config/instance/resource-principal auth; guarded `get_configuration` and paginated `list_events`; mandatory tenancy/compartment double-OCID, exact time/scope/SDK/output plan and exact `YES`; strict automation confirmation; seven-day Audit query windows; retention-coverage validation; minimum-data event extraction without credentials, request parameters/headers or response payloads; change/read/review classification and failed-attempt evidence; exact Audit-event/grouping-ID Remedy CRQ binding; System Owner approval timing and Emergency-post validation; representative sample validation; input SHA-256; snapshot/count-bound monthly review; private/formula-safe outputs, coverage/error ledgers and mock gate | Run tenancy-wide in every in-scope region for the approved period; resolve retention and query gaps; export the authoritative Remedy register; bind every change candidate to an implemented/closed CRQ; obtain System Owner approvals; investigate failed/review-only events; select and approve representative samples; complete the exact monthly review; add non-OCI/in-guest/application/database change sources; sign/archive the package |
| 12 | Account management | Implementation complete | Canonical `ac02-01-account-management.py` built on Oracle's pinned OCI Python SDK; classic IAM and Identity Domains users/groups with OCID-based de-duplication; generated SCIM pagination guard; direct memberships and dynamic groups; classic authentication/network policy; credential metadata without values; IAM policy and built-in Administrators privilege candidates; mandatory tenancy/compartment double-OCID, complete identity/policy/SDK/output plan and exact `YES`; strict automation; authority-owned account/access/privilege/inactivity/lifecycle inputs; stable-key reconciliation; input hashes; snapshot/count-bound monthly review; explicit HR/federation/host/database/application/break-glass gaps; private/formula-safe immutable outputs, coverage/error ledgers and mock gate | Run in every approved scope/region; resolve all collection failures and mapping ambiguity; obtain authoritative HR/service account register, manager and approver records, approved inactivity/removal policy and lifecycle procedure; disposition every membership and privilege; cover Okta/DOJLogin, local, database, application and break-glass accounts; complete the reconciled monthly review; sign/archive the final package |
| 13 | OKTA/DOJLogin configuration | Implementation complete | Canonical `ia02-01-federation-configuration.py` built on Oracle's pinned OCI Python SDK; exact tenancy/compartment double-OCID, full plan and exact `YES`; strict automation; tenancy completion queries root and every active compartment while compartment investigations remain explicitly partial; generated Identity/Identity Domains clients; provider URL/certificate fingerprints and JIT/mapping/binding facts; safe app, policy/rule and MFA settings without client secrets, tokens, passwords, metadata XML, raw certificates or recovery data; exact provider applicability register; stable snapshot/app/policy/rule binding; external configuration references/hashes; mandatory authentication/MFA/provisioning/deprovisioning/group-mapping tests; private/formula-safe immutable evidence, coverage/errors and mock gate | Run tenancy-wide; resolve every failed call; obtain authoritative Okta/DOJLogin/provider dispositions and owner approvals; retain the restricted external configuration export and certificate/mapping approval; execute and approve all five tests for each applicable provider; archive the final signed package |
| 14 | SIEM integration/CrowdStrike forwarding | Implementation complete | Canonical `si04-01-siem-crowdstrike-forwarding.py` built on Oracle's pinned OCI Python SDK; `ServiceConnectorClient` and `LoggingManagementClient`; connector inventory with CrowdStrike/SIEM keyword detection; log group/log source inventory; forwarding coverage cross-reference; deduplication on tenancy runs; mandatory tenancy/compartment double-OCID, complete SDK plan and exact `YES`; strict automation; generated test-event, owner-approval and count-bound monthly-review templates; test-event/SIEM-receipt and owner-approval governance inputs with row-level validation; non-OCI/host/application source gap disclosure; formula-safe private immutable outputs, coverage/error ledgers and mock gate (23/23) | Run tenancy-wide in every in-scope region; confirm connector scope applicability with the system owner; execute at least one test event per active SIEM connector with SIEM receipt proof; obtain CrowdStrike configuration screenshots and tenant reference; complete owner approval; disposition every log source with `NOT-COVERED` forwarding; complete and approve the exact count-bound monthly review; sign/archive the final package |
| 15 | N/A | N/A | None required | None |
| 16 | Contingency planning | Not started | None | Define RTO/RPO, BIA, communications bridge, recovery procedures, draft ISCP and test plan |
| 17 | ISCP training | Not started | None | Conduct training; retain materials, attendance, results and lessons learned |
| 18 | ISCP testing | Not started | None | Execute test, publish report, track corrective actions and finalize ISCP/BIA |

## Supplemental decommission workflow

The worksheet tasks are supplemented by
`python-sdk/environment-gap-analysis/oci-network-gap-analysis.py`, a read-only
OCI SDK comparison for pre-2026 resources and the old `172.16.0.0/16` versus
new `10.0.0.0/8` networks. It inventories common network-attached services,
builds dependency edges and emits conservative keep, shared,
destroy-after-dependencies, destroy-review and hold queues. It never deletes
resources and never converts technical facts into an approved destruction
decision. Confirmed old landing-zone root compartment OCIDs expand to all
discovered descendants and produce a dedicated resource inventory. Run
tenancy-wide in every relevant region, resolve all coverage and
dependency gaps, then complete owner, migration, backup/export,
retention/legal-hold, security and change-control review.

## Completion snapshot

Excluding the two N/A items, ten of sixteen actionable worksheet tasks have
implementation-complete collector workflows. Two have partial foundations and
four are not started. No actionable task should be represented as audit-complete
until its operational evidence and approval records are produced and reviewed.

## Work order

Continue in worksheet order:

1. Execute and close Task 1 operational evidence.
2. Execute and close Task 2 operational/manual evidence.
3. Execute and close Task 3 operational/manual evidence.
4. Skip Task 4 as N/A and complete Task 5 form review/feedback.
5. Correct and live-validate Task 6, then close its operational, approval and restricted-list evidence.
6. Execute and close Task 7 operational, identity, approval and restriction evidence.
7. Execute and close Task 8 configuration-baseline and monthly-review evidence.
8. Execute and close Task 9 component-inventory and monthly-review evidence.
9. Execute and close Task 10 vulnerability-tracking evidence.
10. Execute and close Task 11 configuration-change evidence.
11. Execute and close Task 12 account-management evidence.
12. Execute and close Task 13 federation applicability/configuration/testing evidence.
13. Implement and execute Task 14, skip Task 15, then complete Tasks 16–18.
