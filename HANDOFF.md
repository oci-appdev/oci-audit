## Supplemental update — CPU utilization V4.2.1 review corrections (2026-12-14)

Independent review of V4.2.0 reported no VM/OCI writes or external network connections other than allowlisted instance IMDSv2 GETs; interactive keys n/r/j/k/m/d/q exercised by reviewer. V4.2.1 incorporates five follow-ups in the same script path, preserving V4.1 and older versions: --network-details takes two monotonic samples separated by the configured interval, without IMDS; detailed output retains exact B/s and adds human-readable binary-unit rates and comma-grouped packet counts; address display removes ip -o lifetime suffix while retaining CIDR and scope; network view shows cached OCI configured shape bandwidth separately from guest NIC speed (local-only mode labels it unavailable, no extra IMDS requests); DNS reports /etc/resolv.conf plus readable /run/systemd/resolve/resolv.conf, which may not capture all per-link DNS. The counter parser accepts stdin and explicit monotonic milliseconds internally; production still reads fixed /proc/net/dev. Fixtures verify rates, first sample, resets, disappearing/reappearing interfaces, exclusion of loopback from aggregate, packet/error/drop data, resolver fixtures, and bandwidth display. No write operations, privilege changes, active probes or new cloud API calls introduced.

Validation: source commits 1f9d074 and c4ba052; corrected test commit 5b07116285c1b3ad24489f406e9986919be7b043, dedicated offline CI [49306292592](https://github.com/oci-appdev/oci-audit/actions/runs/49306292592) passed 7/7. Earlier expanded test run failed because fixture enabled errexit unlike monitor; corrected test setup, rerun passed. Referenced trace-cpu-utilization.sh attachment unavailable, so no new independent syscall trace performed. New V4.2.1 PTY layout/performance and live GovCloud checks remain pending. Full repo regression at this commit not yet confirmed when recording this note. No VM/OCI changes performed.

## Supplemental update — CPU utilization V4.2 network inventory (2026-12-14)

Added `cpu-utilization-v4.2.sh` to main (source commit aa951e42213a2f78c3ab2387355d2de903891279). V4.1.1 and earlier scripts unchanged. The `n` key opens a scrollable network view with all guest-visible NICs, link state, MTU, guest link speed and live per-interface byte rates/cumulative bytes, packets, errors and drops; `r` refreshes only local network configuration in that view; `j/k` scroll. `--network-info` explicitly includes sensitive IPv4/IPv6 CIDRs, MAC addresses, all guest route tables/default gateways, policy-routing rules, resolver config and numeric local TCP/UDP listening sockets. The existing `--identifiers` opts into the same network configuration as well as OCI OCIDs. The network panel title can show the first global-scope guest address, not a guaranteed primary address. `--network-details` prints local networking once without any IMDS lookup; redirected live frames retain network configuration and counters. Existing root-disk priority and CPU/memory/I/O/history layout are preserved in source. Optional ip/ss failures labeled unavailable. Resolver output reflects /etc/resolv.conf (may point to a local stub), not verified upstream DNS. Aggregate RX/TX includes valid deltas from selected interfaces, excludes loopback/common virtual interface names, and rebaselines new/reset interfaces; detailed counters include virtual and loopback. Static configuration refresh is opt-in; no external IP lookup, network scan, active probe, DNS query or configuration write. Public/NAT IP, cloud VCN/subnet/NSGs/security lists and cloud route tables are not inferred. Existing startup allowlisted instance IMDSv2 reads remain for normal VM monitoring, not the network-only report.

Validation: dedicated GitHub Actions workflow [49300188281](https://github.com/oci-appdev/oci-audit/actions/runs/49300188281) passed 5/5 tests (Bash syntax/version, network-only mocked IPv4/IPv6/routes/listeners and no IMDS, default privacy, redirected full-frame including root disk line 2 and original metrics, failure reporting). Tested exact script blob 4c51705083a320338e501c4c829935b3ea7c3ab7. No live GovCloud VM access or configuration changes. Interactive PTY layout/navigation, reset/hotplug fixture tests and new performance benchmark remain pending; no claim of their completion.

## CM11 Option B controlling read-only correction

**Source publication update — 2026-12-11:** At the user's explicit direction, PR #3 was merged to main at `57c97878dcd193ccca5242f0fc42704d613ad3be`, preserving reviewed collector revision `000636f402be72c96f2bfe056837a53811f6172f` (exact-head SDK verification 48836410957 and full regression 48836411009 passed; 22/22 CM11 tests). This is a source-publication exception to the earlier pre-merge gate, not operational acceptance or deployment. F07–F09 remain NOT-RUN/open; 6/9 corrective items addressed. No OCI/AD operations or configuration changes, new credentials, policy changes, or scheduled-job cutover are authorized. Legacy entry points fail closed; do not automatically switch jobs to this revision. All prior references to draft/unmerged status are historical. Live acceptance and migration review remain prerequisites to operational use.

2026-12-11 controlling user instruction: NO CHANGES to OCI or AD; audit check/list only. Independent review identified Option B v1.3.2 as the relevant merged SCCA design (oci-appdev/scca PR #12, merge bebc7730cf0506a071b2bbb53f2404f2db7b61ab, Dec 9). Default/OCI_Auditors and OCI-Auditors-ReadOnly two-statement SCCA-only baseline; older Compliance-Auditors design superseded. Chose split evidence option (b): existing authorized owners supply directory/policies/packages/source metadata, auditor Console-first review; no expanded grants, credentials, group assignment, terminal enablement, federation or schedule changes. Optional already-authorized bounded SDK mode excludes global IAM, packages and source metadata; returns exit 3 with explicit deferred evidence. Session JWT local unverified sub/exp preflight and 15-minute floor (including after approval); OCI validation and independent identity proof still required, no refresh/fallback. Date-ineligible dispositions skipped/logged, structural invalidity and duplicates still refuse; unresolved 404 remains error. F07-F09 live evidence open; 6/9 corrective backlog addressed (67%) before new corrections are independently validated. PR #3 stays draft; no live OCI/AD calls or changes. Previous heads dea1445 and 04d1be7 both passed CI; new code requires fresh CI. See python-sdk/cm11/OPTION-B-READ-ONLY-AUDIT.md.

## CM11 F09 GovCloud acceptance preparation — 2026-12-11

F09 preparation (2026-12-11): GOVCLOUD-ACCEPTANCE.md and five blank templates cover the exact candidate/CI gate, F07/F08 live acceptance, separately approved discovery and workload/source scopes, pilot and every approved GovCloud region/scope, independent known-object reference, 19 NOT-RUN acceptance checks, signed governance inputs, output integrity, original evidence and hashes, legacy scheduled-job/consumer cutover and rollback, and independent release/operational-control/ATO decisions. Prior exact F08 documentation head dea14456884cced82408f01a033dc760bf59e340 passed SDK CI 48823442566 and repository CI 48823442602; 19/19 regression tests and synthetic pinned SDK signer construction previously passed. No live GovCloud credentials or AD data accessed; no live tests, policy modifications, group assignments, or scheduled-job changes performed. F07/F08/F09 remain open; corrective backlog F01–F09 remains 6/9 (67%). PR #3 is draft and unmerged; no merge until exact final candidate CI, independent review, live F07/F08/F09 approvals and scheduled-job migration acceptance. Collector release is not CM-11 operational closure or ATO approval.

## CM11 F08 federated SDK and RBAC preparation — 2026-12-11

F08 implementation (2026-12-11): added opt-in official SDK SecurityTokenSigner support in shared helper, enabled only by CM11 parser; named profile and expected auditor user OCID required. Loads existing approved local session token/key, no token issuance/refresh, CLI, credential fallback or credential content in startup error. Private scan plan marks expected identity PENDING-INDEPENDENT-REVIEW; operator declaration is not proof of principal. Actual Audit correlation and live directory/read permission acceptance are mandatory. Added 21-row NOT-RUN RBAC evidence template and runbook. Oracle API permissions corrected: ListInstances requires INSTANCE_READ (read instances); GetImage requires INSTANCE_IMAGE_INSPECT (inspect instance-images); GetBootVolume VOLUME_INSPECT; ListManagedInstanceInstalledPackages OSMH_MANAGED_INSTANCE_READ. The pinned SCCA home-tree inspect all-resources does not alone establish instance/package reads or all directory/source scope. No production policy changes. Existing F07/F08/F09 live gates and scheduled-job migration approval remain mandatory; corrective backlog remains 6/9 (67%).

## CM11 F07 federation design verification — 2026-12-11

F07 design verification (2026-12-11): jvnstudio/scca commit 5001da3e41cf1da0bca1cf00cf582bf003b01da1, Stack 02 AD group manifest and Stack 03 policy locals identify Compliance-Auditors as the intended nonprivileged on-prem AD sourced compliance role. Security-Auditors is separate. Stack 04 requires AD_SYNC, disables all five JIT provisioning/group switches and correlates SAML NameID to unique primary email. Actual deployed group SID/GUID, OCI group/domain OCIDs, Bridge sync, IdP settings, user membership, MFA and revocation remain unverified. Added AD-FEDERATION-VERIFICATION.md and nine NOT-RUN evidence rows. Shared SDK helper does not support federated security-token auth; F08 must validate or implement an approved user-bound signing method, not substitute admin/instance credentials. Stack 03 home-tree policy does not explicitly cover OSMH package read, image read or broader directory/ancestor visibility; inspect volumes may already be covered in the home tree. F07 design package complete; live F07 remains open. Corrective backlog remains 6/9 (67%); F08, F09 and scheduled-job migration acceptance remain mandatory merge gates. No deployment or identity changes.

## CM11 F04 provenance follow-up — 2026-12-11

Independent review follow-up (F04): added generated BlockstorageClient.get_boot_volume to resolve referenced boot-volume image_id and retain both source OCIDs. Missing lineage remains a review gap, denied/malformed reads remain errors. Optional --image-dispositions accepts a scope-bound exact tenancy/region/instance/image CSV with owner, independent reviewer, approval ID, current dates, restricted reference and SHA-256 pre-scan binding. Only matching fresh image HTTP 404 NotAuthorizedOrNotFound/NotFound is reclassified as a review gap; original response and approval retained in image_dispositions_applied.csv; no implied image approval. The software validates metadata but does not authenticate signatures or verify the owner's deletion claim. Removed orphaned SDK v1 test. Prior F06 14-test and full-suite CI passed at 99033ab; new F04 code requires new CI. Progress measure is corrective backlog F01–F09, not original implementation sprint. F07/F08/F09 remain open; F09 live GovCloud validation and explicit scheduled-job migration approval are mandatory merge gates. Main unchanged; no live tenancy access or IAM modifications.

## CM11 V2 F06 consolidation — 2026-12-11

F06 consolidation candidate: one active SDK collector, one active reconciler and one active mock suite under python-sdk/cm11/. Replaced both superseded collector entry points, legacy reconciler and CLI fixture with fail-closed retirement guards (exit 1); old test entry point delegates to the sole mock suite. Historical code verified at 8e7add63bf65fc5ceae7a28c5d247b2484e308f1. No silent argument or scope translation; migration requires explicit new command, reapproved identity boundary and evidence-consumer updates. Previous F02–F05 SDK check and 11 tests passed in run 48813764349; repository suite passed in 48813764762. New F06 gates require fresh CI. Main unchanged; live auditor/AD/RBAC and ATO remain pending. See python-sdk/cm11/MIGRATION.md.

## CM11 V2 F02–F05 correction — 2026-12-11

CM11-F02–F05 corrective implementation: review_gaps.csv and summary counts separate known host/package/source gaps from failed or malformed API reads. Exit 0 means technical collection completed, even when review gaps or prohibited software remain; control_result is always REVIEW-REQUIRED. TERMINATING/TERMINATED Compute excluded from current inventory and retained as exclusion controls. source_details image ID takes precedence, bootVolume OCID recorded without claiming image or host provenance; ambiguous image lookup 404 remains an API failure plus review gap because permission denial and deletion are indistinguishable. Added IdentityDomainsClient.list_dynamic_resource_groups via paginated SCIM; qualified/OCID rule resolution with ambiguity and missing-rule guards, no actual dynamic membership evaluation. Tests and pinned SDK surface check expanded to 11 tests; exact-code CI pending at the time of this note. PR #3 stays draft. Collector consolidation, live federated auditor/RBAC test, full host/manual evidence and ATO approval remain open. No OCI writes or AD changes.

## CM11 V2 independent review — quoted principal correction

Independent review of CM11 V2 identified quoted OCI principal matching as a merge blocker. Reimplemented the described fix because the reviewer patch file was not available in this session: quote-aware principal list splitting, balanced domain/group quote normalization, and case-insensitive ID prefix normalization. Parser change 9b9e59d; regression change 39a3ba1. The end-to-end mock now uses a quoted domain/group policy. CI must pass on corrected code before acceptance. Other review findings remain open: separate review gaps from API errors, exclude terminated Compute, handle boot-volume/deleted-image provenance, domain dynamic groups, consolidate three collectors, verify AD/JIT group mapping and actual auditor privileges. Keep PR #3 draft and main unchanged; no live OCI or AD changes.

## CM11 V2 validation update — 2026-12-11

CM11 V2 validation update (2026-12-11): GitHub Actions run 48807231785 passed the initial seven V2 tests and full repository regression, but skipped SDK-surface verification because OCI was absent. Added a full mocked inventory/reconciliation test (ancestor policy, two-page SCIM, authorized domain group, prohibited software, missing provenance); repository run 48808617382 passed. Dedicated pinned-SDK workflow run 48808697866 on code commit 5794cae6f75ad99252e8404f9158dad6b390e828 installed OCI 2.185.1, passed exact client/method and selected model checks, read-only self-check and all eight V2 tests. This is credential-free validation, not live service or permission proof. Added IAM-POLICIES.md (candidate only). Actual on-prem AD group, domain permission mapping, live GovCloud inventory and ATO sign-off remain unverified; nested/default-domain and multi-source/digest governance limitations remain. No production changes. PR #3 remains draft; final documentation-only head requires its own CI check before merge.

# CM11 V2 corrective development — 2026-12-11

A separate development candidate is at `python-sdk/cm11/` on `cm11-sdk-v2`. Main already contains an SDK collector at `cm11-01/cm11-01-software-installation-control.py`; the older README/task list identified only the shell collector. Both original collectors are preserved. V2 combines the expanded SDK inventory (classic and domain-qualified membership, ancestor policy scope, compute images, OSMH, OCIR) with the three-source legacy reconciliation and guarded scope/approval flow. Package source provenance uses the generated model's software_sources list, not nonexistent source-name fields. Missing source, denied reads and host coverage gaps are explicit. No production access, policy changes, AD assignment or live evidence occurred. New tests authored; exact-head CI, pinned SDK model verification, full end-to-end test, auditor federation validation and ATO sign-off are pending. Do not merge or call ATO-ready without validation. See `python-sdk/cm11/README.md` and `AUDITOR-TEST-PLAN.md`.

# Implementation Handoff

**Updated:** 2026-10-01

**Working branch:** `codex/network-gap-analysis`

**Published base before gap-analysis publication:** `d112e38` (`main`)

**Current milestone:** Tasks 1–3, 7, 9–14 collector implementations complete; Tasks 6 and 8 partial; live/manual/approval evidence pending

**Delivery:** Gap analysis rebased onto current SI04-01 `main`; focused and full repository mock gates pass locally

## Supplemental update — CPU utilization V4.1.1 (2026-12-10)

Commit `49dd8c6` applies the supplied and tested layout diff directly to reviewed main `5c7fba6`. Filename remains `cpu-utilization-v4.1.sh`; `VERSION=4.1.1` distinguishes new evidence from earlier V4.1 captures. Root usage stays on line 2. Additional filesystems are capped at two below 40 rows and five on taller interactive terminals, with a hidden-mount count and `m` hint when space permits. Full static inventory is displayed at 45+ rows, available under `d` at any size and retained in redirected output. Duplicate compact storage legend and interactive load line are removed, preserving the status-line load and redirected load line. Detailed metrics and redirected output now explain that free means df available to unprivileged users, usage percent is used/(used+available) rounded up, and reserved blocks/overhead can make used+available smaller than total. Existing capacity labels and collection behavior are preserved.

Validation: **Full-script regression PASS (external reviewer, reviewed base and supplied layout patch)**. Reviewer confirmed root line 2 from 80x10 through 120x45, terminal width/height compliance, complete piped filesystem evidence including spaces in mount paths, `m`/`d`/quit keys, and restored layout panels: 80x30 disk/network/history; 80x35 and 80x40 add processes; 80x24 disk only. **Performance benchmarking complete (external reviewer):** 2.99–3.01 s user CPU over 30 frames versus earlier V4.1 3.58–3.62 s (~17% lower), with no reported layout patch penalty. Published source verified by readback; the version bump and df explanatory text are additional source-verified changes, not independently runtime-tested. Final-commit rerun recommended for evidence; live OCI Government Cloud testing remains pending.

## Supplemental update — V4.1 visible disk usage correction (2026-12-10)

Commits `4570f97` and `01690cd` fix the missing main-screen disk capacity: root `/` is explicitly requested first and displayed directly below the VM title, with percent used and used/free/total binary-unit values (compact U/F/T with legend on narrow screens). Other mounted filesystems now receive layout budget ahead of history/process panels, up to five additional mounts in interactive mode. Press `m` for all collected filesystem rows and exact used/available/total bytes, now placed before network/disk I/O in the detailed metrics view. The collector uses GNU df selected columns and C locale, preserves spaces in mount paths and deduplicates identical targets. Root usage remains visible even when optional panels are omitted; if collection fails, it reports unavailable. Do not sum filesystem rows as physical capacity because separate mounts may share backing storage. Previous versions and existing V4.1 I/O collectors remain intact.

Validation: Published source readback passed. A local isolated Bash copy of the filesystem collector passed syntax, synthetic root ordering, duplicate suppression, mount path spaces, malformed row rejection and real GNU df root collection checks. Full script runtime, terminal width/height regression, performance and live OCI Gov VM testing remain pending. This is an in-place V4.1 fix, not a new major release.

## Supplemental update — CPU utilization V4.1 (2026-12-10)

`cpu-utilization-v4.1.sh` extends corrected V4.0 without overwriting it. Initial commit `580c5c4`; follow-up `609590d` removes per-disk formatting subprocesses and uses kernel uptime for network rate timing. The dashboard adds disk read/write IOPS and throughput; `m` opens scrollable live metrics, `j/k` scroll and `d` retains configuration inventory. Redirected frames include detailed metrics with exact byte counters, per-device disk I/O, read/write latency, average queue depth, in-flight requests, busiest-device busy percentage, CPU/iowait/steal, 1/5/15-minute load, memory/swap and filesystem used/free/total bytes and df usage percent. Diskstats sectors are converted using 512 bytes. Disk rates use elapsed kernel uptime, reject negative deltas and rebaseline new/reappearing devices; aggregates cover leaf whole devices, avoiding partitions and stacked-device double counting. Total counters are for currently selected guest devices/interfaces and can change on resets or topology changes. Network rates inherit aggregate selected-interface behavior; no-interface, reset and hotplug cases need validation. Disk metrics describe guest block-layer activity, not OCI control-plane metrics or volume service guarantees. Remote filesystems remain opt-in; filesystem usage is separate from I/O. Main dashboard may omit lower-priority panels on short terminals; metrics view and redirected output expose them.

Validation: Published source and V4.0 preservation verified; no new full-script Bash syntax/runtime, fixture, terminal or performance tests were executed in this turn. V4.1 performance, counter resets, device selection, navigation and live OCI Gov VM testing remain open. Prior V4.0 review results do not certify V4.1.

## Supplemental update — V4.0 review corrections (2026-12-10)

Commit `8f7624d` fixes the three issues identified in the review of main at `f9e667d`: the no-jq shapeConfig fallback accepts flat JSON containing unrelated strings (including escaped quotes), booleans and nulls; numeric values retain meaningful fractional digits but trim trailing decimal zeros (4.0 -> 4); the duplicate kernel display in the status line is removed. The original nine-line diff was not available, so this is a targeted equivalent implementation rather than an exact application. The fallback remains a flat-object parser; nested JSON requires jq, and malformed or duplicate target properties are rejected by the fallback. Earlier versions remain unchanged.

Validation: **Full-script regression PASS (externally reported, reviewed base f9e667d)** covering whole-script execution, IMDS failure modes, hostile values, opt-in OCIDs, d/j/k navigation, widths and heights. **Performance benchmark complete (externally reported):** V4 3.4–3.7 s versus V3.2 3.4 s user CPU over 30 frames. The new parser helper passed independent local Bash syntax and mixed-type shapeConfig checks with and without jq, decimal normalization, and rejection of nonnumeric/negative targets; the fallback also rejected duplicate target keys, malformed/trailing-comma JSON and misleading string values. The published source was verified by readback. Full regression and performance tests have not been rerun on the corrected commit; live OCI Government Cloud testing remains pending.

## Supplemental update — CPU utilization V4.0 (2026-12-10)

`cpu-utilization-v4.sh` (commit `9e3305b`) extends optimized V3.2 without modifying earlier versions. It adds startup-cached OCI and Linux VM configuration, a compact/tall-terminal dashboard header, `d` inventory toggle with `j/k` scrolling, and `--details` / `-d` for an untruncated UTC-stamped inventory. OCI IMDSv2 allowlisted fields include shapeConfig (OCPUs, allocated GB, configured Gbps, max VNIC attachments), realm, lifecycle state, creation time and agent disable flags, plus V3.2 identity and placement. `--identifiers` explicitly opts into instance/compartment/image OCIDs and guest global-scope IP addresses. No credentials, SSH keys, custom metadata, or user data are queried. Guest inventory includes distribution, kernel, architecture, CPU model/vendor, online vCPUs, topology, guest-reported startup CPU frequency/max frequency, hypervisor, guest RAM/swap, boot UTC, NIC link state/MTU/speed, block-device sizes and PCI display/GPU devices when optional local tools expose them. Configured OCI bandwidth, guest link speed and measured throughput are distinct; guest MHz is not a guaranteed physical CPU clock. Missing values are labeled unavailable, and metadata is not polled during live frames. Optional tools include curl, jq, lscpu, lsblk, lspci and ip. Oracle reference: https://docs.oracle.com/en-us/iaas/Content/Compute/Tasks/gettingmetadata.htm.

Validation: Published source readback and preservation of V3.2 verified. Isolated Bash syntax and value checks for the copied shape_number helper passed both with jq and without it (four documented numeric fields, disallowed key, string and negative rejection; duplicate key rejection in fallback). Full V4 syntax/run, terminal navigation/height, startup latency and CPU benchmark, mock IMDS integration, ARM/x86 and live OCI Gov VM testing remain pending. Inventory is intentionally limited to guest-visible and allowlisted IMDS fields, not a complete OCI Console/control-plane resource inventory. Existing V3.2 Unicode width limitations are inherited.

## Supplemental update — V3.2 performance correction (2026-12-10)

Applied the supplied review diff to `cpu-utilization-v3.2.sh` in commit `070dd66`: strip SGR sequences for a fast-path length check, invoke the existing character clipper only near the terminal edge, reserve the final terminal column, and correct singular vCPU grammar. Also removed the duplicate UTC timestamp in redirected output (the dedicated UTC line remains). Version remains 3.2; older files are unchanged.

Full-script regression: **PASS — externally reported** for the reconstructed V3.2 plus the supplied clipping/grammar patch. Review reported normal IMDS six calls, unreachable one call, correct HTTP/no-curl errors, hostile name sanitization, expected iowait 10% and steal 15%, counter regression handling, and no last-column lines at 46/50/80/120 columns after the fix. User CPU over 30 frames at 80 columns: V3.1 3.4 s; reconstructed V3.2 before fix 8.2–8.4 s; after supplied fix 4.6–4.8 s (about 43% reduction using range midpoints). These are reviewer measurements, not a new independent benchmark. The exact published source changes were verified by readback; the additional UTC deduplication was source-reviewed only. The fast-path margin assumes ordinary single-width text with limited wide glyphs; arbitrary multi-wide-character metadata or process names have not been comprehensively validated. Non-UTF-8 locale retains automatic ASCII behavior. Live OCI Government Cloud testing remains pending; rerun the regression harness against the final commit when available.

## Supplemental update — CPU utilization V3.2 (2026-12-10)

`cpu-utilization-v3.2.sh` was reconstructed from published V3.1 and the supplied V3.2 change report because the original local patch was not accessible. It adds the version flag, OCI shape/canonical region/short AD and FD, bounded six-field IMDSv2 lookups with an early stop for unreachable/no-curl, hostname status, escape-sequence cleaning and 128-character name limit, interactive width clipping, aggregate iowait/steal, OS-visible vCPU count, and UTC timestamps for redirected frames. V3.1 remains unchanged. Published implementation commit `9d2f172`, sanitizer correction `9cac51e`. Seven isolated Bash helper assertions passed for ANSI CSI/OSC cleanup, ASCII and colored clipping, wide characters, and CPU ratio bounds. These are not full-script tests; original patch's reported harness results do not certify this reconstruction. Full Bash script syntax/runtime, terminal-size integration and live Gov OCI metadata remain to be verified. V3.1 implementation commit `04bbd6d` is the parent of its handoff commit `9d6d564` and is present in main.

## Supplemental update — CPU utilization V3.1 (2026-12-10)

`cpu-utilization-v3.1.sh` displays OCI Console instance display name, OCI hostname and OS hostname in the dashboard header. Reads only `hostname` and `displayName` via local IMDSv2 once at startup, using optional curl with proxy bypass, bounded timeouts and no redirect or IMDSv1 fallback. Missing metadata is marked unavailable and the node title falls back to OCI hostname or local OS hostname. V3 and V2 remain unchanged. Existing monitoring and height budgeting retained. Published source verified; five isolated mocked identity-helper checks passed (success, timeout, null, control-character cleanup and field restriction). Full script and live OCI VM runtime not tested.

## Supplemental update — CPU utilization V3 (2026-12-10)

`cpu-utilization-v3.sh` adds a dedicated top dashboard line labeled `VM NODE:` with the local Linux hostname, falling back to `/proc/sys/kernel/hostname` and then `unknown`. The existing system status line follows it, and the existing header-height calculation accounts for the extra row. V2 is preserved. This is a local Bash monitor, not an OCI API audit collector; no OCI SDK or credentials are needed. Source and published file verified; live Linux/OCI VM execution not verified.

## Supplemental milestone — old-to-new landing-zone migration checklist

`LANDING-ZONE-MIGRATION-CHECKLIST.md` is the execution checklist for moving legacy OCI resources from old landing-zone compartments into the new landing-zone structure, with special handling for the old `172.16.0.0/16` network and the new `10.0.0.0/8` network boundary.

The checklist deliberately separates a **compartment move** from a **network/workload migration**. Moving a VCN preserves the old VCN/CIDR, and moving a Compute instance does not move its boot volume or VNIC. Workloads that must leave `172.16` therefore use service-specific rebuild, restore, reattachment, replication or cutover procedures into the new `10.x` subnets rather than being marked complete after a compartment change.

Execution is ordered by dependency: discovery/freeze; target compartment/IAM/security readiness; new VCN/DRG/FastConnect/DNS; shared storage; databases; Compute; OKE/containers/Functions/API; load balancers; monitoring/logging/SIEM; Terraform/CD3 state reconciliation; application cutover; post-migration dependency rescan; and separately approved decommissioning. No gap-analysis result is deletion authorization.

The checklist uses `python-sdk/environment-gap-analysis/oci-network-gap-analysis.py` as the pre- and post-migration inventory source. Final acceptance requires a repeat scan showing no unapproved `172.16` dependency, clean owner/security/change approvals, working backups/monitoring/logging, and reconciled Terraform/CD3 state before old resources are removed.

The migration checklist was simplified on 2026-10-01 into a concise 14-step execution list while retaining the critical rule that a compartment move is not the same as a `172.16` to `10.x` network migration.


## Latest milestone — Task 14 SIEM integration / CrowdStrike forwarding

`si04-01-siem-crowdstrike-forwarding.py` is the canonical SI-4/AU-12 workflow.
It uses Oracle's OCI Python SDK with `ServiceConnectorClient` and
`LoggingManagementClient`. It inventories all Service Connector Hub connectors
and all OCI log groups/logs in the selected scope, cross-references log sources
to connectors, and flags connectors whose name or HTTP target URL contains
`crowdstrike` or `falcon` keywords as CrowdStrike targets.

The normal run discovers the tenancy and active compartments, requires an exact
tenancy or compartment OCID twice, prints every target, SDK method, output path
and sensitivity boundary, then requires exact uppercase `YES`. Automation
requires `--non-interactive`, the complete exact OCID set and
`--approve-scan YES`.

The workflow separates OCI configuration facts from organizational authority.
Connector records prove a forwarding path exists in OCI configuration; they do
not prove the path is active, correctly scoped, or that the SIEM has received
the intended events. Five governance inputs complete the evidence picture: the
operator confirms connector scope applicability, executes test events with SIEM
receipt proof, records owner approval, and produces an exact count-bound
monthly review.

Evidence instructions are in `TASK14-SIEM-CROWDSTRIKE-EVIDENCE-GUIDE.md`. The
focused mock gate is `tests/test-si04-01-siem-crowdstrike-forwarding.py`; it
covers connector inventory with CrowdStrike/SIEM detection, log source
coverage, forwarding cross-reference, deduplication, formula safety,
private/immutable output, double-OCID/plan/`YES`, strict automation, refusal
before workload clients, denied call error ledger, secret redaction,
template generation, count-bound review validation and mutating-method
self-check.

Task 14 is not audit-complete. Scope confirmation, test events, SIEM receipt
proof, CrowdStrike configuration screenshots, owner approval and the monthly
review are still required.

## Supplemental milestone — old/new environment gap analysis

`python-sdk/environment-gap-analysis/oci-network-gap-analysis.py` is a new
read-only OCI Python SDK workflow for pre-decommission gap analysis. Defaults
match the requested boundary: resources created before `2026-01-01`, old CIDR
`172.16.0.0/16`, and new CIDR `10.0.0.0/8`; each value is explicit and
overrideable so the retained scan plan records the exact comparison.
Optional repeatable old landing-zone root compartment OCIDs are validated
against discovery and confirmed twice. Every discovered descendant must be a
scan target. Automation uses a separate exact
`--confirm-old-landing-zone-compartment-ocid` set.

The collector inventories VCN/subnet/VLAN, DRG attachments and associated network objects,
Compute instances/VNICs/private IPs and attached Block/Boot Volume groups,
classic and network load balancers,
Base/Autonomous/MySQL/PostgreSQL databases and VM clusters, plus OKE, API
Gateway, Bastion, FSS mount targets and Functions applications. It builds
resource dependency edges, propagates old/new network identity, and separates
`KEEP-CANDIDATE`, `KEEP-SHARED`, `REVIEW-DESTROY-CANDIDATE`, dependency-ordered
review, old-landing-zone review and fail-closed `HOLD-*` results. A dedicated
CSV lists every inventoried resource under a confirmed old landing-zone root
or discovered descendant.

No result is deletion authorization. Only an all-phase, error-free,
tenancy-wide scan with no unresolved reference can emit a destroy-review
candidate. Compartment scans, omitted phases, denied/malformed SDK calls,
unknown dates and unresolved cross-compartment references hold the disposition.
The decision template still requires business/technical ownership, migration,
dependency, backup/export, retention/legal-hold, security and change-control
approval.

Normal/manual execution discovers the tenancy and compartments, requires the
selected OCID twice, prints cutoff/CIDRs/targets/methods/outputs and requires
exact uppercase `YES`. Automation requires every exact resolved target OCID
and `--approve-scan YES`. Evidence is private, formula-safe, timestamped and
manifested. The script has no update/delete/terminate operation and uses only
generated Oracle SDK list/get methods.

Second review on 2026-09-29 closed collection-order and fail-closed gaps:
cross-compartment Block/Boot Volume attachments now reconcile after all target
compartments, missing DRG/FSS/volume/VNIC relationships become explicit
unresolved evidence, and any unresolved relationship anywhere closes the
global destroy-review gate. The exact phase plan no longer advertises
`get_vnic` for a core-network-only run. Shared-helper lint findings were also
corrected without changing behavior.

Validation on 2026-09-29: all 17 focused regressions pass; the three CP-9 SDK
collectors' 15 regressions remain green; SDK 2.185.1 exposes every referenced
client/method; exact generated signatures were checked, including keyword-only
NSG/private-IP calls and FSS's required availability-domain argument. No OCI
credentials were available, so a live tenancy run remains required. Repeat in
every region containing candidate resources and manually cover service-specific
private endpoints outside the documented inventory, DNS/external consumers,
guest/application dependencies, Terraform state and authoritative owner/change
records.

## Next implementation target

Tasks 15 is N/A. Task 16 is contingency planning: RTO/RPO, BIA, communications
bridge, recovery procedures, draft ISCP and test plan. This task does not have
an OCI collector component; evidence is entirely organizational documentation.
Confirm whether any OCI configuration facts (backup policies, replication
settings, region subscriptions) should be captured by a lightweight collector
before proceeding to the documentation scaffolding.

## Prior milestone — Task 13 Okta/DOJLogin federation

`ia02-01-federation-configuration.py` is the canonical applicability-first
Task 13 workflow. It uses only Oracle's generated Identity and Identity Domains
clients. It inventories domains, providers, safe app linkage, sign-on
policies/rules and authentication-factor settings without exporting client
secrets, hashed secrets, tokens, passwords, SAML metadata XML, raw
certificates, MFA seeds, bypass data or recovery data.

The normal run discovers the tenancy and active compartments, requires an
exact tenancy or compartment OCID twice, prints every target, SDK method,
governance input and output, then requires exact uppercase `YES`. Manual
`-c`/`-n` retains the same gate. Automation requires every exact resolved
target OCID and `--approve-scan YES`.

The Oracle Identity `list_domains` endpoint has no subtree flag. Tenancy mode
therefore queries root and every active discovered compartment separately and
de-duplicates domain OCIDs. A compartment mode is supported for investigation,
but remains explicitly `INCOMPLETE` for the tenancy-level Task 13 conclusion.

Identity Providers, Apps, Policies and Rules use the existing generated SCIM
start-index helper. Oracle SDK 2.185.1 exposes
`list_authentication_factor_settings` with `page`/`limit` while returning a
`resources` collection, which is incompatible with both Oracle's normal
`items` paginator and start-index paging. The documented shared
`sdk_resources_page_list` guard follows only generated response page tokens,
uses Oracle retries and rejects malformed/repeated pagination; no custom REST
request or model exists.

The technical run generates an exact provider register. Every discovered
provider, including inactive/unrelated candidates, requires an owner-approved
`APPLICABLE` or `NOT-APPLICABLE` disposition. Applicable rows bind the exact
configuration snapshot plus selected app/policy/rule keys to an external
configuration reference/hash. A second stage requires approved
`AUTHENTICATION`, `MFA`, `PROVISIONING`, `DEPROVISIONING` and `GROUP-MAPPING`
tests for every applicable provider. OCI facts alone never become an approval,
compliance result or N/A decision.

Instructions are in `TASK13-OKTA-DOJLOGIN-EVIDENCE-GUIDE.md`. The focused gate
is `tests/test-ia02-01-federation-configuration.py`; it covers both Identity
Domains pagination shapes, tenancy expansion, compartment-only status,
repeated-page rejection, stable snapshot binding, secret exclusion,
private/formula-safe/immutable output, manual and automation refusal before
directory reads, denied calls, exact provider coverage and all five test types.

Task 13 is not audit-complete. Run it tenancy-wide, resolve collection errors,
obtain the authoritative Okta/DOJLogin/provider dispositions and restricted
external configuration export, complete certificate/mapping review, execute
and approve all five tests, and archive the signed final package.

## Next implementation target

Task 14 is SIEM integration and CrowdStrike log forwarding. Start by confirming
which OCI and CrowdStrike sources are in scope, then design source-coverage,
forwarding-configuration, test-event, SIEM-receipt and owner-approval evidence.
Continue using the pinned OCI Python SDK, mandatory exact scope confirmation,
full pre-scan plan, exact `YES`, strict automation and memory update rules.

## Prior milestone — Task 12 account management

`ac02-01-account-management.py` is the canonical AC-2 workflow and the third
collector under the user-directed Oracle OCI Python SDK standard. Generated
classic Identity and Identity Domains clients collect users, groups,
memberships, dynamic groups, classic authentication/network policy, credential
metadata and IAM policy statements. Credential values and SCIM password/MFA
recovery material are never selected or written.

The normal run requires an exact discovered tenancy or compartment OCID twice,
prints every target, identity and policy scope, SDK operation, governance input
and output, then requires exact uppercase `YES`. Manual `-c`/`-n` retains the
same gate. Automation requires `--non-interactive`, the complete exact target
OCID set and `--approve-scan YES`.

Classic list operations use Oracle pagination/retries. The Identity Domains
generated SCIM responses use start-index/total-result pagination rather than
`opc-next-page`, so `lib/oci_audit_sdk.py` now has a narrowly guarded
`sdk_scim_list` helper. It still calls only generated `list_users` and
`list_groups` methods and fails on malformed, changing or incomplete response
shapes.

The workflow separates technical facts from authority. OCI OCIDs de-duplicate
classic and Identity Domain accounts/groups. Policy statements and the built-in
Administrators grant are privilege candidates, not effective-access decisions.
Five organization-owned inputs establish the account register, membership and
privilege decisions, inactivity policy and lifecycle procedure. A reconciliation
run generates the exact current snapshot/count-bound monthly-review template;
the final run validates all six inputs.

Evidence instructions are in `TASK12-ACCOUNT-MANAGEMENT-EVIDENCE-GUIDE.md`.
The focused gate is `tests/test-ac02-01-account-management.py`; it covers both
pagination models, de-duplication, access/privilege binding, secret exclusion,
denied and malformed collection, private/formula-safe immutable output,
double-OCID/plan/`YES`, strict automation, refusal before account calls,
inactivity decisions and full governance validation.

Task 12 is not audit-complete. Live collection, authoritative HR and service
account records, manager/approver proof, unused-account disposition,
Okta/DOJLogin, host-local, database-native, application and break-glass
coverage, the approved monthly review and archive references are still needed.

## Prior milestone — Task 11 configuration change tracking

`cm03-01-configuration-change-tracking.py` is the canonical CM-3 workflow and
the second collector under the user-directed Oracle OCI Python SDK standard.
It uses guarded Identity scope discovery plus Audit `get_configuration` and
paginated `list_events`; no mutating SDK method is allowed.

The normal run requires an exact discovered tenancy or compartment OCID twice,
prints the region, time window, every target, every SDK method and every output,
then requires exact uppercase `YES`. Manual `-c`/`-n` still confirms every
resolved OCID twice. Automation requires `--non-interactive`, the exact complete
target-OCID set and `--approve-scan YES` after the plan is printed.

Collection is divided into seven-day Audit windows per compartment and records
the tenancy retention setting. A requested period outside retention, or a
failed Audit query, makes collection incomplete. The evidence export excludes
identity credentials, request parameters/headers and response headers/payloads;
only minimum event metadata plus state/additional-detail hashes are retained.

The workflow separates OCI facts from organizational authority. Mutating event
names create change candidates; read events remain facts; unresolved non-read
events remain review candidates. Exact Audit event or grouping IDs join live
events to Remedy CRQs. Separate inputs validate System Owner approval timing,
Emergency post-approval, representative samples and an exact snapshot/count-
bound monthly review. A successful technical run never becomes an approval
decision.

Evidence instructions are in
`TASK11-CONFIGURATION-CHANGE-TRACKING-EVIDENCE-GUIDE.md`. The focused gate is
`tests/test-cm03-01-configuration-change-tracking.py`; it covers SDK pagination,
retention, payload exclusion, formula safety, change classification, failed
attempts, double-OCID/plan/`YES`, strict automation, refusal before Audit calls,
denied reads, malformed response shapes, output collision, exact CRQ binding,
approval timing, samples and monthly-review validation.

## Earlier milestone — Task 10 vulnerability tracking

`ra05-01-vulnerability-tracking.py` is the canonical RA-5/SI-2 workflow and the
first collector under the user-directed Oracle OCI Python SDK standard. The
reviewed SDK is pinned in `requirements-oci-sdk.txt`; shared authentication,
pagination, retry, guarded list/get, error and private-output primitives are in
`lib/oci_audit_sdk.py`.

The collector covers Compute and OCI Container Registry asset visibility, VSS
host/container targets, latest scan results and detailed CVE/package findings.
It resolves target objects across compartments on tenancy runs and uses
`UNKNOWN`, never `NO`, when an exact-compartment run cannot exclude an
out-of-scope target object.

The workflow separates technical facts from organizational decisions. It
generates an SLA-policy template and ingests only an authority-approved SLA;
uses stable finding keys to reconcile remediation owner, ticket, planned date,
follow-up and time-bound exceptions; and validates a monthly review against the
exact snapshot SHA-256 and current counts. Collection errors retain OCI status,
service code and request ID. Outputs are mode `0600` and formula-safe.

The mock gate is `tests/test-ra05-01-vulnerability-tracking.py`. It covers SDK
pagination, detailed host/container findings, cross-compartment target
resolution, exact-scope conservatism, mutation injection, manual and automation
refusal before workload clients, denied detailed reads and complete governed
reconciliation.

## Mandatory scope-selection standard

Root-cause correction: the earlier CP-9 and SC-28 implementations only set
interactive mode when `-i`/`--select-scope` was present, while their regression
cases also passed that flag. That allowed the tests to pass even though a
normal command containing only region/output options silently used the old
tenancy-wide path. The option parser and tests now exercise the real no-scope-
flag operator command for every canonical collector.

Scripts `cp09-01`, `cp09-02`, `cp09-03`, `sc08-02-in-transit-encryption.sh`,
`sc28-oci-encryption-at-rest.sh`, `cm07-01-open-ports-protocols-services.sh` and
`cm11-01-software-installation-control.sh` and
`cm02-01-configuration-baseline.sh` and
`cm08-01-component-inventory-baseline.sh` now default normal/manual runs to interactive
scope selection; `-i` / `--select-scope` are optional aliases. They discover
the tenancy and active compartments, display full OCIDs, require an exact
discovered OCID twice, print the resolved scan plan, and require exact uppercase
`YES` before workload-service collection. A tenancy selection means root plus
every active child compartment. Mismatch/refusal exits before the collector
loop, removes header-only CSVs and has dedicated fail-closed regressions for all
nine collectors.

The shared implementation is `lib/oci-scope-selector.sh`; regression coverage
is in `tests/test-scope-selection.sh`.

Every new or materially redesigned collector must follow
`SCRIPT-DESIGN-STANDARD.md`. `-c`/`-n` alone are scope selectors, not proof of
automation approval. New collectors require explicit automation mode, exact
resolved-OCID confirmation values and exact `YES` approval.

## Latest milestone — simplified Task 8 CM02 collector

At the user's direction, CM02-01 was reduced to one technical collection mode.
A normal command requires only region/output plus the mandatory scope gate; the
legacy `--inventory-only` flag is accepted as a no-op. The script no longer
accepts CI-register, approved-baseline or monthly-review inputs and no longer
publishes approval/reconciliation templates at the evidence-directory root.

Exit `0` now means only that technical collection and normalization completed.
Exit `3` is reserved for failed/malformed read collection and prints the exact
coverage/error paths. The summary uses `COLLECTION STATUS: COMPLETE` or
`INCOMPLETE` and no longer prints the confusing authorization-decision text.

The mandatory tenancy/compartment OCID-twice, resolved plan, exact `YES`, named
profile, strict automation, read-only source/runtime boundary, private output,
formula safety, image-owner compartment attribution and raw failure handling
remain intact. Task 8 is therefore tracked as Partial: the system owner still
must supply and reconcile an approved CI register, System Design Form/baseline,
monthly review, changes and exceptions outside this simplified collector.

## Latest milestone — Task 9 hardware/software component inventory

The canonical workflow is `cm08-01-component-inventory-baseline.sh`; the guide
is `TASK9-COMPONENT-INVENTORY-EVIDENCE-GUIDE.md`. The existing
`cm08-hw-sw-baseline.sh` remains the broad raw collector, now invoked only after
CM08-01 completes the scope and final approval boundary. It refuses direct
execution unless CM02-01 or CM08-01 supplies the exact approved caller, scope
and region handshake; wrapper discovery and raw calls also use a runtime
positive allowlist of list/get action variants.

CM08-01 requires the exact tenancy or every resolved compartment OCID twice,
prints the complete scope/profile/work/output plan, discloses that installed
package collection can be high volume and requires exact uppercase `YES`.
Automation requires `--non-interactive`, every exact confirmation OCID and
`--approve-scan YES`. One explicit region is mandatory; `-p/--profile` is
passed to IAM discovery and the raw inventory engine.

The workflow separates current technical facts from three governance records:

- approved prior component inventory: system/technical owner, environment,
  criticality, inventory status, baseline version and approval provenance;
- exact disposition of every monthly `ADDED`, `REMOVED` or `CHANGED` event,
  bound to both prior and current fingerprints;
- current count-bound monthly review: exact scope, unchanged/add/remove/change
  and coverage-gap totals, corrective action, reviewer and approver.

Stable component keys exclude mutable inventory state. Installed-package keys
exclude package version, so an upgrade becomes `CHANGED` instead of a false
removal/addition pair. Generated approval templates remain `PENDING-REVIEW`.
Supplied governance inputs receive SHA-256 provenance.

CM08-01 also publishes an explicit unmanaged/visibility gap ledger: compute
guest inventory without an authoritative agent join, package summaries without
detail, configured OKE pools without running-node inventory, mutable
Function/container image references, missing compartment OCIDs and the
provider-managed physical-hardware responsibility boundary. A valid review
must acknowledge the exact current gap count; the collector never hides these
limitations behind a successful API exit.

Task 9 work corrected the raw CM08 schemas so volume/boot attachments, FSS
exports, OKE node pools, containers, Functions, databases, OS-managed
instances and installed packages retain their compartment OCIDs. This extends
the Task 8 engine fixes without merging CM-2 configuration approvals into CM-8
inventory assertions.

Regression coverage is in `tests/test-cm08-01-component-inventory.sh` using
`tests/mock-oci-task8`. It covers inventory/template generation, stable keys,
unchanged matching, undispositioned and fully dispositioned changes,
count-bound review, package/profile propagation, coverage gaps, denied calls,
formula safety, manual/default/tenancy selection, strict automation and
refusal before workload collection. The focused gate and full repository suite
must pass on the exact commit published to `main`.

## Latest milestone — Task 8 configuration baseline

**Superseded on 2026-09-01:** the implementation details below describe the
former governed reconciliation mode. The current user-selected CM02 interface
is the simple technical collector documented above and in the Task 8 guide.

The canonical workflow is `cm02-01-configuration-baseline.sh`; the guide is
`TASK8-CONFIGURATION-BASELINE-EVIDENCE-GUIDE.md`. Configuration baseline maps to
CM-2, so the existing `cm08-hw-sw-baseline.sh` remains a separate CM-8 inventory
engine invoked only after CM02-01 obtains scan approval.

CM02-01 requires an exact tenancy or compartment OCID twice, prints the full
scope/profile/work/output plan and requires exact uppercase `YES`. Manual
`-c`/`-n` confirms every resolved compartment twice. Automation requires
`--non-interactive`, every exact confirmation OCID and `--approve-scan YES`.
One region is mandatory and `-p/--profile` is passed to discovery and inventory.

The workflow separates live facts from three signed organizational inputs:

- CI register: system/technical owners, criticality, environment, baseline ID,
  System Design Form reference, monthly frequency and registration approval;
- approved configuration baseline: expected attribute values, comparison,
  design/change/exception references and approval provenance;
- current monthly review: reviewer, findings/change/exception validation,
  corrective actions, approval and retained evidence reference.

Inventory-only creates all three templates. Full reconciliation reports match,
configuration drift, unregistered CIs, unbaselined attributes, incomplete or
ambiguous approvals and approved attributes not found live. Input SHA-256,
configuration fingerprints, private/formula-safe raw and canonical CSVs,
coverage, error and summary evidence are retained. An exact compartment is
passed to the CM08 engine with child expansion disabled; tenancy expansion is
disclosed in the approved plan.

Execution testing fixed three existing CM08 defects: undefined `dat` filters in
direct jq calls, double-encoded/blank image inventory and missing VNIC
compartment OCIDs. Raw stderr or downstream parser errors now force CM02-01
incomplete rather than hiding behind successful OCI calls.

Regression coverage is in `tests/test-cm02-01-configuration-baseline.sh` using
`tests/mock-oci-task8`. It covers complete matching, drift, missing baseline
coverage, current monthly review, denied collection, profile propagation,
formula safety, manual/default/tenancy scope paths, strict automation and
refusal before workload collection. The dedicated test and full repository
suite pass locally; require GitHub Actions on the exact published head before
merge.

## Latest milestone — Task 7 software installation control

The user directed Task 7 after the Task 6 CM-7 workflow. The canonical
collector is `cm11-01-software-installation-control.sh`; its evidence and manual
boundary guide is `TASK7-SOFTWARE-INSTALLATION-CONTROL-EVIDENCE-GUIDE.md`.

The collector is read-only and separates three evidence sources:

- OCI technical facts: candidate IAM installer/provisioner/publisher grants,
  classic group members, OSMH packages/controls, Compute boot images and
  Container Registry images/repositories;
- the signed organizational list of authorized installer principals/users,
  including manager, request process, technical control and approval;
- the signed approved software/resource list and current authoritative
  restricted/prohibited list.

The normal command discovers the tenancy and active compartments, requires the
exact tenancy or compartment OCID twice, displays the complete plan and starts
only after exact uppercase `YES`. A manual `-c`/`-n` run confirms every
resolved OCID twice. Automation requires explicit `--non-interactive`, one
exact `--confirm-scope-ocid` per resolved target and exact
`--approve-scan YES`. The region is mandatory.

For a child workload compartment, policy listing includes the tenancy and
ancestor attachment compartments because parent policies can affect the child;
the workload inventory still remains within the confirmed target. All calls
are list/get, response shapes are validated, failed calls produce explicit
coverage/error evidence and outputs are private, no-clobber and formula-safe.

OCI IAM has no API that returns a fully evaluated effective-policy decision.
The post-processor in `lib/cm11-01-reconcile.py` preserves every statement and
labels installation classification as candidate evidence. It recognizes OSMH
package installation, Compute image/instance provisioning, Container Registry
publishing and the separately labeled Oracle-documented built-in Administrators
grant. It expands classic IAM groups to visible members, retains dynamic-group
rules and causes exit `3` when a referenced identity-domain group remains
unresolved.

The two-pass workflow first runs `--inventory-only`, then uses the generated
authorized-installer and approved-software templates plus the organization's
restricted list. Full reconciliation reports unauthorized candidate
entitlements, unapproved software drift and restricted/prohibited matches. The
input-source output records row counts, provider/authority/references/dates and
SHA-256 hashes.

OSMH installed packages are authoritative only for successfully collected
managed instances. Compute-to-OSMH ID mismatches are `NOT-VERIFIED`, not proof
that OSMH is absent. Identity Domains membership, SSH/sudo/local admins,
break-glass, unmanaged/Windows inventory, Kubernetes/Functions/deployment
runtimes and installation/change samples remain mandatory manual evidence.

Regression coverage is in
`tests/test-cm11-01-software-installation-control.sh` using
`tests/mock-oci-task7`. It covers the full three-source reconciliation,
prohibited Telnet, authorized entitlement expansion, input hashes, technical
controls, denied package calls, malformed list responses, formula safety,
manual/default/tenancy scope paths, refusal/mismatch before collection, strict
automation and identity-domain gaps. Both the Task 7 test and the full
repository suite pass on the staged Task 7 tree. Require GitHub Actions on the
exact published branch head before merge.

## Latest milestone — Task 6 open ports, protocols and services

**Corrective status:** Task 6 is Partial. Do not use CM07-01 as complete audit
evidence until the findings and acceptance gate in `CM07-CORRECTIVE-REVIEW.md`
are closed.

The user directed Task 6 implementation before Task 5. The canonical collector
is `cm07-01-open-ports-protocols-services.sh`.

It inventories Security Lists, NSGs, their rules and their subnet/VNIC
associations. It defaults to tenancy/compartment discovery, exact double-OCID
confirmation, a complete pre-scan summary and exact uppercase `YES`. Manual
`-c`/`-n` runs also confirm every resolved OCID twice and require `YES`.
Automation must explicitly provide `--non-interactive`, every resolved OCID and
`--approve-scan YES`. A mismatch or refusal reaches no Networking command and
leaves no evidence CSV. The region is mandatory evidence provenance.

The evidence workflow separates OCI facts from organizational attestations:

- OCI Network/Cloud Operations runs the live inventory.
- System/application owners complete the generated mapping for the actual OCI
  resource, listener status/address/port/protocol, service, function and
  justification, with verifier/date/evidence references.
- The designated CCB/PPSM/ISSO authority approves the exact rule baseline.
- The designated PPSM/security-policy owner supplies the restricted list.
- Input-source evidence records provider, authority, reference, dates and file
  SHA-256.

The collector emits failure-aware inventory, actual-service mapping template
and reconciliation, approval template/reconciliation, restricted findings,
source provenance, coverage and a retained error ledger. Missing service
mapping, approval or restricted inputs cause exit `3` unless
`--inventory-only` was explicitly selected. Future approval/verification dates,
reversed date ranges and incomplete live-rule service mappings fail closed.

Regression coverage is in `tests/test-cm07-01-open-ports.sh` with
`tests/mock-oci-task6`. It covers successful inventory/reconciliation,
restricted SSH, actual-service verification, missing/incomplete mappings,
future/reversed approval dates, both OCI list shapes, missing inputs, denied
NSG rules, malformed JSON, formula-safe CSV, compartment/tenancy expansion,
manual flag-based confirmation, explicit automation refusal, double-OCID
mismatch, lowercase-`yes` refusal and mixed-scope rejection.

The three older CM-7 scripts remain legacy references and are not canonical
evidence sources.

The expanded CM07-01 mock suite passes locally, but mock success did not expose
the cross-compartment coverage or ICMP restricted-match defects found during
controlled use and source review. The legacy `cm07-openports.sh` produced useful
live output; `cm07-ppsm.sh` and `cm07-proof-opened-ports.sh` did not. Use the
legacy query behavior only as a comparison fixture. Static validation still
confirms all OCI wrapper sites are restricted to list/get.


## Prior safety hardening — SC-8

`SC08-SAFETY-REVIEW.md` records a second source-level review of
`sc08-02-in-transit-encryption.sh`:

The collector now uses the canonical `SC08-02` filename and `sc08-02_...`
evidence prefix. The obsolete unprefixed script and regression-test paths were
removed from this branch.

- 27 OCI wrapper call sites parsed and restricted to `list`/`get`;
- `network ip-sec-psk get` explicitly prohibited and injection-tested;
- default interactive double-OCID, pre-scan summary and exact-`YES` gate;
- invalid compartment, ambiguous scope and unknown service failures before
  collection;
- successful CLI JSON syntax/shape validation to prevent false zero assets;
- secure temporary files, private/no-clobber/formula-safe CSV output;
- missing volume encryption fields remain unknown instead of false disabled;
- backend TLS peer-verification disabled is an explicit review finding.

Tests are in `tests/test-sc8-safety.sh`,
`tests/test-sc08-02-in-transit-encryption.sh` and `tests/test-scope-selection.sh`.
Static/mock review passed; live OCI evidence remains pending.

## Prior milestone — Task 3

### `sc28-oci-encryption-at-rest.sh`

- Replaced discarded stderr with current-shell captured calls.
- Added row-level `collection_status`/`collection_error`, a
  compartment-by-service coverage CSV and a failed-call CSV.
- Added exit code `3` for any incomplete collection.
- Added read-only `--selfcheck`, `-n`, `-o` and confirmed double-OCID scope
  selection.
- Covers Block/Boot Volumes, Object Storage, FSS, Autonomous DB, Base DB,
  MySQL, PostgreSQL, Vaults and KMS keys.
- Corrected MySQL to the current `encrypt-data.key-generation-type/key-id`
  model.
- Does not fabricate a PostgreSQL CMK field; records platform encryption and a
  manual key-custody boundary.
- Added Vault type/lifecycle/deletion and KMS key `get` plus key-version `list`
  evidence.
- KMS rows include HSM/software protection, AES key shape, lifecycle/deletion,
  auto-rotation interval/last/next/status and version counts.
- Never retrieves key material or secrets.

### Task 3 manual evidence

`TASK3-MANUAL-EVIDENCE-CHECKLIST.md` covers run integrity, CMK-to-key
reconciliation, HSM/AES-256, key administrators, pending deletion, OCI Audit
rotation proof, manual rotation procedures, evidence handling and sign-off.

### Task 3 regression gate

Added `tests/mock-oci-task3` and `tests/test-encryption-at-rest.sh`. The success
path exercises every service and requires HSM AES-256 automatic-rotation plus
version history. A rotation-failure fixture must emit
`AUTO-ROTATION-FAILED`. A denied KMS key-list fixture must exit `3`, retain an
error ledger and produce attributed `DENIED/COLLECTION-FAILED` evidence and
coverage; it cannot produce a fake no-keys result.

## Prior milestone — Task 2

### `sc08-02-in-transit-encryption.sh`

- Replaced discarded stderr with current-shell captured calls.
- Added `collection_status` and `collection_error` to evidence rows.
- Added compartment-by-service coverage and failed-call CSVs.
- Added exit code `3` for any incomplete collection.
- Added `--selfcheck`, compartment-name filtering and output routing.
- Added confirmed tenancy/compartment discovery with exact double-OCID entry.
- Added Load Balancer backend-set SSL collection.
- Added CPE, IPSec connection, tunnel and DRG attachment/route context.
- Tunnel rows include lifecycle/status, IKE version, routing/BGP state,
  negotiated phase-one/phase-two algorithms and PFS.
- Both OCI tunnel objects are required per connection; any other successful
  count produces `IPSEC-TUNNEL-PAIR-INCOMPLETE`.
- The collector never retrieves an IPSec pre-shared key.

### Task 2 manual evidence

`TASK2-MANUAL-EVIDENCE-CHECKLIST.md` covers IPSec screenshots, Base DB
`sqlnet.ora`, encrypted FSS client mounts, NLB backend TLS, reconciliation,
evidence handling and reviewer sign-off.

### Task 2 regression gate

Added `tests/mock-oci-task2` and `tests/test-sc08-02-in-transit-encryption.sh`. The
success path exercises every Task 2 service and requires two independent IPSec
tunnel rows. A one-tunnel fixture must produce the incomplete-pair finding. The
denied path injects a 403 on the IPSec tunnel list and requires exit `3`, an
attributed `DENIED/COLLECTION-FAILED` row, denied coverage and an error ledger.
It also proves the failure cannot become `TUNNEL-DOWN`, `NO-IPSEC` or `NO-VPN`.

## What changed

### `cp09-03-backup-replication-check.sh`

- Added the same read-only `--selfcheck` boundary used by `cp09-01` and `cp09-02`.
- Added `-n` compartment-name filtering and `-o` output-directory support.
- Replaced command-substitution wrapper state with explicit captured OCI calls.
- Added `collection_status` and `collection_error` to every evidence row.
- Added a compartment-by-service coverage CSV.
- Added synthetic `COLLECTION-FAILED` rows when a primary service collection fails.
- A failed replica lookup now yields `replicated=UNKNOWN`, not a false `NO-REPLICA` finding.
- Retained the failed-call ledger and exit code `3` for incomplete runs.
- Reduced repeated API calls by collecting volume, boot-volume and FSS replica lists once per scope rather than once per asset.
- Added consistent support for both OCI list shapes: `.data[]` and `.data.items[]`.

### Regression tests

Added:

- `tests/mock-oci`
- `tests/test-cp09-03.sh`
- `tests/run.sh`

The mock exercises Object Storage, Block Volume, Boot Volume, volume backups,
FSS, Autonomous Database and Base DB. It also injects a `403` on the Block
Volume replica call and verifies all of the following:

- process exits `3`;
- the asset row is `DENIED` and `UNKNOWN`;
- coverage is `DENIED`;
- the failed-call ledger is retained;
- `NO-VOLUME-REPLICA` is not fabricated.

Latest full-suite result on 2026-09-24:

```text
PASS: CM03-01 SDK Audit collection, scope safety, CRQ approvals, samples and monthly review
PASS: AC02-01 SDK accounts, domains, groups, privileges, inactivity and approvals
PASS: CP-9, SC-8, SC-28, CM-7, CM-11, CM-2, CM-8, RA-5, CM-3, AC-2, IA-2 and environment gap-analysis static, read-only and mock test suite
```

Run with:

```bash
bash tests/run.sh
```

### Legacy collectors

`backup-storage.sh` and `oci_backup_audit.py` are now explicitly marked
deprecated. They remain as reference implementations but are not canonical
evidence sources because they lack the CP-9 family's row-level collection
integrity.

## Do not overstate the milestone

Task 1 code is ready for a controlled OCI run. Task 1 is not audit-complete.
The following operational work remains:

1. Run all three CP-9 collectors in each required region.
2. Use the exact compartment names for VCN, Shared Services and CD3.
3. Treat exit `3`, non-OK rows and unresolved principals as incomplete evidence.
4. Review findings and document accepted exceptions/remediation owners.
5. Store outputs in the approved restricted evidence location.
6. Record the evidence reference, operator, reviewer, dates and approval.

Do not commit live OCI CSVs or screenshots to this public repository.

## Task 2 is not audit-complete

1. Run the collector in every in-scope region and exact worksheet compartment.
2. For an operator run, retain the double-OCID and approved pre-scan summary;
   exact uppercase `YES` must precede service calls.
3. Require exit `0` and reconcile every coverage row and finding.
4. Complete `TASK2-MANUAL-EVIDENCE-CHECKLIST.md`.
5. Capture both IPSec tunnels, Base DB `sqlnet.ora`, FSS encrypted mounts and
   NLB backend TLS without capturing PSKs or other secrets.
6. Store and approve the package in the restricted evidence location.

Do not commit live OCI CSVs or screenshots to this public repository.

## Task 3 is not audit-complete

1. Run the collector in every in-scope region and exact worksheet compartment.
2. Require exit `0` and reconcile every coverage row, CMK OCID and finding.
3. Complete `TASK3-MANUAL-EVIDENCE-CHECKLIST.md`.
4. Confirm key administrators, HSM/AES-256 posture, rotation schedule/history
   and OCI Audit proof; document any approved manual rotation process.
5. Store and approve the package in the restricted evidence location.

Do not commit live OCI CSVs, key-administrator identities or screenshots to
this public repository.

## Next implementation task for Claude

Task 12 implementation is complete after the focused/full local gate. The next
worksheet item is Task 13 Okta/DOJLogin configuration. First determine whether
the integration applies, then collect approved configuration, provisioning and
deprovisioning behavior, authentication controls, test evidence and owner
approval without exporting secrets. Reuse AC02-01's `FEDERATION-LIFECYCLE`
boundary rather than treating OCI directory inventory as proof of the external
identity-provider process.

The outstanding corrective item is Task 6. Patch CM07-01 according to
`CM07-CORRECTIVE-REVIEW.md`, extend the mock suite and complete known-object
compartment and tenancy runs before promoting it again. Do not allow an
unresolved cross-compartment association to produce `OK` coverage or an
inactive-container conclusion, and do not apply transport-port overlap to ICMP.

Do not represent a successful RA05 technical run as vulnerability-management
approval. Complete the approved SLA, remediation tracker, exceptions,
follow-up, rescans, monthly review and non-VSS/third-party coverage described in
`TASK10-VULNERABILITY-TRACKING-EVIDENCE-GUIDE.md`.

Task 5 Continuous Monitoring Form review/feedback remains the earliest
unimplemented worksheet item because the user chose to advance Tasks 6–9
first. Do not represent it as complete; return to it when the user directs.

## Resolved Task 6 blocker

The legacy `cm07-proof-opened-ports.sh` stdin collision is superseded by the
canonical CM07-01 collector. Its post-processor receives the baseline path as
an argument and opens the CSV directly, while the embedded Python program alone
uses standard input.
