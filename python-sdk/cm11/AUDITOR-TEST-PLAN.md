# CM11 V2 — Option B auditor test plan (read-only)

**NOT RUN. Check and list only; never modify OCI or AD.**

1. Confirm existing Option B Default/OCI_Auditors mapping and Console sign-in from approved evidence; see [F07](AD-FEDERATION-VERIFICATION.md).
2. Compare existing effective access against the two-statement Option B baseline; record discrepancies, do not remediate. See [IAM baseline](IAM-POLICIES.md).
3. Auditor reviews visible SCCA workload data in Console. The optional bounded SDK mode is only for an already approved session path; no new authorization, keys or Cloud Shell.
4. Existing authorized owners separately provide required directory, ancestor policy, package and image/volume evidence. No use of owner credentials by the auditor. No mutation or privilege escalation tests.
5. Review known-object coverage, lifecycle, source lineage, provenance, disposition and governance inputs using existing evidence. Stale date dispositions are retained as not applied; a later ambiguous 404 still causes exit 3. Duplicate/malformed/structurally invalid dispositions refuse startup.
6. Verify refusal and expired/mismatched-token cases with offline mocks; report actual service denials if observed, do not manufacture them.
7. Follow [F08](AUDITOR-RBAC-VERIFICATION.md) and [F09](GOVCLOUD-ACCEPTANCE.md) for evidence correlation and independent review.

All acceptance templates start NOT-RUN. The optional scoped auditor SDK mode always yields partial/incomplete exit 3, never a full collection claim. Full owner mode retains normal exit semantics. Do not merge PR #3 until independent acceptance and review-only legacy-job migration approval. Do not change any schedule, resource or access as part of this audit. See [controlling decision](OPTION-B-READ-ONLY-AUDIT.md).
