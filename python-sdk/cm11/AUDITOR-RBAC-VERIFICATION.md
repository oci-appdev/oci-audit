# F08 — Option B read-only RBAC verification

**NOT RUN. No policy, identity, credential, sign-in rule, network or resource changes.** Use the existing Default/OCI_Auditors role and OCI-Auditors-ReadOnly baseline from [Option B v1.3.2](OPTION-B-READ-ONLY-AUDIT.md). The auditor is Console-first. The current policy has no blanket tenancy grant. Do not add the previously proposed extra statements.

## Split evidence roles

The auditor checks visible SCCA inventory in the existing approved Console session and reviews restricted evidence. IAM/service owners provide separate list/get SDK outputs or existing approved exports for tenancy policies, directory, installed packages and external image/volume metadata using existing approved access. Record the actual principal/source and scope for each. Do not impersonate an auditor with owner credentials or give an auditor owner credentials. Compare existing effective grants with the exact two-statement baseline and flag extra grants as findings; never fix them.

The optional bounded SDK path is not an authorization. Only if the organization already permits that path for the actual user from the approved workstation/network, use the command in [Option B read-only audit](OPTION-B-READ-ONLY-AUDIT.md). Verify applicable Auditors-PIV and network controls for that path using existing records. Console B01–B13 are not proof of CLI/API sign-in. If not authorized, do not attempt the path; mark it NOT-APPLICABLE with reviewer rationale and use Console evidence. Cloud Shell token mode is unsupported.

Local token preflight checks the unverified JWT sub against the expected user OCID and exp for at least 15 minutes remaining, including after final scan approval. Fail closed for malformed or missing claims, mismatch or short lifetime; OCI still validates the signature during service calls. Independent Audit correlation is required where a user-bound SDK path is actually used. No token acquisition, refresh or fallback. Longer runs can still expire and must retain incomplete evidence. Never change sign-in controls or create new credentials to test.

## Evidence acceptance

The 21-row auditor-rbac-verification-template.csv assigns each surface to the appropriate existing authorized role. Test read access only. Negative permissions are checked by policy/role review and existing logs, not write probes. A missing authorization or inaccessible service is a recorded evidence gap. Compare every read surface to an independently approved known-object reference. A successful empty result does not prove absence outside its verified scope. The limited SDK workload mode always returns 3 and defers IAM, package and source data; this is expected partial evidence, not a full successful CM11 audit. All final combined evidence is reviewed manually; no automatic cross-role merge.

See [existing baseline and read permissions](IAM-POLICIES.md), [F07](AD-FEDERATION-VERIFICATION.md), [F09](GOVCLOUD-ACCEPTANCE.md). F08 remains NOT-RUN until actual role and evidence acceptance.
