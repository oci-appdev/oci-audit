#!/usr/bin/env bash
# Retired Task 7 collector. Historical implementation: Git commit 8e7add63.
# No OCI CLI, SDK calls, or evidence generation from this entry point.
set -euo pipefail
cat >&2 <<'EOF'
RETIRED: legacy CM11 shell collector; no collection was started.
Canonical collector:
  python3 python-sdk/cm11/cm11-01-software-installation-control.py --help
Migration guide: python-sdk/cm11/MIGRATION.md
Reapprove scope and evidence format before changing automation.
EOF
exit 1
