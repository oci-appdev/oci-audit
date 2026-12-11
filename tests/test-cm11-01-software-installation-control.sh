#!/usr/bin/env bash
# Historical test path: forward to the sole active CM11 test suite.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "$ROOT/python-sdk/cm11/tests/test_cm11_v2.py" "$@"
