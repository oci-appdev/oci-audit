#!/usr/bin/env python3
"""Retired Task 7 SDK v1 entry point (historical Git commit 8e7add63)."""
import sys


def main():
    print("RETIRED: CM11 SDK v1; no collection was started.\n"
          "Canonical collector:\n"
          "  python3 python-sdk/cm11/cm11-01-software-installation-control.py --help\n"
          "Migration guide: python-sdk/cm11/MIGRATION.md\n"
          "Reapprove scope and evidence format before changing automation.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
