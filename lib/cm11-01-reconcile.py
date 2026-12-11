#!/usr/bin/env python3
"""Retired legacy CM11 reconciler (historical Git commit 8e7add63).

Use the canonical V2 collector and its reconciliation module. Raw evidence
schemas and collection boundaries are not silently migrated.
"""
import sys


def main():
    print("RETIRED: legacy CM11 reconciliation; no evidence was generated.\n"
          "Use python-sdk/cm11/cm11-01-software-installation-control.py.\n"
          "Migration guide: python-sdk/cm11/MIGRATION.md", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
