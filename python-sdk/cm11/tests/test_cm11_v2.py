#!/usr/bin/env python3
"""Credential-free regression tests for CM11 V2 (generated-client-shaped mocks)."""
import importlib.util
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import patch

HERE = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("cm11_v2", HERE / "cm11-01-software-installation-control.py")
import sys
sys.path.insert(0, str(HERE))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
import cm11_reconcile as r

ROOT = "ocid1.tenancy.test"
CHILD = "ocid1.compartment.test"
T = m.ScopeItem(CHILD, "Workload", "COMPARTMENT")


class FakeIdentity:
    def get_compartment(self, *args, **kwargs):
        return NS(data=NS(name="root"))

    def list_compartments(self, *args, **kwargs):
        return NS(data=[NS(id=CHILD, name="Workload", compartment_id=ROOT)])

    def list_groups(self, *args, **kwargs):
        raise AssertionError("Workload collection must not start")


def fake_oci():
    return NS(retry=NS(DEFAULT_RETRY_STRATEGY=object()),
              pagination=NS(list_call_get_all_results=lambda f, *a, **kw: f(*a, **kw)))


class Tests(unittest.TestCase):
    def test_read_only_selfcheck(self):
        self.assertEqual(m.main(["--selfcheck"]), 0)
        self.assertTrue(all(x.startswith(("list_", "get_")) for x in m.METHODS))

    def test_ancestor_scope(self):
        catalog = [m.ScopeItem(ROOT, "root", "TENANCY"), T]
        self.assertEqual(m.ancestors(catalog, {CHILD: ROOT}, [T]), catalog)
        with self.assertRaises(ValueError):
            m.ancestors(catalog, {CHILD: CHILD}, [T])

    def test_malformed_and_denied_are_not_empty(self):
        oci = fake_oci()
        c = m.Collection(oci, None, None)
        client = NS(list_instances=lambda *a, **kw: NS(data=NS(items=None)))
        self.assertIsNone(c.read(T, client, "list_instances", CHILD))
        self.assertTrue(c.ledger.incomplete)
        def deny(*a, **kw):
            e = RuntimeError("not authorized")
            e.status = 403
            e.request_id = "mock-request"
            raise e
        self.assertIsNone(c.read(T, NS(list_instances=deny), "list_instances", CHILD))
        self.assertEqual(c.ledger.errors[-1]["request_id"], "mock-request")

    def test_domain_resolution_and_collision(self):
        row = dict(identity_system="OCI-IDENTITY-DOMAIN", principal_type="GROUP",
                   principal_id="ocid1.group.one", principal_name="Audit/Installers",
                   user_id="u1", collection_status="OK")
        rows, status = r.entitlement_members("GROUP", "Audit/Installers", [row])
        self.assertEqual(rows, [row])
        self.assertEqual(status, "GROUP-MEMBERSHIP-RESOLVED")
        _, status = r.entitlement_members("GROUP", "Other/Installers", [row])
        self.assertEqual(status, "IDENTITY-DOMAIN-MEMBERSHIP-NOT-COLLECTED")
        _, status = r.entitlement_members("GROUP", "Audit/Installers",
                                           [row, dict(row, principal_id="ocid1.group.two")])
        self.assertEqual(status, "GROUP-NOT-RESOLVED")

    def test_candidate_only(self):
        self.assertIn("OS_PACKAGE_INSTALL", r.classify_capabilities("allow", "manage osmh-family"))
        self.assertIn("CONTAINER_IMAGE_PUBLISH", r.classify_capabilities("allow", "use repos"))
        self.assertEqual(r.classify_capabilities("deny", "manage all-resources"), [])
        self.assertEqual(r.classify_capabilities("allow", "read all-resources"), [])

    def test_refused_before_workloads_or_outputs(self):
        oci = fake_oci()
        with tempfile.TemporaryDirectory() as d:
            with patch.object(m, "build_auth_context", return_value=NS(tenancy_id=ROOT, auth_label="MOCK", profile="DEFAULT")), \
                 patch.object(m, "build_client", return_value=FakeIdentity()), \
                 patch.object(m.Collection, "identities", side_effect=AssertionError("Collection started")), \
                 patch("builtins.input", side_effect=[CHILD, CHILD, "no"]):
                result = m.main(["-r", "us-langley-1", "--inventory-only", "-o", d], oci)
            self.assertEqual(result, 1)
            self.assertEqual(list(Path(d).iterdir()), [])

    def test_automation_mismatch(self):
        oci = fake_oci()
        with tempfile.TemporaryDirectory() as d:
            with patch.object(m, "build_auth_context", return_value=NS(tenancy_id=ROOT, auth_label="MOCK", profile="DEFAULT")), \
                 patch.object(m, "build_client", return_value=FakeIdentity()), \
                 patch.object(m.Collection, "identities", side_effect=AssertionError("Collection started")):
                result = m.main(["-r", "us-langley-1", "--inventory-only", "-o", d,
                                 "-c", CHILD, "--non-interactive", "--confirm-scope-ocid", ROOT,
                                 "--approve-scan", "YES"], oci)
            self.assertEqual(result, 1)
            self.assertEqual(list(Path(d).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
