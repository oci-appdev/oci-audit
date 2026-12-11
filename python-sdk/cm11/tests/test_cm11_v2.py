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


def synthetic_token(subject="ocid1.user.mock", seconds=3600):
    import base64, json, time
    data = base64.urlsafe_b64encode(json.dumps({"sub": subject, "exp": int(time.time())+seconds}).encode()).decode().rstrip("=")
    return "synthetic." + data + ".signature"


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


    def test_quoted_policy_principal_resolution(self):
        domain = dict(identity_system="OCI-IDENTITY-DOMAIN", principal_type="GROUP",
                      principal_id="ocid1.group.domain", principal_name="SCCA-Admin/Ops-Admins",
                      user_id="u1", collection_status="OK")
        classic = dict(identity_system="OCI-CLASSIC", principal_type="GROUP",
                       principal_id="ocid1.group.classic", principal_name="Administrators",
                       user_id="u2", collection_status="OK")
        rows = [domain, classic]
        for principal, expected, row in [
            ("'SCCA-Admin'/'Ops-Admins'", "SCCA-Admin/Ops-Admins", domain),
            ('"SCCA-Admin"/"Ops-Admins"', "SCCA-Admin/Ops-Admins", domain),
            ("SCCA-Admin/Ops-Admins", "SCCA-Admin/Ops-Admins", domain),
            ("'SCCA-Admin/Ops-Admins'", "SCCA-Admin/Ops-Admins", domain),
            ("'Administrators'", "Administrators", classic),
            ('"Administrators"', "Administrators", classic),
            ("id ocid1.group.domain", "id ocid1.group.domain", domain),
            ("ID ocid1.group.classic", "id ocid1.group.classic", classic),
        ]:
            with self.subTest(principal=principal):
                policy = r.split_policy("Allow group " + principal + " to manage osmh-family in tenancy")
                self.assertIn("OS_PACKAGE_INSTALL", policy["candidate_capabilities"])
                self.assertEqual(r.principal_names(policy["principal_name"]), [expected])
                found, status = r.entitlement_members(policy["principal_type"], expected, rows)
                self.assertEqual(found, [row])
                self.assertEqual(status, "GROUP-MEMBERSHIP-RESOLVED")
        self.assertEqual(r.principal_names("'Domain, East'/'Ops, Admins', group 'Administrators'"),
                         ["Domain, East/Ops, Admins", "Administrators"])
        self.assertEqual(r.principal_names("'Domain'/'Ops"), ["'Domain'/'Ops"])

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


    def test_full_inventory_and_reconciliation(self):
        import csv
        def listing(rows):
            return lambda *a, **kw: NS(data=rows)
        def scim(rows):
            def read(*a, **kw):
                start = kw["start_index"]
                page = rows[start-1:start]
                return NS(data=NS(resources=page, total_results=len(rows),
                                  start_index=start, items_per_page=1))
            return read
        user = NS(id="u1", ocid="ocid1.user.test", user_name="test-installer", active=True)
        domain = NS(id="ocid1.domain.test", display_name="Audit", lifecycle_state="ACTIVE",
                    url="https://identity.example.invalid")
        domain_client = NS(list_users=scim([user, NS(id="u2", user_name="other", active=True)]),
            list_groups=scim([NS(id="g1", ocid="ocid1.group.test", display_name="Installers",
                                 members=[NS(value="u1")])]))
        domain_client.list_dynamic_resource_groups = scim([NS(id="d1", ocid="ocid1.dynamicgroup.test",
            display_name="Automation", matching_rule="ALL {instance.compartment.id = 'mock'}")])
        admin = NS(id="ocid1.user.admin", name="admin", lifecycle_state="ACTIVE")
        identity = FakeIdentity()
        identity.list_groups = listing([NS(id="ocid1.group.admin", name="Administrators")])
        identity.list_users = listing([admin])
        identity.list_user_group_memberships = listing([NS(user_id=admin.id)])
        identity.list_dynamic_groups = listing([])
        identity.list_domains = lambda compartment_id, **kw: NS(data=[domain] if compartment_id == CHILD else [])
        identity.list_policies = lambda compartment_id, **kw: NS(data=[
            NS(id="p1", name="parent", lifecycle_state="ACTIVE", statements=[
                "Allow group 'Audit'/'Installers' to manage osmh-family in tenancy",
                "Allow dynamic-group 'Audit'/'Automation' to use repos in tenancy"])
            ] if compartment_id == ROOT else [])
        vm = NS(id="ocid1.instance.test", display_name="test-vm", image_id="ocid1.image.test", lifecycle_state="RUNNING")
        image = NS(id=vm.image_id, display_name="Oracle Linux", operating_system_version="9",
                   operating_system="Oracle Linux", lifecycle_state="AVAILABLE")
        core = NS(list_instances=listing([vm]), get_image=lambda *a, **kw: NS(data=image))
        package = NS(name="telnet", version="1.0", architecture="x86_64",
                     software_sources=[NS(id="source1", display_name="Approved Repo")])
        mi = NS(list_managed_instances=listing([vm]), list_managed_instance_installed_packages=listing([package]))
        empty = lambda method: NS(**{method: listing([])})
        clients = {"IdentityClient": identity, "IdentityDomainsClient": domain_client,
                   "QuotasClient": empty("list_quotas"),
                   "ComputeClient": core, "ManagedInstanceClient": mi,
                   "SoftwareSourceClient": empty("list_software_sources"),
                   "ManagedInstanceGroupClient": empty("list_managed_instance_groups"),
                   "LifecycleEnvironmentClient": empty("list_lifecycle_environments"),
                   "ScheduledJobClient": empty("list_scheduled_jobs"),
                   "ArtifactsClient": NS(list_container_repositories=listing([]), list_container_images=listing([]))}
        def client(oci, context, ns, cls, **kwargs):
            return clients[cls]
        def read_rows(path):
            with path.open(newline="", encoding="utf-8") as stream:
                return list(csv.DictReader(stream))
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            inputs = root / "inputs"
            inputs.mkdir()
            common = dict(approval_id="mock", approval_authority="mock", approved_by="mock",
                          approval_date="2020-01-01", source_reference="mock")
            m.raw_csv(inputs/"auth.csv", ",".join(r.AUTHORIZED_FIELDS), [
                dict(common, entry_id="a1", principal_type="GROUP", principal_name="Audit/Installers",
                     install_capability="ANY", scope="*", authorization_status="AUTHORIZED",
                     manager="mock", technical_control="mock", request_process="mock"),
                dict(common, entry_id="a2", principal_type="GROUP", principal_name="Administrators",
                     install_capability="ANY", scope="*", authorization_status="AUTHORIZED",
                     manager="mock", technical_control="mock", request_process="mock")])
            m.raw_csv(inputs/"approved.csv", ",".join(r.APPROVED_FIELDS), [
                dict(common, entry_id="s1", software_type="ANY", name_pattern="*",
                     approval_status="APPROVED", business_function="mock", justification="mock")])
            m.raw_csv(inputs/"restricted.csv", ",".join(r.RESTRICTED_FIELDS), [
                dict(entry_id="r1", software_type="OS_PACKAGE", name_pattern="telnet",
                     category="PROHIBITED", authority="mock", provided_by="mock",
                     source_reference="mock", effective_date="2020-01-01", restriction="test only")])
            args = ["-r", "us-langley-1", "-c", CHILD, "--non-interactive", "--confirm-scope-ocid", CHILD,
                    "--approve-scan", "YES", "-o", str(root/"evidence"),
                    "-u", str(inputs/"auth.csv"), "-a", str(inputs/"approved.csv"),
                    "-x", str(inputs/"restricted.csv")]
            with patch.object(m, "build_auth_context", return_value=NS(tenancy_id=ROOT, auth_label="MOCK", profile="DEFAULT")), \
                 patch.object(m, "build_client", side_effect=client):
                self.assertEqual(m.main(args, fake_oci()), 0)
                evidence = next((root/"evidence").iterdir())
                rows = read_rows(evidence/"software_reconciliation.csv")
                self.assertEqual(len(rows), 2)
                telnet = next(x for x in rows if x["software_name"] == "telnet")
                self.assertEqual(telnet["repository_or_publisher"], "Approved Repo")
                self.assertEqual(telnet["review_result"], "PROHIBITED-SOFTWARE")
                members = read_rows(evidence/"installer_entitlements.csv")
                self.assertTrue(any(x["user_id"] == user.ocid and x["authorization_status"] == "AUTHORIZED" for x in members))
                self.assertEqual(read_rows(evidence/"collection_errors.csv"), [])
                self.assertEqual({x["policy_type"] for x in read_rows(evidence/"technical_controls.csv")}, {"IAM-POLICY"})
                self.assertTrue((evidence/"supporting_inventory_controls.csv").exists())
                self.assertTrue(any(x["principal_name"] == "Audit/Automation" and x["membership_status"] == "DYNAMIC-GROUP-RULE-RESOLVED" for x in members))
                package.software_sources = []
                self.assertEqual(m.main(args, fake_oci()), 0)
                latest = sorted((root/"evidence").iterdir())[-1]
                telnet = next(x for x in read_rows(latest/"software_reconciliation.csv") if x["software_name"] == "telnet")
                self.assertEqual(read_rows(latest/"collection_errors.csv"), [])
                self.assertEqual(read_rows(latest/"review_gaps.csv")[0]["gap_code"], "PACKAGE-PROVENANCE-UNKNOWN")
                self.assertIn("control_result=REVIEW-REQUIRED", (latest/"summary.txt").read_text())
                self.assertEqual(telnet["approval_status"], "UNKNOWN-PROVENANCE")
                self.assertEqual(telnet["review_result"], "PROHIBITED-SOFTWARE")


    def test_compute_sources_and_review_gaps(self):
        c = m.Collection(fake_oci(), None, None)
        def instance(id, **kw):
            return NS(id=id, display_name=id, lifecycle_state="RUNNING", **kw)
        calls = []
        def get_image(image_id, **kw):
            calls.append(image_id)
            if image_id == "deleted-or-denied":
                exc = RuntimeError("NotAuthorizedOrNotFound")
                exc.status = 404
                exc.code = "NotAuthorizedOrNotFound"
                raise exc
            return NS(data=NS(id=image_id, display_name="Oracle Linux"))
        core = NS(get_image=get_image)
        terminated = NS(id="terminated", lifecycle_state="TERMINATED")
        c.compute_source(T, core, terminated)
        c.compute_source(T, core, NS(id="terminating", lifecycle_state="TERMINATING"))
        c.compute_source(T, core, instance("boot", source_details=NS(source_type="bootVolume", boot_volume_id="boot-ocid")),
                         NS(get_boot_volume=lambda *a, **kw: NS(data=NS(id="boot-ocid", image_id=None))))
        c.compute_source(T, core, instance("source-image", source_details=NS(source_type="image", image_id="image-ocid")))
        self.assertFalse(c.ledger.incomplete)
        self.assertEqual(c.terminated_skipped, 2)
        self.assertEqual(calls, ["image-ocid"])
        self.assertEqual(c.rows["software"][0]["source_or_image_id"], "boot-ocid")
        self.assertEqual(c.rows["software"][0]["collection_status"], "REVIEW-REQUIRED")
        c.compute_source(T, core, instance("deleted", image_id="deleted-or-denied"))
        self.assertTrue(c.ledger.incomplete)
        self.assertEqual(len(c.ledger.errors), 1)
        self.assertEqual(c.rows["software"][-1]["source_or_image_id"], "deleted-or-denied")
        c.package_covered.add("source-image")
        c.host_gaps()
        self.assertEqual(len(c.ledger.errors), 1)
        self.assertEqual(sum(x["gap_code"] == "HOST-INVENTORY-NOT-VERIFIED" for x in c.review_gaps), 2)
        self.assertEqual(len([x for x in c.rows["controls"] if x["control_type"] == "OSMH-INVENTORY-COVERAGE"]), 3)

    def test_dynamic_group_resolution(self):
        row = dict(identity_system="OCI-IDENTITY-DOMAIN", principal_type="DYNAMIC_GROUP",
                   principal_id="ocid1.dynamicgroup.test", principal_name="Audit/Automation",
                   membership_detail="ALL {instance.compartment.id = 'mock'}", collection_status="OK")
        classic = dict(row, identity_system="OCI-CLASSIC", principal_name="Automation")
        for principal in ("Audit/Automation", "id ocid1.dynamicgroup.test"):
            found, status = r.entitlement_members("DYNAMIC_GROUP", principal, [row, classic])
            self.assertEqual(found, [row])
            self.assertEqual(status, "DYNAMIC-GROUP-RULE-RESOLVED")
        for invalid in ([row, dict(row, principal_id="other")], [dict(row, membership_detail="")]):
            self.assertEqual(r.entitlement_members("DYNAMIC_GROUP", "Audit/Automation", invalid)[1],
                             "DYNAMIC-GROUP-NOT-RESOLVED")


    def test_retired_collectors_fail_closed(self):
        import subprocess
        import os
        repo = HERE.parents[1]
        entries = [
            ["bash", str(repo/"cm11-01-software-installation-control.sh")],
            [sys.executable, str(repo/"cm11-01/cm11-01-software-installation-control.py")],
            [sys.executable, str(repo/"lib/cm11-01-reconcile.py")],
        ]
        with tempfile.TemporaryDirectory() as d:
            base = Path(d)
            sentinel = base/"oci-called"
            fake = base/"oci"
            fake.write_text("#!/bin/sh\ntouch '" + str(sentinel) + "'\nexit 97\n")
            fake.chmod(0o700)
            env = dict(os.environ, PATH=d+os.pathsep+os.environ.get("PATH", ""))
            for entry in entries:
                for args in (["--selfcheck"], ["-r", "us-langley-1", "--inventory-only",
                                               "-o", str(base/"evidence"), "--non-interactive",
                                               "-c", CHILD, "--confirm-scope-ocid", CHILD,
                                               "--approve-scan", "YES"]):
                    with self.subTest(entry=entry, args=args):
                        result = subprocess.run(entry+args, cwd=repo, env=env,
                                                capture_output=True, text=True, check=False)
                        self.assertEqual(result.returncode, 1)
                        self.assertIn("RETIRED", result.stderr)
                        self.assertIn("python-sdk/cm11/", result.stderr)
            self.assertFalse(sentinel.exists())
            self.assertFalse((base/"evidence").exists())

    def test_evidence_formula_safety_and_private_files(self):
        import csv
        import stat
        with tempfile.TemporaryDirectory() as d:
            for write in (r.atomic_write_rows, m.write_csv):
                target = Path(d)/"test.csv"
                write(str(target), ["name"], [{"name": "=2+3"}, {"name": "@SUM(A1)"},
                                             {"name": "+1"}, {"name": "-1"}])
                with target.open(newline="", encoding="utf-8") as stream:
                    rows = list(csv.DictReader(stream))
                self.assertTrue(all(x["name"].startswith("'") for x in rows))
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

    def test_required_inputs_and_scope_refusal(self):
        with tempfile.TemporaryDirectory() as d:
            with patch.object(m, "build_auth_context", side_effect=AssertionError("Auth before input validation")):
                self.assertEqual(m.main(["-r", "us-langley-1", "-o", d], fake_oci()), 1)
                self.assertEqual(m.main(["-r", "us-langley-1", "-o", d, "--inventory-only", "-u", "missing.csv"], fake_oci()), 1)
            with patch.object(m, "build_auth_context", return_value=NS(tenancy_id=ROOT, auth_label="MOCK", profile="DEFAULT")), \
                 patch.object(m, "build_client", return_value=FakeIdentity()), \
                 patch.object(m.Collection, "identities", side_effect=AssertionError("Collection started")), \
                 patch("builtins.input", side_effect=[CHILD, ROOT]):
                self.assertEqual(m.main(["-r", "us-langley-1", "--inventory-only", "-o", d], fake_oci()), 1)
            self.assertEqual(list(Path(d).iterdir()), [])


    def test_boot_volume_lineage_and_denial(self):
        c = m.Collection(fake_oci(), None, None)
        vm = NS(id="ocid1.instance.boot", display_name="boot", lifecycle_state="RUNNING",
                source_details=NS(source_type="bootVolume", boot_volume_id="ocid1.bootvolume.mock"))
        img = "ocid1.image.origin"
        core = NS(get_image=lambda *a, **kw: NS(data=NS(id=img, display_name="Original image")))
        block = NS(get_boot_volume=lambda *a, **kw: NS(data=NS(id=vm.source_details.boot_volume_id, image_id=img)))
        c.compute_source(T, core, vm, block)
        self.assertFalse(c.ledger.incomplete)
        self.assertEqual(c.review_gaps, [])
        self.assertEqual(c.rows["software"][0]["source_or_image_id"], img)
        self.assertEqual(c.rows["software"][0]["collection_status"], "OK")
        self.assertIn(vm.source_details.boot_volume_id, c.rows["controls"][0]["configuration"])
        def deny(*a, **kw):
            exc = RuntimeError("Denied")
            exc.status = 403
            raise exc
        c.compute_source(T, core, vm, NS(get_boot_volume=deny))
        self.assertTrue(c.ledger.incomplete)
        self.assertEqual(c.ledger.errors[-1]["http_status"], 403)
        self.assertEqual(c.review_gaps[-1]["gap_code"], "BOOT-VOLUME-PROVENANCE")

    def test_image_deletion_disposition_exact_and_current(self):
        import csv
        from datetime import timedelta
        today = m.utc_now().date()
        row = dict(tenancy_ocid=ROOT, region="us-langley-1", instance_ocid="ocid1.instance.mock",
                   image_ocid="ocid1.image.deleted", disposition="CONFIRMED-DELETED",
                   image_owner="owner", reviewer="reviewer", approval_id="CRQ-1",
                   approval_date=today.isoformat(), expiration_date=(today+timedelta(days=1)).isoformat(),
                   evidence_reference="restricted evidence reference")
        vm = NS(id=row["instance_ocid"], lifecycle_state="RUNNING", image_id=row["image_ocid"])
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"dispositions.csv"
            def write(rows):
                with path.open("w", newline="", encoding="utf-8") as stream:
                    w = csv.DictWriter(stream, fieldnames=m.DISPOSITION_FIELDS)
                    w.writeheader()
                    w.writerows(rows)
            write([row])
            approvals, digest, rejected = m.load_dispositions(str(path), ROOT, row["region"])
            self.assertEqual(rejected, [])
            self.assertEqual(len(digest), 64)
            def fail(status, code):
                def get(*a, **kw):
                    exc = RuntimeError(code)
                    exc.status, exc.code, exc.request_id = status, code, "mock-req"
                    raise exc
                return NS(get_image=get)
            for status, code, applies in [(404, "NotAuthorizedOrNotFound", True),
                                           (404, "NotFound", True),
                                           (403, "NotAuthorized", False),
                                           (500, "InternalError", False)]:
                c = m.Collection(fake_oci(), None, None)
                c.image_dispositions = approvals
                c.compute_source(T, fail(status, code), vm)
                self.assertEqual(c.ledger.incomplete, not applies)
                self.assertEqual(len(c.applied_dispositions), int(applies))
                if applies:
                    self.assertEqual(c.applied_dispositions[0]["request_id"], "mock-req")
                    self.assertEqual(c.rows["software"][0]["collection_status"], "REVIEW-REQUIRED")
                    self.assertEqual(c.review_gaps[0]["gap_code"], "IMAGE-DELETION-DISPOSITIONED")
            c = m.Collection(fake_oci(), None, None)
            c.image_dispositions = approvals
            c.compute_source(T, fail(404, "NotFound"), NS(id="ocid1.instance.other",
                             lifecycle_state="RUNNING", image_id=row["image_ocid"]))
            self.assertTrue(c.ledger.incomplete)
            self.assertEqual(c.applied_dispositions, [])
            expired = dict(row, approval_date=(today-timedelta(days=2)).isoformat(),
                           expiration_date=(today-timedelta(days=1)).isoformat())
            future = dict(row, approval_date=(today+timedelta(days=1)).isoformat(),
                          expiration_date=(today+timedelta(days=2)).isoformat())
            for stale, reason in [(expired, "EXPIRED"), (future, "NOT-YET-VALID")]:
                write([stale])
                accepted, _, rejected = m.load_dispositions(str(path), ROOT, row["region"])
                self.assertEqual(accepted, {})
                self.assertEqual(rejected[0]["reason"], reason)
                c = m.Collection(fake_oci(), None, None)
                c.image_dispositions = accepted
                c.compute_source(T, fail(404, "NotFound"), vm)
                self.assertTrue(c.ledger.incomplete)
                self.assertEqual(c.applied_dispositions, [])
            for invalid in ([expired, expired], [dict(row, expiration_date=(today-timedelta(days=1)).isoformat())],
                            [dict(row, reviewer=row["image_owner"])], [dict(row, region="other")],
                            [row, row]):
                write(invalid)
                with self.assertRaises(ValueError):
                    m.load_dispositions(str(path), ROOT, row["region"])


    def test_security_token_signer_no_api_key_fallback(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            token_file = root/"token"
            token = synthetic_token()
            token_file.write_text(token+"\n")
            key_file = root/"key.pem"
            key = object()
            signer = object()
            profile = dict(tenancy=ROOT, security_token_file=str(token_file), key_file=str(key_file),
                           pass_phrase="synthetic-passphrase", user="ocid1.user.example",
                           fingerprint="synthetic-fingerprint")
            oci = fake_oci()
            oci.config = NS(from_file=Mock(return_value=profile),
                            validate_config=Mock(side_effect=AssertionError("API key validation invoked")))
            oci.signer = NS(load_private_key_from_file=Mock(return_value=key))
            oci.auth = NS(signers=NS(SecurityTokenSigner=Mock(return_value=signer),
                                     InstancePrincipalsSecurityTokenSigner=Mock(side_effect=AssertionError("fallback")),
                                     get_resource_principals_signer=Mock(side_effect=AssertionError("fallback"))))
            args = NS(auth="security-token", profile="AUDITOR_SESSION", config_file=str(root/"config"), region="us-langley-1", expected_auditor_ocid="ocid1.user.mock")
            ctx = m.build_auth_context(oci, args)
            self.assertEqual(ctx.config, {"region": args.region})
            self.assertEqual(ctx.tenancy_id, ROOT)
            self.assertEqual(ctx.auth_label, "SECURITY-TOKEN")
            self.assertEqual(ctx.profile, args.profile)
            self.assertIs(ctx.signer, signer)
            oci.config.from_file.assert_called_once_with(args.config_file, args.profile)
            oci.signer.load_private_key_from_file.assert_called_once_with(str(key_file), "synthetic-passphrase")
            oci.auth.signers.SecurityTokenSigner.assert_called_once_with(token, key)
            oci.config.validate_config.assert_not_called()
            # Both standard and domain clients receive the same explicit signer.
            oci.identity = NS(IdentityClient=Mock())
            oci.identity_domains = NS(IdentityDomainsClient=Mock())
            m.build_client(oci, ctx, "identity", "IdentityClient")
            m.build_client(oci, ctx, "identity_domains", "IdentityDomainsClient", service_endpoint="https://example.invalid")
            oci.identity.IdentityClient.assert_called_once_with(ctx.config, signer=signer, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY)
            oci.identity_domains.IdentityDomainsClient.assert_called_once_with(ctx.config, signer=signer, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY, service_endpoint="https://example.invalid")

    def test_security_token_failure_redacts_and_never_falls_back(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as d:
            token_file = Path(d)/"token"
            args = NS(auth="security-token", profile="AUDITOR_SESSION", config_file="unused", region="us-langley-1", expected_auditor_ocid="ocid1.user.mock")
            base = dict(tenancy=ROOT, security_token_file=str(token_file), key_file="synthetic.pem")
            oci = fake_oci()
            oci.config = NS(from_file=Mock(), validate_config=Mock())
            oci.signer = NS(load_private_key_from_file=Mock(side_effect=RuntimeError("credential-content-should-not-leak")))
            oci.auth = NS(signers=NS(SecurityTokenSigner=Mock(), InstancePrincipalsSecurityTokenSigner=Mock(), get_resource_principals_signer=Mock()))
            for profile, content in [(base, None), (base, "  "), (base, "a b"), (base, synthetic_token()), (base, synthetic_token("ocid1.user.other")), (base, synthetic_token(seconds=300)),
                                     (dict(base, tenancy="invalid"), "synthetic-token"), ({"tenancy": ROOT}, "synthetic-token")]:
                if content is None:
                    token_file.unlink(missing_ok=True)
                else:
                    token_file.write_text(content)
                oci.config.from_file.return_value = profile
                with self.assertRaises(ValueError) as caught:
                    m.build_auth_context(oci, args)
                self.assertIn("Cannot load OCI session credentials", str(caught.exception))
                self.assertNotIn("credential-content-should-not-leak", str(caught.exception))
            oci.config.validate_config.assert_not_called()
            oci.auth.signers.SecurityTokenSigner.assert_not_called()
            oci.auth.signers.InstancePrincipalsSecurityTokenSigner.assert_not_called()
            oci.auth.signers.get_resource_principals_signer.assert_not_called()

    def test_security_token_requires_explicit_auditor_context(self):
        import argparse
        from oci_audit_sdk import add_standard_arguments
        with self.assertRaises(SystemExit):
            add_standard_arguments(argparse.ArgumentParser()).parse_args(["--auth", "security-token"])
        with tempfile.TemporaryDirectory() as d:
            base = ["-r", "us-langley-1", "--inventory-only", "-o", d]
            with patch.object(m, "build_auth_context", side_effect=AssertionError("No auth before validation")):
                for args in (["--auth", "security-token"], ["--auth", "security-token", "-p", "AUDITOR_SESSION"],
                             ["--auth", "security-token", "-p", "AUDITOR_SESSION", "--expected-auditor-ocid", "not-an-ocid"],
                             ["--expected-auditor-ocid", "ocid1.user.mock"]):
                    self.assertEqual(m.main(base+args, fake_oci()), 1)
            with patch.object(m, "build_auth_context", return_value=NS(tenancy_id=ROOT, auth_label="SECURITY-TOKEN", profile="AUDITOR_SESSION")), \
                 patch.object(m, "build_client", return_value=FakeIdentity()), \
                 patch.object(m, "discover_scca", return_value=[T]), \
                 patch.object(m.Collection, "workloads", side_effect=AssertionError("Collection started")), \
                 patch("builtins.input", side_effect=[CHILD, CHILD, "NO"]):
                self.assertEqual(m.main(base+["--auth", "security-token", "-p", "AUDITOR_SESSION",
                                 "--expected-auditor-ocid", "ocid1.user.mock", "--option-b-workload-only",
                                 "--scca-root-ocid", CHILD, "-c", CHILD], fake_oci()), 1)
            self.assertEqual(list(Path(d).iterdir()), [])


    def test_option_b_discovery_and_partial_run(self):
        import csv, json
        from unittest.mock import Mock
        scca = "ocid1.compartment.scca"
        def comp(oid, parent, label):
            return NS(id=oid, compartment_id=parent, name=label, lifecycle_state="ACTIVE")
        def listing(rows):
            return lambda *a, **kw: NS(data=rows)
        identity = NS(get_compartment=Mock(return_value=NS(data=comp(scca, ROOT, "SCCA"))),
                      list_compartments=Mock(side_effect=lambda oid, **kw: NS(data=[comp(CHILD, scca, "Workload")] if oid == scca else [])))
        vm = NS(id="ocid1.instance.mock", display_name="VM", lifecycle_state="RUNNING",
                source_details=NS(source_type="bootVolume", boot_volume_id="ocid1.bootvolume.external"))
        core = NS(list_instances=listing([vm]), get_image=Mock(side_effect=AssertionError("Source lookup forbidden")))
        mi = NS(list_managed_instances=listing([vm]), list_managed_instance_installed_packages=Mock(side_effect=AssertionError("Package read forbidden")))
        empty = lambda method: NS(**{method: listing([])})
        clients = {"IdentityClient":identity,"ComputeClient":core,"ManagedInstanceClient":mi,
                   "SoftwareSourceClient":empty("list_software_sources"),
                   "ManagedInstanceGroupClient":empty("list_managed_instance_groups"),
                   "LifecycleEnvironmentClient":empty("list_lifecycle_environments"),
                   "ScheduledJobClient":empty("list_scheduled_jobs"),
                   "ArtifactsClient":NS(list_container_repositories=listing([]),list_container_images=listing([]))}
        def client(oci, context, ns, cls, **kw):
            return clients[cls]
        with tempfile.TemporaryDirectory() as d:
            args = ["-r","us-langley-1","--inventory-only","--option-b-workload-only","--scca-root-ocid",scca,
                    "-c",CHILD,"--non-interactive","--confirm-scope-ocid",CHILD,"--approve-scan","YES","-o",d]
            with patch.object(m,"build_auth_context",return_value=NS(tenancy_id=ROOT,auth_label="MOCK",profile="DEFAULT")), \
                 patch.object(m,"build_client",side_effect=client), \
                 patch.object(m.Collection,"identities",side_effect=AssertionError("IAM forbidden")), \
                 patch.object(m.Collection,"policies",side_effect=AssertionError("Policy forbidden")):
                self.assertEqual(m.main(args,fake_oci()),3)
            out = next(Path(d).iterdir())
            plan = json.loads((out/"scan_plan.json").read_text())
            self.assertEqual(plan["identity_scope"],[])
            self.assertEqual(plan["policy_scope"],[])
            self.assertEqual(plan["workloads"],[CHILD])
            self.assertNotIn("get_boot_volume",plan["methods"])
            self.assertNotIn("list_quotas",plan["methods"])
            self.assertNotIn("get_quota",plan["methods"])
            self.assertEqual(plan["quota_policy_scope"],[])
            self.assertIn("collection_result=PARTIAL-OWNER-EVIDENCE-REQUIRED",(out/"summary.txt").read_text())
            with (out/"coverage.csv").open() as stream:
                rows = list(csv.DictReader(stream))
            self.assertTrue(any(x["collection_status"]=="DEFERRED-OWNER-EVIDENCE" for x in rows))
            core.get_image.assert_not_called()
            mi.list_managed_instance_installed_packages.assert_not_called()
            self.assertEqual([x.args[0] for x in identity.list_compartments.call_args_list],[scca,CHILD])
            self.assertEqual(identity.get_compartment.call_args.args[0],scca)

    def test_option_b_rejects_scope_outside_subtree(self):
        import argparse
        from oci_audit_sdk import resolve_scope
        args = NS(compartment_id=["ocid1.compartment.outside"],compartment_names="",non_interactive=True)
        with self.assertRaises(ValueError):
            resolve_scope(args,[T])

    def test_session_claims_and_remaining_lifetime(self):
        import time
        from oci_audit_sdk import check_session_claims, require_session_lifetime
        self.assertGreater(check_session_claims(synthetic_token(),"ocid1.user.mock"),time.time()+900)
        for token in [synthetic_token(seconds=899),synthetic_token(seconds=-1),synthetic_token("ocid1.user.other"),"malformed"]:
            with self.assertRaises(ValueError):
                check_session_claims(token,"ocid1.user.mock")
        with self.assertRaises(ValueError):
            require_session_lifetime(NS(auth_label="SECURITY-TOKEN",session_expires_at=int(time.time())+600))


    def test_technical_policy_only_scope_and_statement_order(self):
        import csv, json
        from unittest.mock import Mock
        identity = FakeIdentity()
        identity.list_policies = Mock(side_effect=lambda oid, **kw: NS(data=[
            NS(id="ocid1.policy.test", name="IAM", lifecycle_state="ACTIVE",
               statements=["Allow group Test to read instances in tenancy"])
        ] if oid == ROOT else []))
        quota_id = "ocid1.quota.test"
        statements = ["zero compute quotas in tenancy", "set compute quota standard-e4-core-count to 4 in compartment Workload"]
        quotas = NS(list_quotas=Mock(side_effect=lambda oid, **kw: NS(data=[NS(id=quota_id)] if oid == ROOT else [])),
                    get_quota=Mock(return_value=NS(data=NS(id=quota_id, name="Guardrails",
                        compartment_id=ROOT, lifecycle_state="ACTIVE", statements=statements))))
        with tempfile.TemporaryDirectory() as d:
            args = ["-r","us-langley-1","--technical-controls-only","-c",CHILD,"--non-interactive",
                    "--confirm-scope-ocid",CHILD,"--approve-scan","YES","-o",d]
            with patch.object(m,"build_auth_context",return_value=NS(tenancy_id=ROOT,auth_label="MOCK",profile="DEFAULT")), \
                 patch.object(m,"build_client",side_effect=lambda o,c,n,k,**kw: {"IdentityClient":identity,"QuotasClient":quotas}[k]), \
                 patch.object(m.Collection,"identities",side_effect=AssertionError("Identity calls forbidden")), \
                 patch.object(m.Collection,"workloads",side_effect=AssertionError("Workload calls forbidden")):
                self.assertEqual(m.main(args,fake_oci()),0)
            out = next(Path(d).iterdir())
            plan = json.loads((out/"scan_plan.json").read_text())
            self.assertEqual(set(plan["methods"]),m.POLICY_CONTROL_METHODS)
            self.assertEqual(plan["quota_policy_scope"],[ROOT,CHILD])
            self.assertEqual(plan["identity_scope"],[])
            with (out/"technical_controls.csv").open() as stream:
                rows = list(csv.DictReader(stream))
            self.assertEqual([x["policy_type"] for x in rows],["IAM-POLICY","QUOTA-POLICY","QUOTA-POLICY"])
            self.assertEqual([x["statement"] for x in rows[1:]], statements)
            self.assertEqual([x["statement_index"] for x in rows[1:]], ["1","2"])
            self.assertFalse((out/"software_inventory.csv").exists())
            self.assertIn("control_result=REVIEW-REQUIRED",(out/"summary.txt").read_text())
            self.assertEqual([x.args[0] for x in quotas.list_quotas.call_args_list],[ROOT,CHILD])

    def test_quota_denial_and_malformed_not_empty_success(self):
        from unittest.mock import Mock
        qid = "ocid1.quota.test"
        for payload in [NS(id=qid, compartment_id="wrong", name="Quota", lifecycle_state="ACTIVE", statements=["zero compute quotas in tenancy"]),
                        NS(id=qid, compartment_id=CHILD, name="Quota", lifecycle_state="ACTIVE", statements=[]),
                        RuntimeError("NotAuthorized")]:
            client = NS(list_quotas=lambda *a,**kw:NS(data=[NS(id=qid)]),get_quota=Mock())
            if isinstance(payload,Exception):
                client.get_quota.side_effect=payload
            else:
                client.get_quota.return_value=NS(data=payload)
            c=m.Collection(fake_oci(),None,None)
            with patch.object(c,"client",return_value=client):
                c.quota_policies([T])
            self.assertEqual(c.ledger.exit_code(),3)
            self.assertEqual(c.quota_rows,[])
            self.assertTrue(c.ledger.errors)


if __name__ == "__main__":
    unittest.main()
