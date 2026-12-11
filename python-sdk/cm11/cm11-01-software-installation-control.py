#!/usr/bin/env python3
"""CM11 V2: read-only OCI SDK evidence; never an effective-permissions decision."""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
from datetime import date
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "lib"))
from oci_audit_sdk import (
    ScopeItem, Ledger, ScanRefused, add_standard_arguments, build_auth_context,
    build_client, confirm_targets_interactively, error_record, iso, load_oci,
    print_scan_plan, require_final_approval, require_session_lifetime, resolve_scope, sdk_get, sdk_list,
    sdk_scim_list, selfcheck_allowlist, utc_now, validate_argument_combination,
    write_csv, write_private_text,
)
import cm11_reconcile as reconcile

METHODS = {
    "get_compartment", "list_compartments", "list_policies", "list_quotas", "get_quota", "list_groups",
    "list_users", "list_user_group_memberships", "list_dynamic_groups",
    "list_domains", "list_dynamic_resource_groups", "list_instances", "get_image", "get_boot_volume", "list_managed_instances",
    "list_managed_instance_installed_packages", "list_software_sources",
    "list_managed_instance_groups", "list_lifecycle_environments",
    "list_scheduled_jobs", "list_container_repositories", "list_container_images",
}
FIELDS = {
    "software": "compartment_id,compartment_name,resource_type,resource_id,resource_name,software_type,software_name,software_version,architecture,repository_or_publisher,artifact_digest,source_or_image_id,software_time,software_time_basis,lifecycle_state,management_status,defined_tags,freeform_tags,collection_status,collection_error",
    "policies": "attachment_compartment_id,attachment_compartment_name,policy_id,policy_name,policy_lifecycle_state,statement_index,statement,evidence_source,collection_status,collection_error",
    "membership": "identity_system,domain_name,principal_type,principal_id,principal_name,user_id,user_name,user_lifecycle_state,membership_detail,collection_status,collection_error",
    "controls": "compartment_id,compartment_name,control_type,resource_id,resource_name,control_status,scope,configuration,evidence_interpretation,collection_status,collection_error",
}
OUTPUTS = {
    "software-out": "software_inventory.csv", "installer-template-out": "authorized_installer_template.csv",
    "entitlement-out": "installer_entitlements.csv", "approved-template-out": "approved_software_template.csv",
    "reconciliation-out": "software_reconciliation.csv", "restricted-out": "restricted_findings.csv",
    "controls-out": "supporting_inventory_controls.csv", "policies-out": "iam_policy_statements.csv",
    "membership-out": "identity_membership.csv", "sources-out": "input_provenance.csv",
    "summary-out": "summary.txt",
}
COVERAGE = "compartment_ocid,compartment_name,service,assets_found,collection_status,collection_error".split(",")
ERRORS = "compartment_ocid,compartment_name,service,status,http_status,service_code,request_id,message".split(",")
POLICY_CONTROL_FIELDS = ["policy_type", "attachment_compartment_id", "attachment_compartment_name", "policy_id", "policy_name", "policy_lifecycle_state", "statement_index", "statement", "evidence_source", "collection_status"]
POLICY_CONTROL_METHODS = {"get_compartment", "list_compartments", "list_policies", "list_quotas", "get_quota"}


DISPOSITION_FIELDS = ("tenancy_ocid,region,instance_ocid,image_ocid,disposition,"
                      "image_owner,reviewer,approval_id,approval_date,expiration_date,evidence_reference").split(",")
DISPOSITION_OUTPUT = DISPOSITION_FIELDS + ["http_status", "service_code", "request_id", "message"]

def load_dispositions(path, tenancy, region):
    if not path:
        return {}, "", []
    data = Path(path).expanduser().read_bytes()
    reader = csv.DictReader(io.StringIO(data.decode("utf-8-sig")))
    if reader.fieldnames != DISPOSITION_FIELDS:
        raise ValueError("Image dispositions require exact template headers")
    result, rejected, seen = {}, [], set()
    today = utc_now().date()
    for row in reader:
        if None in row or any(not isinstance(row.get(key), str) or not row[key].strip() for key in DISPOSITION_FIELDS):
            raise ValueError("Image disposition contains missing or extra fields")
        row = {key: value.strip() for key, value in row.items()}
        if row["tenancy_ocid"] != tenancy or row["region"] != region:
            raise ValueError("Image disposition tenancy/region mismatch")
        if not row["instance_ocid"].startswith("ocid1.instance.") or not row["image_ocid"].startswith("ocid1.image."):
            raise ValueError("Image disposition requires exact instance/image OCIDs")
        if row["disposition"] != "CONFIRMED-DELETED" or row["image_owner"].casefold() == row["reviewer"].casefold():
            raise ValueError("Image deletion requires owner and independent reviewer")
        approved = date.fromisoformat(row["approval_date"])
        expires = date.fromisoformat(row["expiration_date"])
        if expires < approved:
            raise ValueError("Image disposition date range is inverted")
        key = (row["instance_ocid"], row["image_ocid"])
        if key in seen:
            raise ValueError("Duplicate image disposition")
        seen.add(key)
        if not approved <= today <= expires:
            rejected.append({**row, "reason": "NOT-YET-VALID" if approved > today else "EXPIRED"})
            continue
        result[key] = row
    return result, hashlib.sha256(data).hexdigest(), rejected


def val(obj, *names):
    for name in names:
        value = getattr(obj, name, None)
        if value is not None and value != "":
            return value
    return ""


def ident(obj):
    return str(val(obj, "ocid", "id"))


def name(obj):
    return str(val(obj, "display_name", "name", "user_name"))


def required(value, label):
    if not value:
        raise ValueError("Missing required " + label)
    return value


def endpoint(domain):
    p = urlparse(str(val(domain, "url")))
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.query or p.fragment:
        raise ValueError("Invalid Identity Domain HTTPS endpoint")
    return "https://" + p.netloc + p.path.rstrip("/")


def strict_list(oci, client, method, *args, **kwargs):
    rows, response = sdk_list(oci, client, method, METHODS, *args, **kwargs)
    data = getattr(response, "data", None)
    if not isinstance(data, list) and not isinstance(getattr(data, "items", None), list):
        raise ValueError(method + " returned an unexpected collection shape")
    return rows


def discover(oci, identity, tenancy):
    root = sdk_get(oci, identity, "get_compartment", METHODS, tenancy).data
    required(val(root, "name"), "tenancy name")
    catalog = [ScopeItem(tenancy, root.name, "TENANCY")]
    parents = {}
    for item in strict_list(oci, identity, "list_compartments", tenancy,
                            compartment_id_in_subtree=True, access_level="ANY", lifecycle_state="ACTIVE"):
        oid = required(ident(item), "compartment OCID")
        if not oid.startswith("ocid1.compartment."):
            raise ValueError("Unexpected compartment OCID")
        if oid in parents:
            raise ValueError("Duplicate compartment OCID")
        parents[oid] = required(val(item, "compartment_id"), "parent compartment OCID")
        catalog.append(ScopeItem(oid, required(name(item), "compartment name"), "COMPARTMENT"))
    return catalog, parents


def discover_scca(oci, identity, root_id):
    # Read only the explicitly approved SCCA subtree, never the tenancy root.
    root = sdk_get(oci, identity, "get_compartment", METHODS, root_id).data
    if ident(root) != root_id or name(root) != "SCCA" or val(root, "lifecycle_state") != "ACTIVE":
        raise ValueError("Approved SCCA root identity/name/lifecycle did not match")
    catalog = [ScopeItem(root_id, "SCCA", "COMPARTMENT")]
    seen = {root_id}
    cursor = 0
    while cursor < len(catalog):
        parent = catalog[cursor]
        cursor += 1
        for item in strict_list(oci, identity, "list_compartments", parent.ocid,
                                access_level="ACCESSIBLE", lifecycle_state="ACTIVE"):
            oid = required(ident(item), "compartment OCID")
            if (not oid.startswith("ocid1.compartment.") or oid in seen
                    or val(item, "compartment_id") != parent.ocid
                    or val(item, "lifecycle_state") != "ACTIVE"):
                raise ValueError("Unexpected, duplicate or non-child SCCA compartment")
            seen.add(oid)
            catalog.append(ScopeItem(oid, required(name(item), "compartment name"), "COMPARTMENT"))
    return catalog


def ancestors(catalog, parents, targets):
    by_id = {x.ocid: x for x in catalog}
    ids = {catalog[0].ocid}
    for target in targets:
        current, seen = target.ocid, set()
        while current != catalog[0].ocid:
            if current in seen or current not in parents or current not in by_id:
                raise ValueError("Unresolved or cyclic policy ancestor: " + current)
            seen.add(current)
            ids.add(current)
            current = parents[current]
    return [x for x in catalog if x.ocid in ids]


class Collection:
    def __init__(self, oci, context, identity, workload_only=False):
        self.oci, self.context, self.identity = oci, context, identity
        self.ledger = Ledger()
        self.rows = {k: [] for k in FIELDS}
        self.compute = []
        self.package_covered = set()
        self.review_gaps = []
        self.terminated_skipped = 0
        self.image_dispositions = {}
        self.applied_dispositions = []
        self.workload_only = workload_only
        self.quota_rows = []

    def gap(self, target, code, obj, note, detail=""):
        self.review_gaps.append(dict(compartment_ocid=target.ocid, compartment_name=target.name,
            gap_code=code, resource_id=ident(obj), resource_name=name(obj), detail=detail,
            required_evidence=note))

    def deferred(self, target, service, reason):
        self.ledger.coverage.append(dict(compartment_ocid=target.ocid, compartment_name=target.name,
            service=service, assets_found="UNKNOWN", collection_status="DEFERRED-OWNER-EVIDENCE",
            collection_error=reason))
        self.review_gaps.append(dict(compartment_ocid=target.ocid, compartment_name=target.name,
            gap_code="OPTION-B-OWNER-EVIDENCE-REQUIRED", resource_id=target.ocid,
            resource_name=target.name, detail=service, required_evidence=reason))

    def read(self, target, client, method, *args, scim=False, label=None, **kwargs):
        service = label or method
        try:
            if scim:
                rows, _ = sdk_scim_list(self.oci, client, method, METHODS, **kwargs)
                keys = [required(val(x, "id"), "SCIM id") for x in rows]
                if len(set(keys)) != len(keys):
                    raise ValueError("Duplicate SCIM resource IDs")
            else:
                rows = strict_list(self.oci, client, method, *args, **kwargs)
            self.ledger.ok(target, service, len(rows))
            return rows
        except Exception as exc:
            self.ledger.failed(target, service, exc)
            return None

    def client(self, target, namespace, klass, **kwargs):
        try:
            return build_client(self.oci, self.context, namespace, klass, **kwargs)
        except Exception as exc:
            self.ledger.failed(target, klass, exc)
            return None

    def member(self, system, group_id, group_name, user=None, domain="", kind="GROUP", detail="", status="OK"):
        self.rows["membership"].append(dict(
            identity_system=system, domain_name=domain, principal_type=kind,
            principal_id=group_id, principal_name=group_name,
            user_id=ident(user), user_name=str(val(user, "user_name", "name")),
            user_lifecycle_state=str(val(user, "lifecycle_state")) or
                ("ACTIVE" if val(user, "active") is True else "INACTIVE" if val(user, "active") is False else ""),
            membership_detail=detail, collection_status=status,
        ))

    def identities(self, catalog):
        root = catalog[0]
        groups = self.read(root, self.identity, "list_groups", root.ocid)
        users = self.read(root, self.identity, "list_users", root.ocid)
        user_map = {ident(u): u for u in users or []}
        for group in groups or []:
            gid, gname = ident(group), name(group)
            if not gid or not gname:
                self.ledger.failed(root, "classic group identity", ValueError("Missing group ID/name"))
                continue
            memberships = self.read(root, self.identity, "list_user_group_memberships", root.ocid,
                                    group_id=gid, label="list_user_group_memberships:" + gid)
            if memberships is None or users is None:
                self.member("OCI-CLASSIC", gid, gname, status="ERROR")
                continue
            if not memberships:
                self.member("OCI-CLASSIC", gid, gname, detail="EMPTY-GROUP")
            for membership in memberships:
                uid = val(membership, "user_id")
                if uid not in user_map:
                    self.ledger.failed(root, "classic membership", ValueError("Unresolved classic user ID"))
                    self.member("OCI-CLASSIC", gid, gname, detail="UNRESOLVED-USER", status="ERROR")
                else:
                    self.member("OCI-CLASSIC", gid, gname, user_map[uid], detail="DIRECT")
        for group in self.read(root, self.identity, "list_dynamic_groups", root.ocid) or []:
            if not ident(group) or not name(group):
                self.ledger.failed(root, "dynamic group identity", ValueError("Missing ID/name"))
                continue
            self.member("OCI-CLASSIC", ident(group), name(group), kind="DYNAMIC_GROUP",
                        detail=str(val(group, "matching_rule")))
        seen = set()
        for target in catalog:
            for domain in self.read(target, self.identity, "list_domains", target.ocid) or []:
                did, dname = ident(domain), name(domain)
                if not did or not dname:
                    self.ledger.failed(target, "domain identity", ValueError("Missing domain ID/name"))
                    continue
                if did in seen:
                    continue
                seen.add(did)
                self.control(target, "IDENTITY-DOMAIN", domain, str(val(domain, "lifecycle_state")),
                             "Domain directory evidence; on-prem AD mapping requires separate validation")
                if not val(domain, "lifecycle_state"):
                    self.ledger.failed(target, "domain lifecycle", ValueError("Missing domain lifecycle state"))
                    continue
                if val(domain, "lifecycle_state") != "ACTIVE":
                    continue
                ds = ScopeItem(did, dname, "IDENTITY-DOMAIN")
                try:
                    client = self.client(ds, "identity_domains", "IdentityDomainsClient", service_endpoint=endpoint(domain))
                except Exception as exc:
                    self.ledger.failed(ds, "domain endpoint", exc)
                    continue
                if client is None:
                    continue
                dynamic = self.read(ds, client, "list_dynamic_resource_groups", scim=True,
                                    attributes="id,ocid,displayName,matchingRule")
                for group in dynamic or []:
                    gid, gn, rule = ident(group), name(group), val(group, "matching_rule")
                    if not gid or not gn or not rule:
                        self.ledger.failed(ds, "domain dynamic group", ValueError("Missing dynamic group ID, name or rule"))
                        continue
                    self.member("OCI-IDENTITY-DOMAIN", gid, dname + "/" + gn, domain=dname,
                                kind="DYNAMIC_GROUP", detail=str(rule))
                du = self.read(ds, client, "list_users", scim=True, attributes="id,ocid,userName,active,groups")
                dg = self.read(ds, client, "list_groups", scim=True, attributes="id,ocid,displayName,members")
                if dg is None:
                    continue
                lookup = {}
                for u in du or []:
                    for key in (val(u, "id"), val(u, "ocid")):
                        if key:
                            lookup[key] = u
                for g in dg:
                    gid, gn = ident(g), name(g)
                    qualified = dname + "/" + gn
                    members = getattr(g, "members", None)
                    if not gid or not gn or du is None or members is None:
                        self.ledger.failed(ds, "domain group membership:" + gid,
                                           ValueError("Missing group identity or explicit members array"))
                        self.member("OCI-IDENTITY-DOMAIN", gid, qualified, domain=dname, status="ERROR")
                        continue
                    if not members:
                        self.member("OCI-IDENTITY-DOMAIN", gid, qualified, domain=dname, detail="EMPTY-GROUP")
                    for m in members:
                        uid = val(m, "value")
                        u = lookup.get(uid)
                        if u is None:
                            self.ledger.failed(ds, "domain group membership:" + gid,
                                               ValueError("Unresolved or nested SCIM membership; manual review required"))
                            self.member("OCI-IDENTITY-DOMAIN", gid, qualified, domain=dname, status="ERROR")
                        else:
                            self.member("OCI-IDENTITY-DOMAIN", gid, qualified, u, domain=dname, detail="SCIM-DIRECT")

    def policies(self, scopes):
        for target in scopes:
            for p in self.read(target, self.identity, "list_policies", target.ocid) or []:
                if not val(p, "lifecycle_state"):
                    self.ledger.failed(target, "policy lifecycle", ValueError("Missing policy lifecycle state"))
                    continue
                if val(p, "lifecycle_state") != "ACTIVE":
                    continue
                statements = getattr(p, "statements", None)
                if not ident(p) or not isinstance(statements, list):
                    self.ledger.failed(target, "policy statements", ValueError("Invalid policy identity/statements"))
                    continue
                for i, statement in enumerate(statements, 1):
                    self.rows["policies"].append(dict(
                        attachment_compartment_id=target.ocid, attachment_compartment_name=target.name,
                        policy_id=ident(p), policy_name=name(p), policy_lifecycle_state="ACTIVE",
                        statement_index=i, statement=statement, evidence_source="OCI-API", collection_status="OK"))
        root = scopes[0]
        self.rows["policies"].append(dict(
            attachment_compartment_id=root.ocid, attachment_compartment_name=root.name,
            policy_id="ORACLE-BUILTIN-ADMINISTRATORS", policy_name="Administrators built-in grant",
            policy_lifecycle_state="ACTIVE", statement_index=1,
            statement="Allow group Administrators to manage all-resources in tenancy",
            evidence_source="ORACLE-DOCUMENTATION-BUILTIN", collection_status="DOCUMENTED"))

    def quota_policies(self, scopes):
        """Collect quota statements, not effective availability or service limits."""
        for target in scopes:
            client = self.client(target, "limits", "QuotasClient")
            if client is None:
                continue
            seen = set()
            for summary in self.read(target, client, "list_quotas", target.ocid) or []:
                qid = ident(summary)
                label = "get_quota:" + qid
                if not qid or qid in seen:
                    self.ledger.failed(target, "quota summary identity", ValueError("Missing or duplicate quota ID"))
                    continue
                seen.add(qid)
                try:
                    quota = sdk_get(self.oci, client, "get_quota", METHODS, qid).data
                    statements = getattr(quota, "statements", None)
                    if (ident(quota) != qid or val(quota, "compartment_id") != target.ocid
                            or not name(quota) or val(quota, "lifecycle_state") != "ACTIVE"
                            or not isinstance(statements, list) or not statements
                            or any(not isinstance(s, str) or not s.strip() for s in statements)):
                        raise ValueError("Invalid or mismatched quota policy identity, scope, state or statements")
                    for i, statement in enumerate(statements, 1):
                        self.quota_rows.append(dict(policy_type="QUOTA-POLICY",
                            attachment_compartment_id=target.ocid, attachment_compartment_name=target.name,
                            policy_id=qid, policy_name=name(quota), policy_lifecycle_state="ACTIVE",
                            statement_index=i, statement=statement, evidence_source="OCI-API",
                            collection_status="OK"))
                    self.ledger.ok(target, label, len(statements))
                except Exception as exc:
                    self.ledger.failed(target, label, exc)

    def policy_control_rows(self):
        # Only actual collected policy statements; the documented built-in
        # Administrators grant remains in the IAM evidence, not API inventory.
        return [dict(row, policy_type="IAM-POLICY") for row in self.rows["policies"]
                if row.get("evidence_source") == "OCI-API"] + self.quota_rows

    def control(self, target, kind, obj, state, note, **config):
        self.rows["controls"].append(dict(compartment_id=target.ocid, compartment_name=target.name,
            control_type=kind, resource_id=ident(obj), resource_name=name(obj), control_status=state,
            scope=target.ocid, configuration=json.dumps(config, default=str), evidence_interpretation=note,
            collection_status="OK"))

    def software(self, target, kind, resource, stype, **fields):
        self.rows["software"].append(dict(compartment_id=target.ocid, compartment_name=target.name,
            resource_type=kind, resource_id=ident(resource), resource_name=name(resource),
            software_type=stype, **fields))

    def compute_source(self, target, core, instance, block=None):
        lifecycle = str(val(instance, "lifecycle_state"))
        if lifecycle in {"TERMINATING", "TERMINATED"}:
            self.terminated_skipped += 1
            self.control(target, "COMPUTE-EXCLUDED", instance, lifecycle,
                         "Excluded from current software inventory; retain lifecycle evidence")
            return
        if not ident(instance) or not lifecycle:
            self.ledger.failed(target, "Compute instance identity", ValueError("Missing instance ID or lifecycle"))
            return
        self.compute.append((target, instance))
        source = getattr(instance, "source_details", None)
        source_type = str(val(source, "source_type"))
        boot_id = str(val(source, "boot_volume_id"))
        source_image = str(val(source, "image_id"))
        legacy_image = str(val(instance, "image_id"))
        image_id = source_image or legacy_image
        if self.workload_only:
            # Referenced source compartment is not established from its OCID.
            # Do not probe even an apparently accessible external source.
            source_id = boot_id if source_type == "bootVolume" else image_id
            self.control(target, "COMPUTE-LAUNCH-SOURCE", instance, lifecycle,
                         "Source reference only; owner supplies lineage metadata",
                         source_type=source_type, boot_volume_id=boot_id, image_id=image_id)
            self.gap(target, "OPTION-B-SOURCE-METADATA-DEFERRED", instance,
                     "Obtain existing-authorized owner image/volume metadata", source_id)
            self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                          software_name="OWNER-EVIDENCE-REQUIRED", source_or_image_id=source_id,
                          management_status=lifecycle, collection_status="REVIEW-REQUIRED",
                          collection_error="Source metadata lookup deferred to authorized owner")
            return
        if source_type == "bootVolume":
            image_id = ""
            if boot_id:
                block = block or self.client(target, "core", "BlockstorageClient")
                if block:
                    try:
                        volume = sdk_get(self.oci, block, "get_boot_volume", METHODS, boot_id).data
                        if ident(volume) != boot_id:
                            raise ValueError("Boot volume response identity mismatch")
                        image_id = str(val(volume, "image_id"))
                        if image_id and not image_id.startswith("ocid1.image."):
                            raise ValueError("Invalid boot-volume image OCID")
                        self.ledger.ok(target, "get_boot_volume:" + ident(instance), 1)
                    except Exception as exc:
                        self.ledger.failed(target, "get_boot_volume:" + ident(instance), exc)
                        image_id = ""
            self.control(target, "COMPUTE-LAUNCH-SOURCE", instance, lifecycle,
                         "Boot-volume launch lineage is not proof of current installed software",
                         source_type=source_type, boot_volume_id=boot_id, image_id=image_id)
            if not image_id:
                self.gap(target, "BOOT-VOLUME-PROVENANCE", instance,
                         "Obtain approved boot-volume lineage and current host inventory", boot_id)
                self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                              software_name="UNKNOWN-BOOT-VOLUME-PROVENANCE", source_or_image_id=boot_id,
                              management_status=lifecycle, collection_status="REVIEW-REQUIRED",
                              collection_error="Boot-volume source recorded; image provenance not established")
                return
        if not image_id or (source_type and source_type not in {"image", "bootVolume"}):
            self.gap(target, "UNKNOWN-COMPUTE-SOURCE", instance,
                     "Obtain launch-source and current host evidence", source_type)
            self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                          software_name="UNKNOWN-IMAGE-PROVENANCE", management_status=lifecycle,
                          collection_status="REVIEW-REQUIRED", collection_error="No supported image source returned")
            return
        try:
            image = sdk_get(self.oci, core, "get_image", METHODS, image_id).data
            if ident(image) != image_id:
                raise ValueError("Image response identity mismatch")
            self.ledger.ok(target, "get_image:" + ident(instance), 1)
            self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                software_name=name(image), software_version=val(image, "operating_system_version"),
                repository_or_publisher=val(image, "operating_system"), source_or_image_id=image_id,
                lifecycle_state=val(image, "lifecycle_state"), management_status=lifecycle, collection_status="OK")
            self.control(target, "COMPUTE-IMAGE-PINNING", instance, lifecycle,
                         "Boot image is not proof of currently installed software", image_id=image_id)
        except Exception as exc:
            # A 404 is ambiguous. Only a current exact approved deletion
            # disposition can reclassify it; preserve original response evidence.
            record = error_record(exc)
            disposition = self.image_dispositions.get((ident(instance), image_id))
            if (disposition and str(record.get("http_status")) == "404"
                    and record.get("service_code") in {"NotAuthorizedOrNotFound", "NotFound"}):
                self.applied_dispositions.append({**disposition, **{key: record.get(key, "") for key in
                    ("http_status", "service_code", "request_id", "message")}})
                self.ledger.coverage.append(dict(compartment_ocid=target.ocid, compartment_name=target.name,
                    service="get_image:" + ident(instance), assets_found="UNKNOWN",
                    collection_status="REVIEW-REQUIRED", collection_error="Owner/reviewer deletion disposition; original response retained"))
                self.gap(target, "IMAGE-DELETION-DISPOSITIONED", instance,
                         "Review approved deletion evidence and current host inventory", image_id + "; " + disposition["approval_id"])
                self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                              software_name="UNKNOWN-DELETED-IMAGE-PROVENANCE", source_or_image_id=image_id,
                              management_status=lifecycle, collection_status="REVIEW-REQUIRED",
                              collection_error="Owner/reviewer disposition; not an approved image")
                return
            self.ledger.failed(target, "get_image:" + ident(instance), exc)
            self.gap(target, "IMAGE-LOOKUP-UNRESOLVED", instance,
                     "Confirm image deletion or read permission with image owner; retain launch image OCID", image_id)
            self.software(target, "ComputeInstance", instance, "COMPUTE_BOOT_IMAGE",
                          software_name=image_id, source_or_image_id=image_id, management_status=lifecycle,
                          collection_status="ERROR", collection_error=error_record(exc)["message"])

    def workloads(self, target):
        core = self.client(target, "core", "ComputeClient")
        if core:
            for instance in self.read(target, core, "list_instances", target.ocid) or []:
                self.compute_source(target, core, instance)
        mi = self.client(target, "os_management_hub", "ManagedInstanceClient")
        if mi:
            for instance in self.read(target, mi, "list_managed_instances", compartment_id=target.ocid) or []:
                mid = ident(instance)
                self.control(target, "OSMH-MANAGED-INSTANCE", instance, str(val(instance, "status", "lifecycle_state")),
                             "Enrollment is not proof of host access enforcement", os_family=val(instance, "os_family"),
                             software_source_ids=val(instance, "software_source_ids"),
                             architecture=val(instance, "arch_type", "architecture_type"), location=val(instance, "location"))
                if not mid:
                    self.ledger.failed(target, "OSMH managed instance identity", ValueError("Missing ID"))
                    continue
                if self.workload_only:
                    self.deferred(target, "list_managed_instance_installed_packages:" + mid,
                                  "Existing authorized owner supplies installed-package inventory")
                    continue
                packages = self.read(target, mi, "list_managed_instance_installed_packages", mid,
                                     label="list_managed_instance_installed_packages:" + mid)
                if packages is not None and all(name(pkg) and val(pkg, "version") for pkg in packages):
                    self.package_covered.add(mid)
                    self.control(target, "OSMH-PACKAGE-INVENTORY", instance, "COLLECTED",
                                 "Successful installed package list", count=len(packages))
                for pkg in packages or []:
                    if not any(name(s) for s in (val(pkg, "software_sources") or [])):
                        self.gap(target, "PACKAGE-PROVENANCE-UNKNOWN", instance,
                                 "Obtain approved source and package installation records", str(name(pkg)) + " " + str(val(pkg, "version")))
                    if not name(pkg) or not val(pkg, "version"):
                        self.ledger.failed(target, "package identity:" + mid, ValueError("Missing name/version"))
                        continue
                    self.software(target, "OSMHManagedInstance", instance, "OS_PACKAGE", software_name=name(pkg),
                        software_version=val(pkg, "version"), architecture=val(pkg, "architecture", "arch_type"),
                        repository_or_publisher=";".join(sorted({name(s) for s in (val(pkg, "software_sources") or []) if name(s)})) or "UNKNOWN-PROVENANCE",
                        source_or_image_id=";".join(sorted({ident(s) for s in (val(pkg, "software_sources") or []) if ident(s)})),
                        software_time=iso(val(pkg, "time_installed")), software_time_basis="PACKAGE_TIME_INSTALLED",
                        lifecycle_state="INSTALLED", management_status="OSMH", collection_status="OK")
        for klass, method, kind in (
            ("SoftwareSourceClient", "list_software_sources", "OSMH-SOFTWARE-SOURCE"),
            ("ManagedInstanceGroupClient", "list_managed_instance_groups", "OSMH-MANAGED-INSTANCE-GROUP"),
            ("LifecycleEnvironmentClient", "list_lifecycle_environments", "OSMH-LIFECYCLE-ENVIRONMENT"),
            ("ScheduledJobClient", "list_scheduled_jobs", "OSMH-SCHEDULED-JOB"),
        ):
            client = self.client(target, "os_management_hub", klass)
            if client:
                for obj in self.read(target, client, method, compartment_id=target.ocid) or []:
                    self.control(target, kind, obj, str(val(obj, "lifecycle_state", "status")),
                        "Review approved content, sources, stages and scheduled change",
                        software_source_ids=val(obj, "software_source_ids"),
                        managed_instance_group_id=val(obj, "managed_instance_group_id"),
                        time_next_execution=val(obj, "time_next_execution"), schedule_type=val(obj, "schedule_type"))
        art = self.client(target, "artifacts", "ArtifactsClient")
        if art:
            for obj in self.read(target, art, "list_container_repositories", target.ocid) or []:
                self.control(target, "CONTAINER-REPOSITORY", obj, str(val(obj, "lifecycle_state")),
                             "Registry visibility is not deployment authorization", is_public=val(obj, "is_public"))
            for img in self.read(target, art, "list_container_images", target.ocid) or []:
                if not ident(img) or not val(img, "digest"):
                    self.ledger.failed(target, "container image identity", ValueError("Missing image ID or digest"))
                    continue
                self.software(target, "ContainerImage", img, "CONTAINER_IMAGE",
                    software_name=name(img) or val(img, "repository_name"), software_version=val(img, "version"),
                    repository_or_publisher=val(img, "repository_name"), artifact_digest=val(img, "digest"),
                    source_or_image_id=ident(img), lifecycle_state=val(img, "lifecycle_state"),
                    management_status="AVAILABLE-IN-REGISTRY", collection_status="OK")

    def host_gaps(self):
        for target, instance in self.compute:
            if ident(instance) not in self.package_covered:
                self.gap(target, "HOST-INVENTORY-NOT-VERIFIED", instance,
                         "Obtain host package inventory or approved alternate platform evidence")
            self.control(target, "OSMH-INVENTORY-COVERAGE", instance,
                         "VERIFIED" if ident(instance) in self.package_covered else "NOT-VERIFIED",
                         "Exact successful OSMH package collection match; missing match is a review gap, not proof of absence")


def raw_csv(path, columns, rows):
    # Private temporary raw input; never published. Reconciler sanitizes final CSVs.
    with open(path, "x", newline="", encoding="utf-8") as stream:
        os.chmod(path, 0o600)
        writer = csv.DictWriter(stream, fieldnames=columns.split(","))
        writer.writeheader()
        writer.writerows(rows)


def main(argv=None, oci_module=None):
    p = add_standard_arguments(argparse.ArgumentParser(description=__doc__), allow_security_token=True)
    p.add_argument("-i", "--select-scope", action="store_true")
    p.add_argument("--inventory-only", action="store_true")
    p.add_argument("--technical-controls-only", action="store_true", help="List existing IAM and quota policies only; existing authorized owner access")
    p.add_argument("-u", "--authorized-input", default="")
    p.add_argument("-a", "--approved-input", default="")
    p.add_argument("-x", "--restricted-input", default="")
    p.add_argument("--image-dispositions", default="", help="Approved image-deletion disposition CSV; optional")
    p.add_argument("--option-b-workload-only", action="store_true", help="Partial SCCA workload inventory; no global IAM, packages or source lookups")
    p.add_argument("--scca-root-ocid", default="", help="Approved exact SCCA root compartment OCID")
    p.add_argument("--expected-auditor-ocid", default="", help="Expected user OCID for witnessed security-token auditor run (not proof of signer identity)")
    args = p.parse_args(argv)
    if args.selfcheck:
        if not selfcheck_allowlist(METHODS, "CM11 V2"):
            return 1
        print("READ-ONLY SDK SELF-CHECK: PASSED (declared methods)")
        return 0
    try:
        validate_argument_combination(args)
        if args.technical_controls_only and (args.inventory_only or args.option_b_workload_only or args.image_dispositions or any((args.authorized_input, args.approved_input, args.restricted_input))):
            raise ValueError("Technical controls only cannot be combined with inventory, Option B or governance inputs")
        if args.option_b_workload_only:
            if (not args.inventory_only or not args.compartment_id or args.compartment_names
                    or not args.scca_root_ocid.startswith("ocid1.compartment.")
                    or args.image_dispositions or args.select_scope):
                raise ValueError("Option B requires inventory-only, explicit -c and approved --scca-root-ocid; no dispositions")
        elif args.scca_root_ocid:
            raise ValueError("--scca-root-ocid requires --option-b-workload-only")
        if args.auth == "security-token":
            if not args.option_b_workload_only:
                raise ValueError("Auditor session-token mode requires --option-b-workload-only")
            if args.profile == "DEFAULT":
                raise ValueError("Security-token audit requires a dedicated named session profile (-p)")
            if not args.expected_auditor_ocid.startswith("ocid1.user.") or any(ch.isspace() for ch in args.expected_auditor_ocid):
                raise ValueError("Security-token audit requires --expected-auditor-ocid with the approved user OCID")
        elif args.expected_auditor_ocid:
            raise ValueError("--expected-auditor-ocid requires --auth security-token")
        if args.select_scope and (args.compartment_id or args.compartment_names or args.non_interactive):
            raise ValueError("Interactive scope cannot be combined with explicit or automation scope")
        inputs = [args.authorized_input, args.approved_input, args.restricted_input]
        if args.inventory_only and any(inputs):
            raise ValueError("Inventory-only cannot be combined with governance inputs")
        if not args.technical_controls_only and not args.inventory_only and not all(inputs):
            raise ValueError("Supply all three approved inputs or use --inventory-only")
        for path, fields, validator in zip(inputs, (reconcile.AUTHORIZED_FIELDS, reconcile.APPROVED_FIELDS,
                                                  reconcile.RESTRICTED_FIELDS),
                                          (reconcile.validate_authorized, reconcile.validate_approved,
                                           reconcile.validate_restricted)):
            if path:
                headers, rows = reconcile.read_csv(path)
                if not set(fields).issubset(headers) or not rows:
                    raise ValueError("Missing input headers or rows: " + path)
                validator(rows)
        oci = oci_module or load_oci()
        context = build_auth_context(oci, args)
        identity = build_client(oci, context, "identity", "IdentityClient")
        dispositions, disposition_hash, rejected_dispositions = load_dispositions(args.image_dispositions, context.tenancy_id, args.region)
        if args.option_b_workload_only:
            catalog = discover_scca(oci, identity, args.scca_root_ocid)
            parents = {}
        else:
            catalog, parents = discover(oci, identity, context.tenancy_id)
        selected, targets, confirmed = resolve_scope(args, catalog)
        if not confirmed and not args.non_interactive:
            confirm_targets_interactively(targets)
        policy_scopes = [] if args.option_b_workload_only else ancestors(catalog, parents, targets)
        identity_scopes = [] if args.option_b_workload_only or args.technical_controls_only else catalog
        planned_methods = METHODS - {"list_policies", "list_quotas", "get_quota", "list_groups", "list_users", "list_user_group_memberships", "list_dynamic_groups", "list_domains", "list_dynamic_resource_groups", "get_image", "get_boot_volume", "list_managed_instance_installed_packages"} if args.option_b_workload_only else POLICY_CONTROL_METHODS if args.technical_controls_only else METHODS
        stamp = utc_now().strftime("%Y%m%dT%H%M%S%fZ")
        out = Path(args.output_dir).expanduser().resolve() / ("cm11-v2-" + stamp)
        print_scan_plan("CM11 V2", "CM11-01-SDK", "CM-11 / CM-11(1)", args, context, selected,
                        targets, planned_methods, [str(out / f) for f in ((["iam_policy_statements.csv", "summary.txt"] if args.technical_controls_only else list(OUTPUTS.values()) + ["review_gaps.csv", "image_dispositions_applied.csv", "image_dispositions_not_applied.csv"]) +
                        ["technical_controls.csv", "quota_policy_statements.csv", "coverage.csv", "collection_errors.csv", "scan_plan.json"])],
                        "Restricted identity, policies and software data; no credential material; never commit live evidence.")
        print("Option B partial workload only; no IAM/directory collection." if args.option_b_workload_only else "GLOBAL identity boundary: classic IAM and domains in every discovered compartment:")
        for item in identity_scopes:
            print("  ", item.name, item.ocid)
        print("IAM and quota policy attachment boundary:", [item.ocid for item in policy_scopes])
        if args.technical_controls_only:
            print("Policy-only: no identity membership, workload or software collection; no effective-control conclusion.")
        print("Input paths:", inputs, "Inventory only:", args.inventory_only)
        print("Source metadata and installed packages deferred to existing authorized owner." if args.option_b_workload_only else "Referenced boot volumes/images may reside in other compartments; approve metadata lookups only.")
        print("Image disposition input:", args.image_dispositions, "SHA256:", disposition_hash, "current rows:", len(dispositions), "date-ineligible rows:", len(rejected_dispositions))
        if args.auth == "security-token":
            print("Expected auditor OCID (locally matched unverified token subject; not authenticated identity):", args.expected_auditor_ocid)
            print("Independent OCI Audit principal verification is required for F08 acceptance.")
        require_final_approval(args, targets)
        require_session_lifetime(context)
    except (Exception, KeyboardInterrupt) as exc:
        print("CM11 startup/refusal:", error_record(exc)["message"], file=sys.stderr)
        return 1
    try:
        out.mkdir(mode=0o700, parents=True, exist_ok=False)
        write_private_text(str(out / "scan_plan.json"), json.dumps({
            "version": "2.0.0-dev", "region": args.region, "timestamp": stamp,
            "auth": context.auth_label, "profile": context.profile,
            "expected_auditor_ocid": args.expected_auditor_ocid,
            "auditor_identity_verification": "PENDING-INDEPENDENT-REVIEW" if args.auth == "security-token" else "NOT-REQUESTED",
            "session_claim_preflight": "SUBJECT-MATCH-UNVERIFIED" if args.auth == "security-token" else "NOT-REQUESTED",
            "selected": selected.ocid, "workloads": [x.ocid for x in targets],
            "identity_scope": [x.ocid for x in identity_scopes], "policy_scope": [x.ocid for x in policy_scopes],
            "collection_mode": "OPTION-B-WORKLOAD-ONLY" if args.option_b_workload_only else "TECHNICAL-POLICIES-ONLY" if args.technical_controls_only else "FULL-OWNER-AUDIT",
            "quota_policy_scope": [x.ocid for x in policy_scopes],
            "scca_root_ocid": args.scca_root_ocid, "discovery_scope": [x.ocid for x in catalog],
            "inventory_only": args.inventory_only, "inputs": inputs, "methods": sorted(planned_methods),
            "image_disposition_path": args.image_dispositions, "image_disposition_sha256": disposition_hash,
            "image_disposition_count": len(dispositions), "image_disposition_date_ineligible": len(rejected_dispositions)}, indent=2))
        c = Collection(oci, context, identity, workload_only=args.option_b_workload_only)
        c.image_dispositions = dispositions
        if args.option_b_workload_only:
            for target in targets:
                for service in ("identity_membership", "ancestor_policies", "quota_policies", "image_volume_metadata", "installed_packages"):
                    c.deferred(target, service, "Separate evidence from an already authorized owner; no new grant")
        else:
            if not args.technical_controls_only:
                c.identities(catalog)
            c.policies(policy_scopes)
            c.quota_policies(policy_scopes)
        if not args.technical_controls_only:
            for target in targets:
                c.workloads(target)
            c.host_gaps()
        write_csv(str(out / "technical_controls.csv"), POLICY_CONTROL_FIELDS, c.policy_control_rows())
        write_csv(str(out / "quota_policy_statements.csv"), POLICY_CONTROL_FIELDS, c.quota_rows)
        write_csv(str(out / "coverage.csv"), COVERAGE, c.ledger.coverage)
        # Preserve every structured error field returned by the shared helper.
        error_columns = list(dict.fromkeys(ERRORS + [key for row in c.ledger.errors for key in row]))
        write_csv(str(out / "collection_errors.csv"), error_columns, c.ledger.errors)
        if args.technical_controls_only:
            write_csv(str(out / "iam_policy_statements.csv"), FIELDS["policies"].split(","), c.rows["policies"])
            summary = {"collection_mode": "TECHNICAL-POLICIES-ONLY", "collection_result": "INCOMPLETE" if c.ledger.incomplete else "POLICY-INVENTORY-COMPLETE", "control_result": "REVIEW-REQUIRED", "technical_policy_statements": len(c.policy_control_rows()), "quota_policy_statements": len(c.quota_rows), "collection_errors": len(c.ledger.errors)}
            write_private_text(str(out / "summary.txt"), "".join(f"{key}={value}\n" for key, value in summary.items()))
            print("Policy inventory evidence:", out, "\nNo effective control or compliance conclusion.")
            return c.ledger.exit_code()
        write_csv(str(out / "review_gaps.csv"),
                  ["compartment_ocid", "compartment_name", "gap_code", "resource_id", "resource_name", "detail", "required_evidence"],
                  c.review_gaps)
        write_csv(str(out / "image_dispositions_applied.csv"), DISPOSITION_OUTPUT, c.applied_dispositions)
        write_csv(str(out / "image_dispositions_not_applied.csv"), DISPOSITION_FIELDS + ["reason"], rejected_dispositions)
        with tempfile.TemporaryDirectory(prefix="cm11-raw-", dir=out) as work:
            recon_args = []
            for key, fields in FIELDS.items():
                f = Path(work) / (key + ".csv")
                raw_csv(f, fields, c.rows[key])
                recon_args.extend(["--raw-" + key, str(f)])
            for flag, filename in OUTPUTS.items():
                recon_args.extend(["--" + flag, str(out / filename)])
            recon_args.extend(["--inventory-only", "1" if args.inventory_only else "0",
                               "--timestamp", stamp, "--region", args.region])
            for flag, path in zip(("authorized-input", "approved-input", "restricted-input"), inputs):
                if path:
                    recon_args.extend(["--" + flag, path])
            if reconcile.main(recon_args) != 0:
                return 3
        summary = dict(line.split("=", 1) for line in (out / "summary.txt").read_text().splitlines() if "=" in line)
        from collections import Counter
        counts = Counter(row["gap_code"] for row in c.review_gaps)
        summary.update({"technical_policy_statements": len(c.policy_control_rows()), "quota_policy_statements": len(c.quota_rows), "review_gaps": len(c.review_gaps), "terminated_skipped": c.terminated_skipped,
                        "collection_errors": len(c.ledger.errors), "image_dispositions_applied": len(c.applied_dispositions),
                        "image_disposition_date_ineligible": len(rejected_dispositions),
                        "collection_result": "INCOMPLETE" if c.ledger.incomplete or int(summary.get("identity_gaps", "1")) else "PARTIAL-OWNER-EVIDENCE-REQUIRED" if args.option_b_workload_only else "COMPLETE",
                        "control_result": "REVIEW-REQUIRED"})
        summary.update({"gap_" + key.lower().replace("-", "_"): count for key, count in sorted(counts.items())})
        write_private_text(str(out / "summary.txt"), "".join(f"{key}={value}\n" for key, value in summary.items()))
        print("Evidence:", out, "\nCollection only; manual control evidence and reviewer approval required.")
        return 3 if args.option_b_workload_only or c.ledger.incomplete or int(summary.get("identity_gaps", "1")) else 0
    except Exception as exc:
        print("CM11 collection incomplete:", error_record(exc)["message"], file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
