#!/usr/bin/env python3
"""Require the actual pinned SDK; check exact client/method pairs without OCI calls."""
import importlib.util
import inspect
from pathlib import Path
import sys
import oci

base = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(base))
spec = importlib.util.spec_from_file_location("cm11_v2", base / "cm11-01-software-installation-control.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
pin = (base.parents[1] / "requirements-oci-sdk.txt").read_text().split("oci==", 1)[1].splitlines()[0].strip()
assert oci.__version__ == pin, (oci.__version__, pin)
checks = [
    (oci.identity.IdentityClient, "get_compartment", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_compartments", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_policies", ["compartment_id"]),
    (oci.limits.QuotasClient, "list_quotas", ["compartment_id"]),
    (oci.limits.QuotasClient, "get_quota", ["quota_id"]),
    (oci.identity.IdentityClient, "list_users", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_groups", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_user_group_memberships", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_dynamic_groups", ["compartment_id"]),
    (oci.identity.IdentityClient, "list_domains", ["compartment_id"]),
    (oci.identity_domains.IdentityDomainsClient, "list_users", []),
    (oci.identity_domains.IdentityDomainsClient, "list_groups", []),
    (oci.identity_domains.IdentityDomainsClient, "list_dynamic_resource_groups", []),
    (oci.core.ComputeClient, "list_instances", ["compartment_id"]),
    (oci.core.ComputeClient, "get_image", ["image_id"]),
    (oci.core.BlockstorageClient, "get_boot_volume", ["boot_volume_id"]),
    (oci.os_management_hub.ManagedInstanceClient, "list_managed_instances", []),
    (oci.os_management_hub.ManagedInstanceClient, "list_managed_instance_installed_packages", ["managed_instance_id"]),
    (oci.os_management_hub.SoftwareSourceClient, "list_software_sources", []),
    (oci.os_management_hub.ManagedInstanceGroupClient, "list_managed_instance_groups", []),
    (oci.os_management_hub.LifecycleEnvironmentClient, "list_lifecycle_environments", []),
    (oci.os_management_hub.ScheduledJobClient, "list_scheduled_jobs", []),
    (oci.artifacts.ArtifactsClient, "list_container_repositories", ["compartment_id"]),
    (oci.artifacts.ArtifactsClient, "list_container_images", ["compartment_id"]),
]
assert {method for _, method, _ in checks} == module.METHODS
for client, method, parameters in checks:
    signature = inspect.signature(getattr(client, method))
    for parameter in parameters:
        assert parameter in signature.parameters, (client.__name__, method, signature, parameter)
for model, fields in [
    (oci.os_management_hub.models.InstalledPackageSummary, ["software_sources", "name", "version"]),
    (oci.os_management_hub.models.SoftwareSourceDetails, ["display_name"]),
    (oci.limits.models.Quota, ["id", "name", "compartment_id", "lifecycle_state", "statements"]),
    (oci.identity_domains.models.Group, ["id", "display_name", "members"]),
    (oci.identity_domains.models.DynamicResourceGroup, ["id", "ocid", "display_name", "matching_rule"]),
    (oci.core.models.Instance, ["source_details", "image_id", "lifecycle_state"]),
    (oci.core.models.BootVolume, ["id", "image_id"]),
    (oci.core.models.InstanceSourceViaBootVolumeDetails, ["boot_volume_id", "source_type"]),
    (oci.core.models.InstanceSourceViaImageDetails, ["image_id", "source_type"]),
    (oci.identity_domains.models.User, ["id", "user_name", "active", "groups"]),
]:
    for field in fields:
        assert hasattr(model, field), (model.__name__, field)
print(f"PASS: CM11 V2 exact SDK client-method and selected model fields, oci {oci.__version__}")


# Exercise the actual pinned SDK signer and client constructors with synthetic
# credentials only. No network request, credential acquisition, or live OCI call.
import tempfile
import base64
import json
import time
from types import SimpleNamespace
from unittest.mock import patch
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    key_path = root / "test.pem"
    token_path = root / "test.token"
    config_path = root / "config"
    key_path.write_bytes(rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    payload = base64.urlsafe_b64encode(json.dumps({"sub": "ocid1.user.mock", "exp": int(time.time())+3600}).encode()).decode().rstrip("=")
    token_path.write_text("synthetic." + payload + ".signature")
    key_path.chmod(0o600)
    token_path.chmod(0o600)
    config_path.write_text(
        "[AUDITOR_TEST]\ntenancy=ocid1.tenancy.oc1..synthetic\n"
        "region=us-langley-1\nkey_file=" + str(key_path) +
        "\nsecurity_token_file=" + str(token_path) + "\n")
    args = SimpleNamespace(auth="security-token", profile="AUDITOR_TEST",
                           config_file=str(config_path), region="us-langley-1", expected_auditor_ocid="ocid1.user.mock")
    with patch("socket.socket.connect", side_effect=AssertionError("Unexpected network call")), \
         patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")):
        ctx = module.build_auth_context(oci, args)
        assert ctx.config == {"region": args.region}
        assert isinstance(ctx.signer, oci.auth.signers.SecurityTokenSigner)
        assert ctx.auth_label == "SECURITY-TOKEN"
        identity = module.build_client(oci, ctx, "identity", "IdentityClient")
        domain = module.build_client(oci, ctx, "identity_domains", "IdentityDomainsClient",
                                     service_endpoint="https://example.invalid")
        assert identity.base_client.signer is ctx.signer
        assert domain.base_client.signer is ctx.signer
print("PASS: actual pinned SDK session signer and standard/domain client construction (offline synthetic credentials)")
