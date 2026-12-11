#!/usr/bin/env python3
"""Shared, read-only helpers for OCI Python SDK audit collectors."""

from __future__ import annotations

import csv
import base64
import json
import time
import hashlib
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple


@dataclass(frozen=True)
class AuthContext:
    config: Dict[str, Any]
    signer: Any
    tenancy_id: str
    auth_label: str
    profile: str
    session_expires_at: Optional[int] = None


@dataclass(frozen=True)
class ScopeItem:
    ocid: str
    name: str
    kind: str


def _requirements_path() -> str:
    """Locate the pinned requirements file rather than naming a fixed path.

    The file sits at the repository root in the flat layout and under ra05-01/
    in the per-task layout. An install hint that names the wrong one sends the
    operator to a file that is not there, so look before telling them.
    """

    root = Path(__file__).resolve().parent.parent
    for candidate in ("requirements-oci-sdk.txt", "ra05-01/requirements-oci-sdk.txt"):
        if (root / candidate).is_file():
            return candidate
    return "requirements-oci-sdk.txt"


def load_oci() -> Any:
    try:
        import oci  # type: ignore
    except ImportError as exc:
        raise RuntimeError(
            "Oracle OCI Python SDK is required. Install the pinned dependency with "
            f"'python3 -m pip install -r {_requirements_path()}'."
        ) from exc
    return oci


def check_session_claims(token: str, expected_user: str) -> int:
    """Unverified local JWT preflight only; OCI validates signature on requests."""
    try:
        if len(token) > 65536 or not isinstance(expected_user, str) or not expected_user.startswith("ocid1.user."):
            raise ValueError()
        parts = token.split(".")
        if len(parts) != 3 or any(not part for part in parts):
            raise ValueError()
        payload = parts[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
        expiry = claims.get("exp")
        if type(expiry) is not int or claims.get("sub") != expected_user:
            raise ValueError()
    except Exception:
        raise ValueError("Session token claims are missing, malformed or do not match the expected user") from None
    if expiry - time.time() < 900:
        raise ValueError("Session token has less than 15 minutes remaining")
    return expiry


def require_session_lifetime(context: AuthContext) -> None:
    if context.auth_label == "SECURITY-TOKEN":
        expiry = context.session_expires_at
        if type(expiry) is not int or expiry - time.time() < 900:
            raise ValueError("Session token has less than 15 minutes remaining; no collection started")


def build_auth_context(oci: Any, args: Any) -> AuthContext:
    session_expires_at = None
    if args.auth == "config":
        config_path = str(Path(args.config_file).expanduser())
        config = dict(oci.config.from_file(config_path, args.profile))
        config["region"] = args.region
        oci.config.validate_config(config)
        tenancy_id = str(config.get("tenancy", ""))
        signer = None
        label = "CONFIG-PROFILE"
    elif args.auth == "security-token":
        # Oracle's documented user session flow: load the local token and its
        # matching private key, then pass only region and the generated signer
        # to SDK clients. No API-key fallback, token refresh or login command.
        try:
            config_path = str(Path(args.config_file).expanduser())
            profile = dict(oci.config.from_file(config_path, args.profile))
            tenancy_id = str(profile.get("tenancy", ""))
            if not tenancy_id.startswith("ocid1.tenancy."):
                raise ValueError("Missing tenancy")
            token_path = Path(profile["security_token_file"]).expanduser()
            key_path = Path(profile["key_file"]).expanduser()
            token = token_path.read_text(encoding="utf-8").strip()
            if not token or any(char.isspace() for char in token):
                raise ValueError("Invalid session token")
            session_expires_at = check_session_claims(token, getattr(args, "expected_auditor_ocid", ""))
            private_key = oci.signer.load_private_key_from_file(
                str(key_path), profile.get("pass_phrase"))
            signer = oci.auth.signers.SecurityTokenSigner(token, private_key)
            if signer is None:
                raise ValueError("Missing signer")
        except Exception:
            # Credential-loading exceptions may include local paths or content.
            raise ValueError("Cannot load OCI session credentials; verify the approved session profile, token and key files") from None
        config = {"region": args.region}
        label = "SECURITY-TOKEN"
    elif args.auth == "instance-principal":
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        config = {"region": args.region}
        tenancy_id = str(getattr(signer, "tenancy_id", ""))
        label = "INSTANCE-PRINCIPAL"
    elif args.auth == "resource-principal":
        signer = oci.auth.signers.get_resource_principals_signer()
        config = {"region": args.region}
        tenancy_id = str(getattr(signer, "tenancy_id", ""))
        label = "RESOURCE-PRINCIPAL"
    else:
        raise ValueError("unsupported authentication mode")

    if not tenancy_id.startswith("ocid1.tenancy."):
        raise ValueError("authenticated tenancy OCID could not be resolved")
    return AuthContext(config, signer, tenancy_id, label, args.profile, session_expires_at)


def build_client(
    oci: Any,
    context: AuthContext,
    namespace: str,
    class_name: str,
    *,
    service_endpoint: Optional[str] = None,
) -> Any:
    """Build a generated OCI client.

    service_endpoint is required by the Identity Domains clients, whose base URL
    is per-domain and not derivable from the region alone; ac02-01 and ia02-01
    pass it. Every other collector omits it and gets the region default.
    """

    module = getattr(oci, namespace)
    client_class = getattr(module, class_name)
    kwargs: Dict[str, Any] = {"retry_strategy": oci.retry.DEFAULT_RETRY_STRATEGY}
    if context.signer is not None:
        kwargs["signer"] = context.signer
    if service_endpoint is not None:
        kwargs["service_endpoint"] = service_endpoint
    return client_class(context.config, **kwargs)


def _check_method(method_name: str, allowed_methods: Set[str], prefix: str) -> None:
    if method_name not in allowed_methods or not method_name.startswith(prefix):
        raise RuntimeError("blocked SDK method outside the read-only allowlist: " + method_name)


def response_items(response: Any) -> List[Any]:
    data = getattr(response, "data", None)
    if data is None:
        return []
    if isinstance(data, list):
        return data
    items = getattr(data, "items", None)
    if items is None and isinstance(data, Mapping):
        items = data.get("items")
    return list(items or [])


def sdk_list(
    oci: Any,
    client: Any,
    method_name: str,
    allowed_methods: Set[str],
    *args: Any,
    **kwargs: Any,
) -> Tuple[List[Any], Any]:
    _check_method(method_name, allowed_methods, "list_")
    method = getattr(client, method_name)
    response = oci.pagination.list_call_get_all_results(
        method,
        *args,
        retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY,
        **kwargs,
    )
    return response_items(response), response


def sdk_list_items(
    oci: Any,
    client: Any,
    method_name: str,
    allowed_methods: Set[str],
    *args: Any,
    **kwargs: Any,
) -> List[Any]:
    """sdk_list when only the items are wanted.

    sdk_list returns (items, response) because the error ledger needs the
    response for its opc-request-id. Assigning that tuple to one name yields a
    two-element list that iterates as [items, response] and reports len() == 2 —
    a silent miscount, not a crash. Callers that do not need the response should
    use this instead.
    """
    items, _ = sdk_list(oci, client, method_name, allowed_methods, *args, **kwargs)
    return items


def sdk_get(
    oci: Any,
    client: Any,
    method_name: str,
    allowed_methods: Set[str],
    *args: Any,
    **kwargs: Any,
) -> Any:
    _check_method(method_name, allowed_methods, "get_")
    method = getattr(client, method_name)
    return method(*args, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY, **kwargs)
def sdk_scim_list(
    oci: Any,
    client: Any,
    method_name: str,
    allowed_methods: Set[str],
    *,
    count: int = 1000,
    **kwargs: Any,
) -> Tuple[List[Any], List[Any]]:
    """Collect an Identity Domains SCIM list using its generated SDK model.

    Identity Domains list responses use SCIM ``startIndex``, ``itemsPerPage``
    and ``totalResults`` instead of OCI's normal ``opc-next-page`` header.  The
    generated client and retry strategy are still used for every request; this
    helper only advances the protocol-defined start index and validates that a
    truncated or malformed page cannot be mistaken for a complete inventory.
    """

    _check_method(method_name, allowed_methods, "list_")
    if count < 1 or count > 1000:
        raise ValueError("SCIM page count must be between 1 and 1000")
    method = getattr(client, method_name)
    items: List[Any] = []
    responses: List[Any] = []
    start_index = 1
    expected_total: Optional[int] = None

    while True:
        response = method(
            start_index=start_index,
            count=count,
            retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY,
            **kwargs,
        )
        data = getattr(response, "data", None)
        resources = getattr(data, "resources", None)
        total = getattr(data, "total_results", None)
        page_start = getattr(data, "start_index", None)
        per_page = getattr(data, "items_per_page", None)
        if data is None or resources is None or not isinstance(total, int) or total < 0:
            raise ValueError(f"{method_name} returned a malformed SCIM list response")
        if page_start is not None and page_start != start_index:
            raise ValueError(f"{method_name} returned an unexpected SCIM start index")
        page_items = list(resources)
        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise ValueError(f"{method_name} changed totalResults during pagination")
        responses.append(response)
        items.extend(page_items)
        if len(items) >= total:
            if len(items) != total:
                raise ValueError(f"{method_name} returned more SCIM resources than totalResults")
            return items, responses
        advance = per_page if isinstance(per_page, int) and per_page > 0 else len(page_items)
        if not page_items or advance < len(page_items):
            raise ValueError(f"{method_name} returned an incomplete SCIM page")
        start_index += advance


def sdk_resources_page_list(
    oci: Any,
    client: Any,
    method_name: str,
    allowed_methods: Set[str],
    *,
    limit: int = 1000,
    **kwargs: Any,
) -> Tuple[List[Any], List[Any]]:
    """Collect a generated SDK list whose model uses ``resources`` and headers.

    Some Identity Domains endpoints expose normal OCI ``page``/``limit``
    parameters but return a SCIM-shaped model with ``resources`` instead of
    ``items``.  Oracle's generic pagination helper cannot combine those two
    shapes.  This guard calls only the allowlisted generated method, follows
    the generated response's next-page token, and rejects malformed or looping
    pagination so partial evidence cannot look complete.
    """

    _check_method(method_name, allowed_methods, "list_")
    if limit < 1 or limit > 1000:
        raise ValueError("resource page limit must be between 1 and 1000")
    method = getattr(client, method_name)
    items: List[Any] = []
    responses: List[Any] = []
    page: Optional[str] = None
    seen_pages: Set[str] = set()

    while True:
        call_kwargs = dict(kwargs)
        call_kwargs["limit"] = limit
        if page is not None:
            call_kwargs["page"] = page
        response = method(
            retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY,
            **call_kwargs,
        )
        data = getattr(response, "data", None)
        resources = getattr(data, "resources", None)
        if data is None or resources is None:
            raise ValueError(f"{method_name} returned a malformed resources list response")
        try:
            page_items = list(resources)
        except TypeError as exc:
            raise ValueError(
                f"{method_name} returned a non-iterable resources collection"
            ) from exc
        items.extend(page_items)
        responses.append(response)

        next_page = getattr(response, "next_page", None)
        if not next_page:
            headers = getattr(response, "headers", {}) or {}
            if isinstance(headers, Mapping):
                next_page = headers.get("opc-next-page") or headers.get("Opc-Next-Page")
        if not next_page:
            return items, responses
        next_page = str(next_page)
        if next_page in seen_pages or next_page == page:
            raise ValueError(f"{method_name} returned a repeated next-page token")
        seen_pages.add(next_page)
        page = next_page




def discover_scope(
    oci: Any,
    identity_client: Any,
    tenancy_id: str,
    allowed_methods: Set[str],
) -> List[ScopeItem]:
    tenancy_response = sdk_get(
        oci, identity_client, "get_compartment", allowed_methods, tenancy_id
    )
    tenancy_data = getattr(tenancy_response, "data", None)
    tenancy_name = str(getattr(tenancy_data, "name", "root") or "root")
    compartments, _ = sdk_list(
        oci,
        identity_client,
        "list_compartments",
        allowed_methods,
        tenancy_id,
        compartment_id_in_subtree=True,
        access_level="ANY",
        lifecycle_state="ACTIVE",
    )
    catalog = [ScopeItem(tenancy_id, tenancy_name, "TENANCY")]
    for item in compartments:
        ocid = str(getattr(item, "id", ""))
        if ocid.startswith("ocid1.compartment."):
            catalog.append(ScopeItem(ocid, str(getattr(item, "name", "")), "COMPARTMENT"))
    return [catalog[0]] + sorted(catalog[1:], key=lambda row: (row.name.lower(), row.ocid))


def iso(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return str(value)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def stable_hash(parts: Iterable[Any]) -> str:
    material = "\x1f".join("" if part is None else str(part) for part in parts)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def safe_cell(value: Any) -> Any:
    if value is None:
        return ""
    if not isinstance(value, str):
        return value
    cleaned = value.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n")
    if cleaned[:1] in {"=", "+", "-", "@", "\t"}:
        return "'" + cleaned
    return cleaned


def write_csv(path: str, fieldnames: Sequence[str], rows: Iterable[Mapping[str, Any]]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({field: safe_cell(row.get(field, "")) for field in fieldnames})
    os.chmod(target, 0o600)


def write_private_text(path: str, text: str) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    os.chmod(target, 0o600)


def request_id(response: Any) -> str:
    headers = getattr(response, "headers", {}) or {}
    if isinstance(headers, Mapping):
        return str(headers.get("opc-request-id", headers.get("opc-request-id".title(), "")))
    return ""


def error_record(exc: Exception) -> Dict[str, Any]:
    message = str(getattr(exc, "message", "") or str(exc)).replace("\r", " ").replace("\n", " ")
    message = re.sub(
        r"(?i)(token|secret|password|private[-_ ]?key)([=: ]+)([^ ]+)",
        r"\1\2<redacted>",
        message,
    )
    status = getattr(exc, "status", "")
    code = str(getattr(exc, "code", "") or type(exc).__name__)

    # "We were refused" and "the call broke" are different evidence. Collapsing
    # both to ERROR loses the distinction an auditor reads the coverage ledger
    # for, so classify explicitly. Ledger.failed puts this in the coverage row.
    if status in (401, 403, "401", "403") or code in (
            "NotAuthenticated", "NotAuthorized", "NotAuthorizedOrNotFound"):
        classification = "DENIED"
    elif status in (404, "404"):
        classification = "NOT-FOUND"
    elif status in (429, "429"):
        classification = "THROTTLED"
    elif isinstance(status, int) and status >= 500:
        classification = "SERVICE-ERROR"
    else:
        classification = "ERROR"

    # Real oci.exceptions.ServiceError exposes request_id; some wrappers carry
    # opc_request_id or only the raw header. Take whichever is present rather
    # than silently writing an empty column into the error ledger.
    headers = getattr(exc, "headers", None) or {}
    opc = (getattr(exc, "request_id", "")
           or getattr(exc, "opc_request_id", "")
           or (headers.get("opc-request-id", "") if isinstance(headers, Mapping) else ""))

    return {
        "status": classification,
        "http_status": status,
        "service_code": code,
        "request_id": opc,
        "message": message[:2000],
    }


# ---------------------------------------------------------------------------
# Shared collector framework
#
# Every SDK collector needs the same scope-confirmation gate, the same
# failure-aware coverage ledger and the same self-check. In the Bash
# generation each collector reimplemented these, and they drifted: five of the
# nine shipped without the strict automation contract at all until it was
# retrofitted. Putting them here means a new collector inherits the contract
# instead of re-deriving it.
# ---------------------------------------------------------------------------


class ScanRefused(Exception):
    """Operator or automation did not authorise the scan. Nothing was collected."""


def add_standard_arguments(parser: Any, *, allow_security_token: bool = False) -> Any:
    """The scope, auth and approval interface every collector must expose."""
    # Not argparse-required: --selfcheck must run without a region so the test
    # suite can prove the read-only allowlist without any scope or credentials.
    # validate_argument_combination enforces it for every real collection.
    parser.add_argument("-r", "--region", default="",
                        help="explicit region; a CLI default is not acceptable evidence provenance")
    parser.add_argument("-o", "--output-dir", default=".")
    parser.add_argument("-c", "--compartment-id", action="append", default=[])
    parser.add_argument("-n", "--compartment-names", default="")
    auth_choices = ("config", "instance-principal", "resource-principal")
    if allow_security_token:
        auth_choices += ("security-token",)
    parser.add_argument("--auth", choices=auth_choices, default="config")
    parser.add_argument("-p", "--profile", default="DEFAULT")
    parser.add_argument("--config-file", default="~/.oci/config")
    parser.add_argument("--non-interactive", action="store_true")
    parser.add_argument("--confirm-scope-ocid", action="append", default=[])
    parser.add_argument("--approve-scan", default="")
    parser.add_argument("--selfcheck", action="store_true")
    return parser


VALID_REGION_CHARS = set(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")


def validate_argument_combination(args: Any) -> None:
    """-c/-n select a scope; they are not evidence that a scan was approved."""
    region = getattr(args, "region", "") or ""
    if not region or any(char not in VALID_REGION_CHARS for char in region):
        raise ValueError("one explicit OCI region is required (-r/--region)")
    if not args.non_interactive and (args.confirm_scope_ocid or args.approve_scan):
        raise ValueError("--confirm-scope-ocid and --approve-scan require --non-interactive")
    if args.non_interactive and not (args.compartment_id or args.compartment_names):
        raise ValueError("--non-interactive requires an explicit -c or -n scope")
    if args.compartment_id and args.compartment_names:
        raise ValueError("-c and -n are mutually exclusive scope modes")


def confirm_targets_interactively(targets: Sequence[ScopeItem]) -> None:
    """Every resolved target OCID, entered exactly, twice."""
    print("\nResolved scope requires interactive OCID confirmation.")
    for item in targets:
        print(f"\nTarget: {item.name}\nOCID  : {item.ocid}")
        first = input("Enter this exact OCID to select the target: ").strip()
        if first != item.ocid:
            raise ScanRefused(f"scope OCID did not match {item.ocid}")
        second = input("Re-enter the exact same OCID to confirm: ").strip()
        if second != item.ocid:
            raise ScanRefused(f"scope confirmation did not match {item.ocid}")
    print("\nAll resolved target OCIDs were confirmed twice.")


def require_final_approval(args: Any, targets: Sequence[ScopeItem]) -> None:
    """Exact uppercase YES, or a fully matching automation confirmation set."""
    if args.non_interactive:
        expected = sorted(item.ocid for item in targets)
        supplied = sorted(set(args.confirm_scope_ocid))
        if supplied != expected:
            raise ScanRefused(
                f"automation supplied {len(supplied)} scope confirmations; "
                f"expected exactly {expected}")
        if args.approve_scan != "YES":
            raise ScanRefused("automation did not supply exact --approve-scan YES")
        print("Approval mode   : strict automation confirmation accepted\n")
        return
    approval = input("Type exact uppercase YES to start the read-only SDK scan: ").strip()
    if approval != "YES":
        raise ScanRefused("operator did not enter exact uppercase YES")
    print("SCAN APPROVED: starting read-only SDK collection.\n")


def print_scan_plan(heading: str, collector: str, controls: str, args: Any,
                    context: AuthContext, selected: ScopeItem,
                    targets: Sequence[ScopeItem], methods: Iterable[str],
                    outputs: Iterable[str], evidence_note: str) -> None:
    print("=" * 70)
    print(f" {heading} PRE-SCAN SAFETY SUMMARY")
    print("=" * 70)
    print(f"Collector       : {collector}")
    print(f"Controls        : {controls}")
    print(f"Region          : {args.region}")
    print(f"Authentication  : {context.auth_label}")
    print(f"Profile         : {context.profile if args.auth in ('config', 'security-token') else '<not applicable>'}")
    print(f"Scope type      : {selected.kind}")
    print(f"Scope name      : {selected.name}")
    print(f"Selected OCID   : {selected.ocid}")
    print(f"Compartments    : {len(targets)}")
    print("Cloud operations: Oracle OCI Python SDK list/get methods only")
    print("Mutation boundary: no create/update/delete/change/move method is permitted")
    print("Pagination      : oci.pagination.list_call_get_all_results")
    print("Retries         : oci.retry.DEFAULT_RETRY_STRATEGY")
    print(f"Evidence data   : {evidence_note}")
    print("\nTarget compartments:")
    for item in targets:
        print(f"  - {item.name}\n    {item.ocid}")
    print("\nRead-only SDK operations:")
    for method in sorted(methods):
        print("  - " + method)
    print("\nOutput files:")
    for path in outputs:
        print("  - " + path)
    print("=" * 70)


class Ledger:
    """Coverage and error ledgers, plus the incomplete flag that drives exit 3.

    Rule 3 of AGENTS.md in code form: a failed or ambiguous call becomes a
    non-OK coverage row and a retained error, never an empty result that reads
    as a clean negative finding.
    """

    def __init__(self) -> None:
        self.coverage: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, Any]] = []
        self.incomplete = False
        # (compartment, service) pairs where at least one read failed. A
        # collector typically records per-item failures and then closes the
        # service with a single ok(); without this the ledger carried a DENIED
        # row and an "OK, 0" row for the same service, and the repository's own
        # reading rule -- "an empty CSV proves absence only when the coverage
        # ledger says OK" -- then returned the wrong answer. sc28 stated the
        # rule in a comment and violated it seven lines later.
        self._degraded: Set[Tuple[str, str]] = set()

    def ok(self, target: ScopeItem, service: str, count: int) -> None:
        """Close a service as read. Downgrades itself if a read already failed.

        The count is kept because it is real -- that many assets were
        characterised -- but the status can no longer be OK, because the
        service was not read completely.
        """
        degraded = (target.ocid, service) in self._degraded
        self.coverage.append({
            "compartment_ocid": target.ocid, "compartment_name": target.name,
            "service": service, "assets_found": count,
            "collection_status": "PARTIAL" if degraded else "OK",
            "collection_error": (
                "one or more reads for this service failed; see the error ledger"
                if degraded else ""),
        })

    def failed(self, target: ScopeItem, service: str, exc: Exception) -> Dict[str, Any]:
        record = error_record(exc)
        self.incomplete = True
        self._degraded.add((target.ocid, service))
        self.coverage.append({
            "compartment_ocid": target.ocid, "compartment_name": target.name,
            "service": service, "assets_found": "UNKNOWN",
            "collection_status": record.get("status", "ERROR"),
            "collection_error": record.get("message", ""),
        })
        self.errors.append({
            "compartment_ocid": target.ocid, "compartment_name": target.name,
            "service": service, **record,
        })
        return record

    def exit_code(self) -> int:
        return 3 if self.incomplete else 0


def selfcheck_allowlist(methods: Iterable[str], label: str) -> bool:
    """Every declared SDK method must be a read, and none may return secrets.

    SECRET_SDK_METHODS mirrors tests/test-readonly-proof.sh: read-only is not
    the same as safe to write into an evidence file, and this repo is public.
    """
    methods = set(methods)
    if not methods:
        print(f"READ-ONLY SDK SELF-CHECK: FAILED ({label}) — empty allowlist", file=__import__("sys").stderr)
        return False
    bad = sorted(m for m in methods
                 if not (m.startswith("list_") or m.startswith("get_") or m.startswith("search_")))
    if bad:
        print(f"READ-ONLY SDK SELF-CHECK: FAILED ({label}) — not reads: {bad}",
              file=__import__("sys").stderr)
        return False
    secret = sorted(methods & SECRET_SDK_METHODS)
    if secret:
        print(f"READ-ONLY SDK SELF-CHECK: FAILED ({label}) — returns credential material: {secret}",
              file=__import__("sys").stderr)
        return False
    mutating = sorted(methods & READ_NAMED_MUTATIONS)
    if mutating:
        print(f"READ-ONLY SDK SELF-CHECK: FAILED ({label}) — read-named but changes state: {mutating}",
              file=__import__("sys").stderr)
        return False
    return True


# Named get_*, issue HTTP GET, and still change state — so neither the read
# prefix above nor the POST-shaped list in tests/test-readonly-proof.sh can see
# them. get_unsubscription removes a notification subscription;
# get_confirm_subscription takes (id, token, protocol) and activates a pending
# one. A CA-7 collector calling list_subscriptions sits directly beside both.
READ_NAMED_MUTATIONS: Set[str] = {
    "get_unsubscription",
    "get_confirm_subscription",
}


SECRET_SDK_METHODS: Set[str] = {
    # Narrowed 2026-09-08 against the SDK models. The rule is now checkable
    # rather than a judgement: an operation is blocked iff its response model
    # DECLARES a field that can carry credential material.
    #   list_api_keys        -> ApiKey.key_value        (declared)  BLOCKED
    #   list_auth_tokens     -> AuthToken.token         (declared)  BLOCKED
    #   list_swift_passwords -> SwiftPassword.password  (declared)  BLOCKED
    # These three returned a *Summary model with no such field at all, so there
    # was nothing for them to leak, and blocking them denied AC-2 the only API
    # that enumerates a user's credentials:
    #   list_customer_secret_keys -> CustomerSecretKeySummary
    #   list_smtp_credentials     -> SmtpCredentialSummary
    #   list_db_credentials       -> DbCredentialSummary
    # The singular get_* forms stay blocked: those return the full model.
    # Where a collector genuinely needs an operation whose model does declare a
    # secret field, the answer is a field-level guard proving it never reads
    # that attribute -- see redact_endpoint in ca07-01 -- not an exemption here.
    "get_api_key", "list_api_keys", "search_api_keys",
    "get_auth_token", "list_auth_tokens", "search_auth_tokens",
    "get_customer_secret_key", "search_customer_secret_keys",
    "get_identity_propagation_trust", "list_identity_propagation_trusts",
    "get_o_auth2_client_credential", "list_o_auth2_client_credentials",
    "get_o_auth_client_certificate", "list_o_auth_client_certificates",
    "get_o_auth_partner_certificate", "list_o_auth_partner_certificates",
    "get_smtp_credential", "get_user_db_credential", "list_user_db_credentials",
    "get_secret_bundle", "get_secret_bundle_by_name",
    "get_windows_instance_initial_credentials", "get_console_history_content",
    "get_autonomous_database_wallet", "get_autonomous_database_regional_wallet",
    "get_user_ui_password_information", "list_swift_passwords", }


# ---------------------------------------------------------------------------
# Shared scope resolution.
#
# SCRIPT-DESIGN-STANDARD.md steps 3-6: display the discovered catalog, take an
# exact OCID, take it again. Steps 7-8 (plan, then exact YES) happen in the
# collector after this returns, in that order. Printing the plan before the
# double-OCID entry inverts the standard and is a review finding, not a style
# preference.
# ---------------------------------------------------------------------------


def names_filter(raw: str) -> Set[str]:
    return {part.strip().lower() for part in str(raw or "").split(",") if part.strip()}


def resolve_scope(args: Any, catalog: Sequence[ScopeItem]) -> Tuple[ScopeItem, List[ScopeItem], bool]:
    """Return (selected, targets, already_confirmed).

    ``already_confirmed`` is True only for the interactive catalog path, whose
    selection *is* the double-OCID entry. Every other path returns False so the
    caller still runs confirm_targets_interactively; -c/-n select a scope and
    never stand in for confirming one.
    """
    if not catalog:
        raise ValueError("scope discovery returned no compartments")
    by_id = {item.ocid: item for item in catalog}

    if args.compartment_id and args.compartment_names:
        raise ValueError("-c and -n are mutually exclusive scope modes")

    if not (args.compartment_id or args.compartment_names):
        if args.non_interactive:
            raise ValueError("--non-interactive requires an explicit -c or -n scope")
        print("\nDiscovered tenancy and active compartments:")
        for item in catalog:
            print(f"  {item.kind:<11} {item.name}")
            print(f"              {item.ocid}")
        print("\nSelecting the tenancy scans the root plus every active "
              "discovered compartment.")
        entered = input("Enter the exact tenancy or compartment OCID to select: ").strip()
        selected = by_id.get(entered)
        if selected is None:
            raise ScanRefused("entered OCID was not discovered")
        print(f"\nResolved: {selected.kind} / {selected.name}\nOCID    : {selected.ocid}")
        if input("Re-enter the exact same OCID: ").strip() != selected.ocid:
            raise ScanRefused("second scope confirmation did not match")
        targets = list(catalog) if selected.kind == "TENANCY" else [selected]
        return selected, targets, True

    if args.compartment_id:
        targets: List[ScopeItem] = []
        for ocid in args.compartment_id:
            item = by_id.get(ocid)
            if item is None or item.kind != "COMPARTMENT":
                raise ValueError(f"compartment OCID was not discovered: {ocid}")
            if item not in targets:
                targets.append(item)
        label = "explicit compartments" if len(targets) > 1 else targets[0].name
    else:
        wanted = names_filter(args.compartment_names)
        targets = [item for item in catalog
                   if item.kind == "COMPARTMENT" and item.name.lower() in wanted]
        missing = sorted(wanted - {item.name.lower() for item in targets})
        if missing:
            raise ValueError("compartment names were not discovered: " + ", ".join(missing))
        label = args.compartment_names

    if not targets:
        raise ValueError("no target compartments resolved")
    selected = ScopeItem(
        "MULTIPLE" if len(targets) > 1 else targets[0].ocid,
        label,
        "MULTI-COMPARTMENT" if len(targets) > 1 else "COMPARTMENT",
    )
    return selected, targets, False
