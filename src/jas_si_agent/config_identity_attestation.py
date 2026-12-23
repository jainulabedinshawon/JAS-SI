"""Secret-free, read-only Staging configuration identity attestation.

Database branch identity is resolved through Neon Control Plane endpoint
metadata (GET only), not inferred from PostgreSQL settings or DSN text.
The route invoking this module must be separately authenticated and Preview
only. No database connection is made by this module.
"""

from __future__ import annotations

import hashlib
import re
from typing import Callable, Optional
from urllib.parse import urlsplit

import httpx


_ENDPOINT_ID_RE = re.compile(r"^ep-[a-z0-9-]{6,80}$")
_BRANCH_ID_RE = re.compile(r"^br-[A-Za-z0-9_-]{6,80}$")
_PROJECT_ID_RE = re.compile(r"^[a-z0-9-]{6,80}$")
_PEPPER_DOMAIN = b"jas-si/staging-config-identity/api-key-pepper/v1\x00"
_NEON_API_BASE = "https://console.neon.tech/api/v2"


def api_key_pepper_fingerprint(pepper: Optional[bytes]) -> Optional[str]:
    """Return a domain-separated fingerprint, never the pepper itself."""
    if not isinstance(pepper, bytes) or len(pepper) < 32:
        return None
    return hashlib.sha256(_PEPPER_DOMAIN + pepper).hexdigest()[:24]


def neon_endpoint_id_from_dsn(dsn: Optional[str]) -> Optional[str]:
    """Extract only the Neon endpoint ID from a PostgreSQL URI hostname."""
    if not isinstance(dsn, str) or not dsn:
        return None
    try:
        parsed = urlsplit(dsn)
        hostname = parsed.hostname
    except (TypeError, ValueError):
        return None
    if parsed.scheme.lower() not in {"postgres", "postgresql"} or not hostname:
        return None
    hostname = hostname.lower()
    # A Neon-looking endpoint label on an unrelated host is not identity proof.
    if not hostname.endswith(".neon.tech"):
        return None
    first_label = hostname.split(".", 1)[0]
    if first_label.endswith("-pooler"):
        first_label = first_label[:-7]
    return first_label if _ENDPOINT_ID_RE.fullmatch(first_label) else None


def resolve_neon_endpoint_branch_id(
    *,
    project_id: Optional[str],
    endpoint_id: Optional[str],
    api_key: Optional[str],
    get: Optional[Callable] = None,
) -> Optional[str]:
    """Resolve endpoint -> branch via Neon Control Plane GET metadata.

    Returns only a validated branch ID. Credentials, response bodies, host
    names, and exception details are never returned or logged.
    """
    if (
        not isinstance(project_id, str)
        or not _PROJECT_ID_RE.fullmatch(project_id)
        or not isinstance(endpoint_id, str)
        or not _ENDPOINT_ID_RE.fullmatch(endpoint_id)
        or not isinstance(api_key, str)
        or not api_key
        or len(api_key) > 4096
    ):
        return None

    if get is None:
        get = httpx.get

    url = f"{_NEON_API_BASE}/projects/{project_id}/endpoints/{endpoint_id}"
    try:
        response = get(
            url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=5.0,
            follow_redirects=False,
        )
        response.raise_for_status()
        payload = response.json()
    except Exception:
        return None

    endpoint = payload.get("endpoint") if isinstance(payload, dict) else None
    if not isinstance(endpoint, dict):
        return None
    if endpoint.get("id") != endpoint_id or endpoint.get("project_id") != project_id:
        return None
    branch_id = endpoint.get("branch_id")
    if not isinstance(branch_id, str) or not _BRANCH_ID_RE.fullmatch(branch_id):
        return None
    return branch_id


def build_staging_config_identity_attestation(
    *,
    runtime_database_url: Optional[str],
    issuance_database_url: Optional[str],
    api_key_pepper: Optional[bytes],
    expected_branch_id: Optional[str],
    neon_project_id: Optional[str] = None,
    neon_api_key: Optional[str] = None,
    get: Optional[Callable] = None,
) -> dict:
    """Compare actual Neon endpoint branch IDs and fingerprint the API pepper.

    Runtime and customer-key issuance both use Settings.api_key_pepper in this
    API process. The fingerprint permits independent comparison with another
    deployment, but does not prove that another process has the same secret.
    """
    runtime_endpoint_id = neon_endpoint_id_from_dsn(runtime_database_url)
    issuance_endpoint_id = neon_endpoint_id_from_dsn(issuance_database_url)
    expected = (
        expected_branch_id.strip()
        if isinstance(expected_branch_id, str)
        else ""
    )
    expected = expected if _BRANCH_ID_RE.fullmatch(expected) else None

    provider_call_count = 0
    provider_get = get or httpx.get

    def counted_get(url, **kwargs):
        nonlocal provider_call_count
        provider_call_count += 1
        return provider_get(url, **kwargs)

    runtime_branch_id = resolve_neon_endpoint_branch_id(
        project_id=neon_project_id,
        endpoint_id=runtime_endpoint_id,
        api_key=neon_api_key,
        get=counted_get,
    )
    issuance_branch_id = resolve_neon_endpoint_branch_id(
        project_id=neon_project_id,
        endpoint_id=issuance_endpoint_id,
        api_key=neon_api_key,
        get=counted_get,
    )

    runtime_matches = (
        runtime_branch_id == expected
        if runtime_branch_id is not None and expected is not None
        else None
    )
    issuance_matches = (
        issuance_branch_id == expected
        if issuance_branch_id is not None and expected is not None
        else None
    )
    branches_match = (
        runtime_branch_id == issuance_branch_id
        if runtime_branch_id is not None and issuance_branch_id is not None
        else None
    )
    fingerprint = api_key_pepper_fingerprint(api_key_pepper)

    if (
        runtime_matches is True
        and issuance_matches is True
        and branches_match is True
        and fingerprint is not None
    ):
        status = "VERIFIED"
        reason = "control_plane_endpoint_branches_match_expected"
    elif runtime_matches is False or issuance_matches is False or branches_match is False:
        status = "FAILED"
        reason = "control_plane_branch_identity_mismatch"
    else:
        status = "NOT_VERIFIED"
        reason = "control_plane_identity_unavailable_or_pepper_invalid"

    return {
        "status": status,
        "reason": reason,
        "branch_identity_status": (
            "VERIFIED" if runtime_matches is True and issuance_matches is True and branches_match is True
            else "FAILED" if runtime_matches is False or issuance_matches is False or branches_match is False
            else "NOT_VERIFIED"
        ),
        "runtime_branch_id": runtime_branch_id,
        "issuance_branch_id": issuance_branch_id,
        "expected_branch_id": expected,
        "runtime_matches_expected": runtime_matches,
        "issuance_matches_expected": issuance_matches,
        "branches_match": branches_match,
        "runtime_endpoint_id": runtime_endpoint_id,
        "issuance_endpoint_id": issuance_endpoint_id,
        "api_key_pepper_fingerprint": fingerprint,
        "api_key_pepper_status": "PRESENT" if fingerprint else "MISSING_OR_INVALID",
        "pepper_usage": "one_shared_api_process_setting",
        "pepper_parity_status": "SAME_PROCESS_SETTING_NOT_CROSS_ENVIRONMENT_ATTESTED",
        "database_probe_performed": False,
        "neon_control_plane_api_called": provider_call_count > 0,
    }
