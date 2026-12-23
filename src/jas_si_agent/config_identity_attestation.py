"""Secret-free, non-probing configuration identity diagnostics for Staging.

Neon branch identity is authoritative only when resolved through Neon
Control Plane metadata. This module deliberately does not infer a branch ID
from PostgreSQL settings, DSN text, or deployment labels, and does not call
the database or Neon API.
"""

from __future__ import annotations

import hashlib
import re
from typing import Optional
from urllib.parse import urlsplit


_ENDPOINT_ID_RE = re.compile(r"^ep-[a-z0-9-]{6,80}$")
_BRANCH_ID_RE = re.compile(r"^br-[A-Za-z0-9_-]{6,80}$")
_PEPPER_DOMAIN = b"jas-si/staging-config-identity/api-key-pepper/v1\x00"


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
        hostname = urlsplit(dsn).hostname
    except (TypeError, ValueError):
        return None
    if not hostname:
        return None
    first_label = hostname.lower().split(".", 1)[0]
    if first_label.endswith("-pooler"):
        first_label = first_label[:-7]
    if not _ENDPOINT_ID_RE.fullmatch(first_label):
        return None
    return first_label


def build_staging_config_identity_attestation(
    *,
    runtime_database_url: Optional[str],
    issuance_database_url: Optional[str],
    api_key_pepper: Optional[bytes],
    expected_branch_id: Optional[str],
    expected_runtime_endpoint_id: Optional[str] = None,
    expected_issuance_endpoint_id: Optional[str] = None,
) -> dict:
    """Report endpoint/pepper diagnostics without claiming branch verification.

    Runtime and customer-key issuance use the same Settings.api_key_pepper
    object in this API process. A matching fingerprint is useful for
    cross-checking an independently collected fingerprint, but does not prove
    that a different process or deployment has the same secret.
    """
    runtime_endpoint_id = neon_endpoint_id_from_dsn(runtime_database_url)
    issuance_endpoint_id = neon_endpoint_id_from_dsn(issuance_database_url)

    expected_runtime = (
        expected_runtime_endpoint_id.strip().lower()
        if isinstance(expected_runtime_endpoint_id, str)
        else ""
    )
    expected_issuance = (
        expected_issuance_endpoint_id.strip().lower()
        if isinstance(expected_issuance_endpoint_id, str)
        else ""
    )
    expected_branch = (
        expected_branch_id.strip()
        if isinstance(expected_branch_id, str)
        else ""
    )
    if not _BRANCH_ID_RE.fullmatch(expected_branch):
        expected_branch = None

    runtime_endpoint_match = (
        runtime_endpoint_id == expected_runtime
        if runtime_endpoint_id is not None and _ENDPOINT_ID_RE.fullmatch(expected_runtime)
        else None
    )
    issuance_endpoint_match = (
        issuance_endpoint_id == expected_issuance
        if issuance_endpoint_id is not None and _ENDPOINT_ID_RE.fullmatch(expected_issuance)
        else None
    )

    if runtime_endpoint_match is False or issuance_endpoint_match is False:
        endpoint_status = "FAILED"
    elif runtime_endpoint_match is True and issuance_endpoint_match is True:
        endpoint_status = "VERIFIED"
    else:
        endpoint_status = "NOT_VERIFIED"

    fingerprint = api_key_pepper_fingerprint(api_key_pepper)
    return {
        # Branch status intentionally remains NOT_VERIFIED until a trusted
        # Neon Control Plane resolver supplies authoritative endpoint mapping.
        "status": "NOT_VERIFIED",
        "reason": "neon_control_plane_branch_lookup_not_implemented",
        "branch_identity_status": "NOT_VERIFIED",
        "expected_branch_id": expected_branch,
        "runtime_branch_id": None,
        "issuance_branch_id": None,
        "branches_match": None,
        "endpoint_identity_status": endpoint_status,
        "runtime_endpoint_id": runtime_endpoint_id,
        "issuance_endpoint_id": issuance_endpoint_id,
        "expected_runtime_endpoint_id": expected_runtime or None,
        "expected_issuance_endpoint_id": expected_issuance or None,
        "runtime_endpoint_matches_expected": runtime_endpoint_match,
        "issuance_endpoint_matches_expected": issuance_endpoint_match,
        "api_key_pepper_fingerprint": fingerprint,
        "api_key_pepper_status": (
            "PRESENT" if fingerprint is not None else "MISSING_OR_INVALID"
        ),
        "pepper_usage": "one_shared_api_process_setting",
        "database_probe_performed": False,
        "neon_control_plane_api_called": False,
    }
