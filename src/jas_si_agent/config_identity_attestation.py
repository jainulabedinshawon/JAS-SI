"""Secret-free, read-only configuration identity attestation for Staging.

The live database identity is read from Neon server metadata, never inferred
from deployment branch labels or DSN text. If Neon does not expose the
branch-id setting, the result remains NOT_VERIFIED.
"""

from __future__ import annotations

import hashlib
import re
from typing import Callable, Optional


_BRANCH_ID_RE = re.compile(r"^br-[A-Za-z0-9_-]{6,80}$")
_PEPPER_DOMAIN = b"jas-si/staging-config-identity/api-key-pepper/v1\x00"


def api_key_pepper_fingerprint(pepper: Optional[bytes]) -> Optional[str]:
    """Return a short domain-separated digest; never return the pepper itself."""
    if not isinstance(pepper, bytes) or len(pepper) < 32:
        return None
    return hashlib.sha256(_PEPPER_DOMAIN + pepper).hexdigest()[:24]


def read_neon_branch_id(
    dsn: Optional[str],
    connect: Optional[Callable] = None,
) -> Optional[str]:
    """Read the actual Neon branch id in a read-only transaction.

    No DSN, host, username, password, exception text, or query result other
    than the validated branch identifier is returned or logged.
    """
    if not isinstance(dsn, str) or not dsn:
        return None

    if connect is None:
        import psycopg
        connect = psycopg.connect

    with connect(dsn, connect_timeout=5) as connection:
        with connection.cursor() as cursor:
            cursor.execute("SET TRANSACTION READ ONLY")
            cursor.execute("SELECT current_setting('neon.branch_id', true)")
            row = cursor.fetchone()

    branch_id = row[0] if row else None
    if not isinstance(branch_id, str) or not _BRANCH_ID_RE.fullmatch(branch_id):
        return None
    return branch_id


def build_staging_config_identity_attestation(
    *,
    runtime_database_url: Optional[str],
    issuance_database_url: Optional[str],
    api_key_pepper: Optional[bytes],
    expected_branch_id: Optional[str],
    connect: Optional[Callable] = None,
) -> dict:
    """Compare runtime and issuance DB identities and fingerprint shared pepper.

    Connection failures are deliberately collapsed into NOT_VERIFIED; details
    may contain credentials and are never returned or logged.
    """
    expected = (
        expected_branch_id.strip()
        if isinstance(expected_branch_id, str)
        else ""
    )
    if not _BRANCH_ID_RE.fullmatch(expected):
        return {
            "status": "NOT_VERIFIED",
            "reason": "expected_branch_id_missing_or_invalid",
            "runtime_branch_id": None,
            "issuance_branch_id": None,
            "expected_branch_id": None,
            "runtime_matches_expected": None,
            "issuance_matches_expected": None,
            "branches_match": None,
            "api_key_pepper_fingerprint": api_key_pepper_fingerprint(api_key_pepper),
            "api_key_pepper_status": (
                "PRESENT" if api_key_pepper_fingerprint(api_key_pepper) else "MISSING_OR_INVALID"
            ),
            "pepper_usage": "one_shared_api_process_setting",
        }

    runtime_branch_id = None
    issuance_branch_id = None
    runtime_read_failed = False
    issuance_read_failed = False

    try:
        runtime_branch_id = read_neon_branch_id(runtime_database_url, connect)
    except Exception:
        runtime_read_failed = True

    try:
        issuance_branch_id = read_neon_branch_id(issuance_database_url, connect)
    except Exception:
        issuance_read_failed = True

    runtime_matches = (
        runtime_branch_id == expected if runtime_branch_id is not None else None
    )
    issuance_matches = (
        issuance_branch_id == expected if issuance_branch_id is not None else None
    )
    branches_match = (
        runtime_branch_id == issuance_branch_id
        if runtime_branch_id is not None and issuance_branch_id is not None
        else None
    )
    pepper_fingerprint = api_key_pepper_fingerprint(api_key_pepper)

    if (
        runtime_matches is True
        and issuance_matches is True
        and branches_match is True
        and pepper_fingerprint is not None
    ):
        status = "VERIFIED"
        reason = "runtime_and_issuance_branch_ids_match_expected"
    elif (
        runtime_branch_id is not None
        and issuance_branch_id is not None
        and (runtime_matches is False or issuance_matches is False or branches_match is False)
    ):
        status = "FAILED"
        reason = "database_branch_identity_mismatch"
    else:
        status = "NOT_VERIFIED"
        reason = "database_identity_unavailable_or_pepper_invalid"

    return {
        "status": status,
        "reason": reason,
        "runtime_branch_id": runtime_branch_id,
        "issuance_branch_id": issuance_branch_id,
        "expected_branch_id": expected,
        "runtime_matches_expected": runtime_matches,
        "issuance_matches_expected": issuance_matches,
        "branches_match": branches_match,
        "runtime_read_failed": runtime_read_failed,
        "issuance_read_failed": issuance_read_failed,
        "api_key_pepper_fingerprint": pepper_fingerprint,
        "api_key_pepper_status": (
            "PRESENT" if pepper_fingerprint is not None else "MISSING_OR_INVALID"
        ),
        # API authentication and customer-key issuance both receive the same
        # Settings.api_key_pepper value in this API process. This is not proof
        # that a different deployment/process has the same environment value.
        "pepper_usage": "one_shared_api_process_setting",
    }
