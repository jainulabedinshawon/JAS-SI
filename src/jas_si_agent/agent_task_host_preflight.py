"""Read-only database and capability preflight for agent host processes."""
from __future__ import annotations

from collections.abc import Sequence
import re


_WORKER_ROUTINES = frozenset({
    "public.jas_si_agent_task_claim(uuid,integer)",
    "public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)",
    "public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)",
    "public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)",
    "public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)",
})
_VERIFIER_ROUTINES = frozenset({
    "public.jas_si_agent_task_verification_claim(integer,integer)",
    "public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)",
    "public.jas_si_agent_task_verification_release(uuid,uuid,uuid)",
    "public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
    "public.jas_si_agent_evidence_request_claim(integer,integer)",
    "public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)",
    "public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
})


class AgentHostPreflightError(RuntimeError):
    """Raised with a fixed, non-sensitive reason code when host ACL checks fail."""

    def __init__(self, message: str, *, reason_code: str = "preflight_failed"):
        self.reason_code = reason_code
        super().__init__(message)


def verify_agent_host_database_access(
    dsn: str,
    *,
    capability_role: str,
    expected_login: str,
    required_functions: Sequence[str],
) -> None:
    """Verify dedicated login, capability switch, routine grants, and table isolation."""
    expected_login_patterns = {
        "jas_si_agent_worker": r"jas_si_agent_worker_login(?:_[a-z0-9_]{1,32})?",
        "jas_si_agent_verifier": r"jas_si_agent_verifier_login(?:_[a-z0-9_]{1,32})?",
    }
    forbidden_roles = (
        "jas_si_agent_task_owner",
        "jas_si_github_reconciler",
        "jas_si_runtime",
        "jas_si_provisioner",
        "neondb_owner",
    )
    if not isinstance(dsn, str) or not dsn.strip():
        raise AgentHostPreflightError("Agent host database DSN is required", reason_code="dsn_missing")
    if (
        capability_role not in expected_login_patterns
        or not isinstance(expected_login, str)
        or re.fullmatch(expected_login_patterns[capability_role], expected_login) is None
    ):
        raise AgentHostPreflightError("Agent host database identity is invalid", reason_code="identity_config_invalid")
    allowed_routines = (
        _WORKER_ROUTINES
        if capability_role == "jas_si_agent_worker"
        else _VERIFIER_ROUTINES
    )
    if (
        not required_functions
        or len(set(required_functions)) != len(required_functions)
        or any(not isinstance(item, str) for item in required_functions)
        or not set(required_functions).issubset(allowed_routines)
    ):
        raise AgentHostPreflightError("Agent host routine allowlist is invalid", reason_code="routine_allowlist_invalid")

    import psycopg

    routine_checks = ", ".join(
        "pg_catalog.has_function_privilege(current_user, %s, 'EXECUTE')"
        for _ in required_functions
    )
    # Neither host may read or mutate task/evidence tables directly. All
    # access must pass through the narrowly granted SECURITY DEFINER routines.
    table_checks = []
    for table in (
        "public.jas_si_agent_tasks",
        "public.jas_si_agent_evidence_records",
        "public.jas_si_agent_evidence_requests",
    ):
        for privilege in (
            "SELECT", "INSERT", "UPDATE", "DELETE",
            "TRUNCATE", "REFERENCES", "TRIGGER",
        ):
            table_checks.append(
                "pg_catalog.has_table_privilege(current_user, "
                + repr(table) + ", " + repr(privilege) + ")"
            )
        for privilege in ("SELECT", "INSERT", "UPDATE", "REFERENCES"):
            table_checks.append(
                "pg_catalog.has_any_column_privilege(current_user, "
                + repr(table) + ", " + repr(privilege) + ")"
            )
    forbidden_role = (
        "jas_si_agent_verifier"
        if capability_role == "jas_si_agent_worker"
        else "jas_si_agent_worker"
    )
    query = (
        "SELECT session_user, current_user, "
        "pg_catalog.pg_has_role(session_user, %s, 'MEMBER'), "
        "EXISTS (SELECT 1 FROM pg_catalog.pg_roles login_role "
        "WHERE login_role.rolname=session_user "
        "AND (NOT login_role.rolcanlogin OR login_role.rolsuper "
        "OR login_role.rolcreatedb OR login_role.rolcreaterole "
        "OR login_role.rolreplication OR login_role.rolbypassrls "
        "OR login_role.rolinherit "
        "OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members membership "
        "JOIN pg_catalog.pg_roles capability_role "
        "ON capability_role.oid=membership.roleid "
        "WHERE membership.member=login_role.oid "
        "AND capability_role.rolname=current_user) "
        "OR EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members membership "
        "JOIN pg_catalog.pg_roles capability_role "
        "ON capability_role.oid=membership.roleid "
        "WHERE membership.member=login_role.oid "
        "AND capability_role.rolname=current_user "
        "AND (membership.inherit_option IS DISTINCT FROM FALSE "
        "OR membership.set_option IS DISTINCT FROM TRUE "
        "OR membership.admin_option IS DISTINCT FROM FALSE)))), "
        "EXISTS (SELECT 1 FROM pg_catalog.pg_roles privileged_role "
        "WHERE privileged_role.rolname = ANY(%s::text[]) "
        "AND pg_catalog.pg_has_role(session_user, privileged_role.oid, 'MEMBER')), "
        "EXISTS (SELECT 1 FROM pg_catalog.pg_roles unexpected_role "
        "WHERE unexpected_role.rolname NOT IN (session_user, current_user) "
        "AND pg_catalog.pg_has_role(session_user, unexpected_role.oid, 'MEMBER')), "
        "EXISTS (SELECT 1 FROM pg_catalog.pg_roles capability_login "
        "WHERE capability_login.rolname=current_user "
        "AND (capability_login.rolcanlogin OR capability_login.rolsuper "
        "OR capability_login.rolcreatedb OR capability_login.rolcreaterole "
        "OR capability_login.rolreplication OR capability_login.rolbypassrls "
        "OR capability_login.rolinherit)), "
        + routine_checks + ", " + ", ".join(table_checks)
    )
    failure_stage = "connection_error"
    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            with connection.cursor() as cursor:
                failure_stage = "role_switch_error"
                cursor.execute("SET ROLE " + capability_role)
                failure_stage = "query_error"
                cursor.execute(query, (forbidden_role, list(forbidden_roles), *required_functions))
                row = cursor.fetchone()
    except Exception:
        # Do not include driver text, SQL, parameters, or connection details.
        raise AgentHostPreflightError(
            "Agent host database preflight failed",
            reason_code=failure_stage,
        ) from None

    expected_length = 7 + len(required_functions) + len(table_checks)
    if not row or len(row) != expected_length:
        raise AgentHostPreflightError(
            "Agent host database preflight returned an invalid result",
            reason_code="malformed_result",
        )
    forbidden_role_membership = row[2]
    unsafe_login_attributes = row[3]
    privileged_role_membership = row[4]
    unexpected_role_membership = row[5]
    unsafe_capability_role_attributes = row[6]
    routine_values = row[7 : 7 + len(required_functions)]
    table_values = row[7 + len(required_functions) :]
    if row[0] != expected_login or row[1] != capability_role:
        raise AgentHostPreflightError(
            "Agent host database identity does not match the configured identity",
            reason_code="identity_mismatch",
        )
    if (
        forbidden_role_membership is not False
        or unsafe_login_attributes is not False
        or privileged_role_membership is not False
        or unexpected_role_membership is not False
        or unsafe_capability_role_attributes is not False
    ):
        raise AgentHostPreflightError(
            "Agent host role membership or role attributes are unsafe",
            reason_code="role_membership",
        )
    if any(value is not True for value in routine_values):
        raise AgentHostPreflightError(
            "Agent host is missing a required routine privilege",
            reason_code="routine_acl",
        )
    if any(value is not False for value in table_values):
        raise AgentHostPreflightError(
            "Agent host has a forbidden direct table privilege",
            reason_code="direct_table_privilege",
        )


__all__ = ["AgentHostPreflightError", "verify_agent_host_database_access"]
