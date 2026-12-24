"""One-shot, Staging-only GitHub Actions batch runner.

This runner executes at most one read-only repository task, one independent
verification batch, and one evidence-only recollection batch per dispatch.
It is not a persistent host. It fails closed unless both dedicated DB
connections prove the exact Neon Staging branch at runtime.

Failure output intentionally contains only a fixed stage identifier. Driver,
provider, and repository exceptions may contain credentials or customer data.
"""
from __future__ import annotations

import json
import os
from uuid import UUID

_EXPECTED_STAGING_BRANCH_ID = "br-wandering-bonus-b32u1xg2"
_WORKER_ID = UUID("4d3a3f54-6f43-4f86-9c91-6d4a9f7e20b1")
_COLLECTOR_ID = "jas-si-staging-github-actions-verifier-v1"
_PREFLIGHT_STAGES = frozenset({
    "worker_database_acl_preflight",
    "verifier_database_acl_preflight",
})
_SAFE_PREFLIGHT_REASON_CODES = frozenset({
    "preflight_failed",
    "dsn_missing",
    "identity_config_invalid",
    "routine_allowlist_invalid",
    "connection_error",
    "role_switch_error",
    "query_error",
    "malformed_result",
    "identity_mismatch",
    "role_membership",
    "routine_acl",
    "direct_table_privilege",
})


class _BatchStageError(RuntimeError):
    """Safe, fixed stage identifier; never carries the underlying exception."""

    def __init__(self, stage: str):
        self.stage = stage
        super().__init__(stage)


def _run_stage(stage: str, operation):
    """Run one operation and retain only allowlisted preflight reason codes."""
    try:
        return operation()
    except _BatchStageError:
        raise
    except Exception as exc:
        reason_code = getattr(exc, "reason_code", None)
        if (
            stage in _PREFLIGHT_STAGES
            and isinstance(reason_code, str)
            and reason_code in _SAFE_PREFLIGHT_REASON_CODES
        ):
            raise _BatchStageError(f"{stage}_{reason_code}") from None
        raise _BatchStageError(stage) from None


class _PublicRepositoryOnlyProvider:
    """No private installation credentials are available to this runner."""

    def resolve(self, *, tenant_id, repository):
        return None


def _connection_failure_stage(exc: Exception, prefix: str) -> str:
    """Map connection failures to fixed, non-sensitive diagnostic identifiers."""
    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate in {"28P01", "28000"}:
        return f"{prefix}_authentication"
    if sqlstate and sqlstate.startswith("08"):
        return f"{prefix}_network"

    # Inspect locally only. Never include driver text in logs or exceptions.
    detail = str(exc).lower()
    if any(term in detail for term in ("ssl", "tls", "certificate", "root certificate")):
        return f"{prefix}_tls"
    if any(term in detail for term in (
        "could not translate host", "name or service not known",
        "temporary failure in name resolution", "nodename nor servname",
    )):
        return f"{prefix}_dns"
    if any(term in detail for term in ("timeout", "timed out", "operation timed out")):
        return f"{prefix}_timeout"
    if any(term in detail for term in ("connection refused", "network is unreachable", "no route to host")):
        return f"{prefix}_network"
    return f"{prefix}_connect_failed"


def verify_neon_staging_dsn(dsn: str, *, stage_prefix: str = "staging_connection") -> None:
    """Prove the connected Neon branch and require verified TLS before work."""
    if not isinstance(dsn, str) or not dsn.strip():
        raise _BatchStageError(f"{stage_prefix}_dsn_missing")

    import psycopg
    from psycopg.conninfo import conninfo_to_dict

    try:
        options = conninfo_to_dict(dsn)
    except Exception:
        raise _BatchStageError(f"{stage_prefix}_dsn_invalid") from None
    if options.get("sslmode") != "verify-full":
        raise _BatchStageError(f"{stage_prefix}_tls_policy")

    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_catalog.current_setting('neon.branch_id', true)")
                row = cursor.fetchone()
    except Exception as exc:
        raise _BatchStageError(_connection_failure_stage(exc, stage_prefix)) from None

    if not row or row[0] != _EXPECTED_STAGING_BRANCH_ID:
        raise _BatchStageError(f"{stage_prefix}_branch_mismatch")


def _validate_evidence_recollection_outcome(outcome) -> None:
    """Require a bounded, fully resolved evidence-only pass for the target task."""
    counts = (
        outcome.scanned,
        outcome.finalized,
        outcome.inconclusive,
        outcome.lost_claim,
    )
    if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in counts):
        raise _BatchStageError("evidence_target_task_scope_invalid")
    scanned, finalized, inconclusive, lost_claim = counts
    if scanned > 1 or finalized > 1 or finalized > scanned:
        raise _BatchStageError("evidence_target_task_scope_invalid")
    if inconclusive != 0 or lost_claim != 0:
        raise _BatchStageError("evidence_target_task_not_fully_recollected")


def run_batch() -> dict[str, object]:
    """Run one exact Staging task through Worker, Verifier and evidence stages."""
    if os.environ.get("JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED", "false").strip().lower() != "false":
        raise _BatchStageError("broker_guard")

    # Signing keys and Broker credentials must never enter this runner.
    forbidden_secrets = (
        "JAS_SI_GITHUB_APP_PRIVATE_KEY_B64",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_B64",
        "JAS_SI_CAPABILITY_TLS_SERVER_KEY",
        "JAS_SI_CAPABILITY_TLS_CLIENT_CA",
    )
    if any(os.environ.get(name, "").strip() for name in forbidden_secrets):
        raise _BatchStageError("forbidden_credentials_guard")

    task_id_raw = os.environ.get("JAS_SI_STAGING_TASK_ID", "").strip()
    try:
        task_id = UUID(task_id_raw)
    except (ValueError, TypeError):
        raise _BatchStageError("target_task_id_missing_or_invalid") from None

    worker_dsn = os.environ.get("JAS_SI_AGENT_WORKER_DSN", "").strip()
    verifier_dsn = os.environ.get("JAS_SI_AGENT_VERIFIER_DSN", "").strip()

    # Both connections must prove the exact same Staging branch before either
    # process is allowed to claim or mutate a task lifecycle record.
    _run_stage("worker_staging_connection", lambda: verify_neon_staging_dsn(worker_dsn, stage_prefix="worker_staging_connection"))
    _run_stage("verifier_staging_connection", lambda: verify_neon_staging_dsn(verifier_dsn, stage_prefix="verifier_staging_connection"))

    def import_runtime():
        from jas_si_agent.agent_task_host_preflight import verify_agent_host_database_access
        from jas_si_agent.agent_task_worker_runtime import build_github_repository_worker
        from jas_si_agent.agent_task_verifier import build_github_repository_verifier
        from jas_si_agent.agent_task_evidence_recollection import build_github_evidence_recollector
        return (
            verify_agent_host_database_access,
            build_github_repository_worker,
            build_github_repository_verifier,
            build_github_evidence_recollector,
        )

    (
        verify_agent_host_database_access,
        build_github_repository_worker,
        build_github_repository_verifier,
        build_github_evidence_recollector,
    ) = _run_stage("runtime_imports", import_runtime)

    _run_stage(
        "worker_database_acl_preflight",
        lambda: verify_agent_host_database_access(
            worker_dsn,
            capability_role="jas_si_agent_worker",
            expected_login="jas_si_agent_worker_login",
            required_functions=(
                "public.jas_si_agent_task_claim(uuid,integer)",
                "public.jas_si_agent_task_claim_targeted(uuid,uuid,integer)",
                "public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)",
                "public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)",
                "public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)",
                "public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)",
            ),
        ),
    )
    _run_stage(
        "verifier_database_acl_preflight",
        lambda: verify_agent_host_database_access(
            verifier_dsn,
            capability_role="jas_si_agent_verifier",
            expected_login="jas_si_agent_verifier_login",
            required_functions=(
                "public.jas_si_agent_task_verification_claim(integer,integer)",
                "public.jas_si_agent_task_verification_claim_targeted(uuid,integer)",
                "public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)",
                "public.jas_si_agent_task_verification_release(uuid,uuid,uuid)",
                "public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
                "public.jas_si_agent_evidence_request_claim(integer,integer)",
                "public.jas_si_agent_evidence_request_claim_targeted(uuid,integer)",
                "public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)",
                "public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
            ),
        ),
    )

    provider = _PublicRepositoryOnlyProvider()
    worker = _run_stage(
        "worker_build",
        lambda: build_github_repository_worker(
            worker_dsn=worker_dsn,
            worker_id=_WORKER_ID,
            credential_provider=provider,
        ),
    )
    worker_outcome = _run_stage(
        "worker_run_once", lambda: worker.run_once(task_id=task_id),
    )
    if worker_outcome.task_id != str(task_id) or worker_outcome.state != "awaiting_verification":
        raise _BatchStageError("worker_target_task_not_awaiting_verification")

    verifier = _run_stage(
        "verifier_build",
        lambda: build_github_repository_verifier(
            verifier_dsn=verifier_dsn,
            credential_provider=provider,
            collector_id=_COLLECTOR_ID,
            batch_size=1,
        ),
    )
    verifier_outcome = _run_stage(
        "verifier_run_once", lambda: verifier.run_once(task_id=task_id),
    )
    if (
        verifier_outcome.scanned != 1
        or verifier_outcome.finalized != 1
        or verifier_outcome.inconclusive != 0
        or verifier_outcome.lost_finalization_race != 0
    ):
        raise _BatchStageError("verifier_target_task_not_independently_finalized")

    # Evidence recollection is a separate verifier-only pass. It re-reads the
    # immutable task scope and never invokes the Worker or replays an action.
    evidence_recollector = _run_stage(
        "evidence_recollector_build",
        lambda: build_github_evidence_recollector(
            verifier_dsn=verifier_dsn,
            credential_provider=provider,
            collector_id=_COLLECTOR_ID,
            batch_size=1,
        ),
    )
    evidence_recollection_outcome = _run_stage(
        "evidence_recollection_run_once",
        lambda: evidence_recollector.run_once(task_id=task_id),
    )
    _validate_evidence_recollection_outcome(evidence_recollection_outcome)

    # Only non-sensitive, bounded outcome metadata is written to Actions logs.
    return {
        "environment": "staging",
        "branch_id": _EXPECTED_STAGING_BRANCH_ID,
        "task_id": str(task_id),
        "worker_state": worker_outcome.state,
        "verifier_scanned": verifier_outcome.scanned,
        "verifier_finalized": verifier_outcome.finalized,
        "verifier_inconclusive": verifier_outcome.inconclusive,
        "verifier_lost_finalization_race": verifier_outcome.lost_finalization_race,
        "evidence_recollection_scanned": evidence_recollection_outcome.scanned,
        "evidence_recollection_finalized": evidence_recollection_outcome.finalized,
        "evidence_recollection_inconclusive": evidence_recollection_outcome.inconclusive,
        "evidence_recollection_lost_claim": evidence_recollection_outcome.lost_claim,
    }


def main() -> None:
    try:
        result = run_batch()
    except _BatchStageError as exc:
        raise SystemExit(
            f"JAS-SI Staging batch failed at stage={exc.stage}; sensitive details suppressed"
        ) from None
    except Exception:
        raise SystemExit(
            "JAS-SI Staging batch failed at stage=runner_unclassified; sensitive details suppressed"
        ) from None
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
