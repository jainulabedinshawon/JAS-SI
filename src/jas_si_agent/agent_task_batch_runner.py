"""One-shot, Staging-only GitHub Actions batch runner.

This runner executes at most one read-only repository task and one independent
verification batch per manual workflow dispatch. It is not a persistent host.
It fails closed unless both dedicated DB connections prove the exact Neon
Staging branch at runtime.
"""
from __future__ import annotations

import json
import os
from uuid import UUID

_EXPECTED_STAGING_BRANCH_ID = "br-wandering-bonus-b32u1xg2"
_WORKER_ID = UUID("4d3a3f54-6f43-4f86-9c91-6d4a9f7e20b1")
_COLLECTOR_ID = "jas-si-staging-github-actions-verifier-v1"


class _PublicRepositoryOnlyProvider:
    """No private installation credentials are available to this runner."""

    def resolve(self, *, tenant_id, repository):
        return None


def verify_neon_staging_dsn(dsn: str) -> None:
    """Prove the connected Neon branch and require verified TLS before work."""
    if not isinstance(dsn, str) or not dsn.strip():
        raise RuntimeError("A dedicated Staging database DSN is required")

    import psycopg
    from psycopg.conninfo import conninfo_to_dict

    try:
        options = conninfo_to_dict(dsn)
    except Exception:
        raise RuntimeError("Staging database connection settings are invalid") from None
    if options.get("sslmode") != "verify-full":
        raise RuntimeError("Staging database connections must use sslmode=verify-full")

    try:
        with psycopg.connect(dsn, connect_timeout=5) as connection:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_catalog.current_setting('neon.branch_id', true)")
                row = cursor.fetchone()
    except Exception:
        raise RuntimeError("Staging branch identity preflight failed") from None

    if not row or row[0] != _EXPECTED_STAGING_BRANCH_ID:
        raise RuntimeError("Database endpoint is not the authorized Neon Staging branch")


def run_batch() -> dict[str, object]:
    """Run bounded Worker then Verifier passes after both DB identities pass."""
    if os.environ.get("JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED", "false").strip().lower() != "false":
        raise RuntimeError("This public-repository-only runner cannot enable the GitHub Broker")

    # Signing keys and Broker credentials must never enter this runner.
    forbidden_secrets = (
        "JAS_SI_GITHUB_APP_PRIVATE_KEY_B64",
        "GITHUB_APP_PRIVATE_KEY_PATH",
        "JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_B64",
        "JAS_SI_CAPABILITY_TLS_SERVER_KEY",
        "JAS_SI_CAPABILITY_TLS_CLIENT_CA",
    )
    if any(os.environ.get(name, "").strip() for name in forbidden_secrets):
        raise RuntimeError("Private GitHub App or Broker credentials are not permitted in this runner")

    worker_dsn = os.environ.get("JAS_SI_AGENT_WORKER_DSN", "").strip()
    verifier_dsn = os.environ.get("JAS_SI_AGENT_VERIFIER_DSN", "").strip()

    # Both connections must prove the exact same Staging branch before either
    # process is allowed to claim or mutate a task lifecycle record.
    verify_neon_staging_dsn(worker_dsn)
    verify_neon_staging_dsn(verifier_dsn)

    from jas_si_agent.agent_task_host_preflight import verify_agent_host_database_access
    from jas_si_agent.agent_task_worker_runtime import build_github_repository_worker
    from jas_si_agent.agent_task_verifier import build_github_repository_verifier

    verify_agent_host_database_access(
        worker_dsn,
        capability_role="jas_si_agent_worker",
        expected_login="jas_si_agent_worker_login",
        required_functions=(
            "public.jas_si_agent_task_claim(uuid,integer)",
            "public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)",
            "public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)",
            "public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)",
            "public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)",
        ),
    )
    verify_agent_host_database_access(
        verifier_dsn,
        capability_role="jas_si_agent_verifier",
        expected_login="jas_si_agent_verifier_login",
        required_functions=(
            "public.jas_si_agent_task_verification_claim(integer,integer)",
            "public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)",
            "public.jas_si_agent_task_verification_release(uuid,uuid,uuid)",
            "public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
        ),
    )

    provider = _PublicRepositoryOnlyProvider()
    worker = build_github_repository_worker(
        worker_dsn=worker_dsn,
        worker_id=_WORKER_ID,
        credential_provider=provider,
    )
    worker_outcome = worker.run_once()

    verifier = build_github_repository_verifier(
        verifier_dsn=verifier_dsn,
        credential_provider=provider,
        collector_id=_COLLECTOR_ID,
        batch_size=1,
    )
    verifier_outcome = verifier.run_once()

    # Only non-sensitive, bounded outcome metadata is written to Actions logs.
    return {
        "environment": "staging",
        "branch_id": _EXPECTED_STAGING_BRANCH_ID,
        "worker_state": worker_outcome.state,
        "verifier_scanned": verifier_outcome.scanned,
        "verifier_finalized": verifier_outcome.finalized,
        "verifier_inconclusive": verifier_outcome.inconclusive,
        "verifier_lost_finalization_race": verifier_outcome.lost_finalization_race,
    }


def main() -> None:
    try:
        result = run_batch()
    except Exception:
        # Driver and provider exception messages can contain DSNs or other
        # sensitive connection details. Do not print exception text or tracebacks.
        raise SystemExit("JAS-SI Staging batch failed; sensitive details suppressed") from None
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
