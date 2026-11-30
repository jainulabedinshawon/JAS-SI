"""Least-privilege PostgreSQL adapter for authenticated GitHub webhook receipt.

The adapter verifies the authenticated database login, assumes only the
webhook capability role, and calls the SECURITY DEFINER receipt routine.
It never uses the general runtime role as its effective database identity.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping


_CAPABILITY_ROLE = "jas_si_github_webhook_login"
_FORBIDDEN_LOGIN_ROLES = {
    "postgres",
    "neondb_owner",
    "jas_si_runtime",
    "jas_si_provisioner",
    "jas_si_agent_task_owner",
    "jas_si_agent_worker_login",
    "jas_si_agent_verifier_login",
}


class GitHubWebhookInboxError(RuntimeError):
    """An authenticated delivery could not be durably recorded."""


@dataclass(frozen=True)
class GitHubWebhookReceipt:
    delivery_id: str
    status: str
    attempt_count: int
    inserted: bool


class PostgresGitHubWebhookInbox:
    """Persist deliveries through the isolated database routine.

    The DSN must explicitly name a dedicated LOGIN principal. That principal
    must be permitted to assume the webhook capability role, or itself be
    that role in an already-provisioned environment. The role must have only
    the intended routine EXECUTE grants and no direct inbox-table privileges.
    """

    def __init__(self, database_dsn: str) -> None:
        if not isinstance(database_dsn, str) or not database_dsn.strip():
            raise ValueError("A dedicated webhook database DSN is required")
        try:
            from psycopg.conninfo import conninfo_to_dict

            options = conninfo_to_dict(database_dsn)
        except Exception:
            raise ValueError("Webhook database DSN is invalid") from None
        login = options.get("user")
        if (
            not isinstance(login, str)
            or not login.strip()
            or login.casefold() in _FORBIDDEN_LOGIN_ROLES
        ):
            raise ValueError("Webhook database DSN must name a dedicated login")
        self._database_dsn = database_dsn
        self._expected_session_user = login

    def receive(
        self,
        *,
        delivery_id: str,
        event_name: str,
        action: str,
        installation_id: int,
        raw_body_sha256: bytes,
        payload: Mapping[str, Any],
    ) -> GitHubWebhookReceipt:
        if not isinstance(payload, Mapping):
            raise ValueError("Webhook payload must be an object")
        try:
            import psycopg
            from psycopg.types.json import Jsonb

            with psycopg.connect(
                self._database_dsn,
                connect_timeout=5,
            ) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(
                        "SELECT session_user::text, current_user::text"
                    )
                    identity = cursor.fetchone()
                    if (
                        identity is None
                        or identity[0] != self._expected_session_user
                        or identity[1] != self._expected_session_user
                    ):
                        raise GitHubWebhookInboxError(
                            "Webhook database session identity did not match its DSN"
                        )

                    if identity[1] != _CAPABILITY_ROLE:
                        cursor.execute("SET ROLE jas_si_github_webhook_login")

                    cursor.execute(
                        """SELECT session_user::text,
                                  current_user::text,
                                  pg_catalog.pg_has_role(
                                      session_user,
                                      'jas_si_runtime',
                                      'MEMBER'
                                  )"""
                    )
                    effective = cursor.fetchone()
                    if (
                        effective is None
                        or effective[0] != self._expected_session_user
                        or effective[1] != _CAPABILITY_ROLE
                        or effective[2] is not True
                    ):
                        raise GitHubWebhookInboxError(
                            "Webhook database capability boundary is not satisfied"
                        )

                    cursor.execute(
                        """SELECT delivery_id,status,attempt_count,inserted
                             FROM public.jas_si_github_webhook_receive(
                               %s,%s,%s,%s,%s,%s
                             )""",
                        (
                            delivery_id,
                            event_name,
                            action,
                            installation_id,
                            raw_body_sha256,
                            Jsonb(dict(payload)),
                        ),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise GitHubWebhookInboxError(
                            "Webhook receipt routine returned no result"
                        )
                    return GitHubWebhookReceipt(
                        delivery_id=row[0],
                        status=row[1],
                        attempt_count=row[2],
                        inserted=row[3],
                    )
        except GitHubWebhookInboxError:
            raise
        except Exception:
            # Never propagate database details, credentials, or payload values.
            raise GitHubWebhookInboxError(
                "GitHub webhook receipt could not be persisted"
            ) from None
