"""Tenant-scoped durable task persistence for the JAS-SI Agent Core.

This store persists accepted work and exposes retrieval/cancellation. It does
not claim to execute tasks, run tools, or verify outcomes.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping


logger = logging.getLogger(__name__)


class AgentTaskStoreError(RuntimeError):
    """Durable task persistence or authorization failed."""


class AgentTaskIdempotencyConflict(AgentTaskStoreError):
    """An idempotency key was reused for a different request."""

class AgentTaskReviewConflict(AgentTaskStoreError):
    """A human review decision conflicts with the current task state."""

class AgentTaskAuditIntegrityError(AgentTaskStoreError):
    """An append-only audit integrity guard rejected a mutation."""


class AgentTaskNotFound(AgentTaskStoreError):
    """A task is absent or not visible to the authenticated tenant."""




@dataclass(frozen=True)
class AgentTask:
    task_id: uuid.UUID
    task_type: str
    status: str
    input_payload: dict[str, Any]
    result_payload: dict[str, Any] | None
    error_code: str | None
    attempt_count: int
    max_attempts: int
    created_at: datetime
    updated_at: datetime
    completed_at: datetime | None


@dataclass(frozen=True)
class AgentTaskSubmission:
    task: AgentTask
    created: bool
    usage_event: dict[str, Any] | None = None


class PostgresAgentTaskStore:
    """Use API-key-derived tenant identity inside database-owned routines."""

    def __init__(self, dsn: str, *, one_time_gate: bool = False) -> None:
        if not isinstance(dsn, str) or not dsn.strip():
            raise ValueError("PostgreSQL DSN is required")
        self._dsn = dsn.strip()
        self._one_time_gate = one_time_gate is True

    def verify_schema(self) -> bool:
        """Fail closed unless the runtime can call the configured task routines."""
        import psycopg

        with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     session_user = 'jas_si_runtime',
                     pg_catalog.to_regclass('public.jas_si_agent_tasks') IS NOT NULL,
                     pg_catalog.to_regprocedure('public.jas_si_agent_task_create(uuid,uuid,bytea,text,bytea,text,jsonb,integer)') IS NOT NULL,
                     pg_catalog.to_regprocedure('public.jas_si_agent_task_get(uuid,bytea,uuid)') IS NOT NULL,
                     pg_catalog.to_regprocedure('public.jas_si_agent_task_cancel(uuid,bytea,uuid)') IS NOT NULL,
                     (%s OR pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_create(uuid,uuid,bytea,text,bytea,text,jsonb,integer)',
                       'EXECUTE'
                     )),
                     pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_get(uuid,bytea,uuid)',
                       'EXECUTE'
                     ),
                     pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_cancel(uuid,bytea,uuid)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_tasks','SELECT'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_tasks','INSERT'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_tasks','UPDATE'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_tasks','DELETE'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_tasks','TRUNCATE'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_tasks','SELECT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_tasks','INSERT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_tasks','UPDATE'
                     )
                 """,
                (self._one_time_gate,),
            )
            row = cursor.fetchone()
            if self._one_time_gate:
                cursor.execute(
                    """SELECT
                         pg_catalog.to_regprocedure(
                           'public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)'
                         ) IS NOT NULL,
                         pg_catalog.has_function_privilege(
                           session_user,
                           'public.jas_si_agent_task_create_with_one_time_gate(uuid,uuid,bytea,text,bytea,text,jsonb,integer)',
                           'EXECUTE'
                         ),
                         NOT pg_catalog.has_function_privilege(
                           session_user,
                           'public.jas_si_agent_task_create(uuid,uuid,bytea,text,bytea,text,jsonb,integer)',
                           'EXECUTE'
                         ),
                          NOT pg_catalog.has_function_privilege(
                           session_user,
                           'public.jas_si_agent_one_time_gate_open(uuid,text,text,integer)',
                           'EXECUTE'
                         ),
                         NOT pg_catalog.has_function_privilege(
                           session_user,
                           'public.jas_si_agent_one_time_gate_close()',
                           'EXECUTE'
                         ),
                         NOT pg_catalog.has_table_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','SELECT'
                         ),
                         NOT pg_catalog.has_table_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','INSERT'
                         ),
                         NOT pg_catalog.has_table_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','UPDATE'
                         ),
                         NOT pg_catalog.has_table_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','DELETE'
                         ),
                         NOT pg_catalog.has_table_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','TRUNCATE'
                         ),
                         NOT pg_catalog.has_any_column_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','SELECT'
                         ),
                         NOT pg_catalog.has_any_column_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','INSERT'
                         ),
                         NOT pg_catalog.has_any_column_privilege(
                           session_user,'public.jas_si_agent_one_time_gate','UPDATE'
                         )
                    """
                )
                gate_row = cursor.fetchone()
                return bool(
                    row and all(value is True for value in row)
                    and gate_row and all(value is True for value in gate_row)
                )
        return bool(row and all(value is True for value in row))

    @staticmethod
    def _validate_request(
        *,
        idempotency_key: str,
        task_type: str,
        input_payload: Mapping[str, Any],
        max_attempts: int,
    ) -> tuple[dict[str, Any], bytes]:
        if (
            not isinstance(idempotency_key, str)
            or re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", idempotency_key) is None
        ):
            raise ValueError("Invalid idempotency key")
        if (
            not isinstance(task_type, str)
            or not task_type.strip()
            or len(task_type.strip()) > 64
        ):
            raise ValueError("Invalid task type")
        if not isinstance(input_payload, Mapping):
            raise ValueError("Task input must be a mapping")
        if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or not 1 <= max_attempts <= 10:
            raise ValueError("max_attempts must be between 1 and 10")

        try:
            normalized = json.loads(
                json.dumps(dict(input_payload), ensure_ascii=False, allow_nan=False)
            )
            encoded = json.dumps(
                normalized, ensure_ascii=False, sort_keys=True,
                separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError("Task input must be finite JSON data") from exc
        if not isinstance(normalized, dict) or len(encoded) > 65536:
            raise ValueError("Task input must be a JSON object no larger than 64 KiB")
        return normalized, hashlib.sha256(encoded).digest()

    @staticmethod
    def _to_task(row: tuple[Any, ...]) -> AgentTask:
        return AgentTask(
            task_id=row[0], task_type=row[1], status=row[2],
            input_payload=row[3], result_payload=row[4], error_code=row[5],
            attempt_count=row[6], max_attempts=row[7], created_at=row[8],
            updated_at=row[9], completed_at=row[10],
        )

    def create(
        self,
        *,
        api_key_id: uuid.UUID,
        candidate_digest: bytes,
        idempotency_key: str,
        task_type: str,
        input_payload: Mapping[str, Any],
        max_attempts: int = 3,
        usage_meter=None,
        usage_request_id: str | None = None,
        usage_request_fingerprint: str | None = None,
        usage_monthly_limit: int = 100,
    ) -> AgentTaskSubmission:
        if not isinstance(api_key_id, uuid.UUID):
            raise ValueError("api_key_id must be a UUID")
        if not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
            raise ValueError("candidate_digest must be 32 bytes")
        payload, _ = self._validate_request(
            idempotency_key=idempotency_key, task_type=task_type,
            input_payload=input_payload, max_attempts=max_attempts,
        )
        request_material = json.dumps(
            {"task_type": task_type.strip(), "input_payload": payload,
             "max_attempts": max_attempts},
            ensure_ascii=False, sort_keys=True, separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
        request_hash = hashlib.sha256(request_material).digest()
        task_id = uuid.uuid4()
        try:
            import psycopg
            from psycopg.types.json import Jsonb

            usage_event = None
            with psycopg.connect(self._dsn) as connection:
                if usage_meter is not None:
                    if not usage_request_id or not usage_request_fingerprint:
                        raise ValueError("Atomic task metering requires request identity")
                    usage_event = usage_meter.record_authenticated(
                        api_key_id=str(api_key_id),
                        candidate_digest=candidate_digest,
                        required_scope="agent:tasks:write",
                        request_id=usage_request_id,
                        idempotency_key=idempotency_key,
                        operation="agent.task.submit",
                        request_fingerprint=usage_request_fingerprint,
                        monthly_limit=usage_monthly_limit,
                        connection=connection,
                    )
                with connection.cursor() as cursor:
                    create_routine = (
                    "jas_si_agent_task_create_with_one_time_gate"
                    if self._one_time_gate else "jas_si_agent_task_create"
                )
                    cursor.execute(
                    f"""SELECT task_id,status,created,task_type,input_payload,
                               result_payload,error_code,attempt_count,max_attempts,
                               created_at,updated_at,completed_at
                        FROM public.{create_routine}(
                          %s,%s,%s,%s,%s,%s,%s,%s)""",
                    (task_id, api_key_id, candidate_digest, idempotency_key,
                     request_hash, task_type.strip(), Jsonb(payload), max_attempts),
                    )
                    row = cursor.fetchone()
                    if row is None:
                        raise AgentTaskStoreError("Task creation returned no durable record")
                    task = AgentTask(
                        task_id=row[0], status=row[1], task_type=row[3],
                        input_payload=row[4], result_payload=row[5], error_code=row[6],
                        attempt_count=row[7], max_attempts=row[8], created_at=row[9],
                        updated_at=row[10], completed_at=row[11],
                    )
            return AgentTaskSubmission(task, bool(row[2]), usage_event)
        except AgentTaskStoreError:
            raise
        except Exception as exc:
            if usage_meter is not None:
                from jas_si_agent.usage_meter import UsageMeterError, UsageQuotaExceeded
                if isinstance(exc, (UsageMeterError, UsageQuotaExceeded, ValueError)):
                    raise
            # Emit only non-sensitive failure metadata; never log DSNs, API-key
            # material, request payloads, or database exception messages.
            # Classify only fixed, database-owned messages. Never emit the
            # database message itself or any caller-controlled value.
            primary_message = getattr(getattr(exc, "diag", None), "message_primary", None)
            persistence_phase = {
                "Task input is outside the one-time Staging gate allowlist":
                    "one_time_gate_allowlist",
                "Agent task API key is not authorized":
                    "database_api_key_authorization",
            }.get(primary_message, "database_operation")
            logger.error(
                "agent task persistence failed (exception_type=%s, sqlstate=%s, phase=%s)",
                type(exc).__name__,
                getattr(exc, "sqlstate", None) or "unavailable",
                persistence_phase,
            )
            if (
                getattr(exc, "sqlstate", None) == "22023"
                and primary_message != "Task input is outside the one-time Staging gate allowlist"
            ):
                raise AgentTaskIdempotencyConflict(
                    "Idempotency key conflicts with a different request"
                ) from exc
            raise AgentTaskStoreError("Unable to persist agent task") from exc

    def get(
        self, *, api_key_id: uuid.UUID, candidate_digest: bytes,
        task_id: uuid.UUID,
    ) -> AgentTask | None:
        if not isinstance(api_key_id, uuid.UUID) or not isinstance(task_id, uuid.UUID):
            raise ValueError("API key and task identifiers must be UUIDs")
        if not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
            raise ValueError("candidate_digest must be 32 bytes")
        try:
            import psycopg
            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT task_id,task_type,status,input_payload,result_payload,
                              error_code,attempt_count,max_attempts,created_at,
                              updated_at,completed_at
                       FROM public.jas_si_agent_task_get(%s,%s,%s)""",
                    (api_key_id, candidate_digest, task_id),
                )
                row = cursor.fetchone()
            return self._to_task(row) if row else None
        except Exception as exc:
            raise AgentTaskStoreError("Unable to retrieve agent task") from exc

    def get_review_metadata(
        self, *, api_key_id: uuid.UUID, candidate_digest: bytes,
        task_id: uuid.UUID,
    ) -> dict[str, Any]:
        """Return only tenant-authorized, sanitized verifier review metadata."""
        if not isinstance(api_key_id, uuid.UUID) or not isinstance(task_id, uuid.UUID):
            raise ValueError("API key and task identifiers must be UUIDs")
        if not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
            raise ValueError("candidate_digest must be 32 bytes")
        try:
            import psycopg

            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT review_required,verification_status,verification_reason_code
                       FROM public.jas_si_agent_task_review_metadata(%s,%s,%s)""",
                    (api_key_id, candidate_digest, task_id),
                )
                row = cursor.fetchone()
            if row is None:
                raise AgentTaskStoreError("Task review metadata is unavailable")
            return {
                "review_required": bool(row[0]),
                "verification_status": row[1],
                "verification_reason_code": row[2],
            }
        except (ValueError, AgentTaskStoreError):
            raise
        except Exception as exc:
            raise AgentTaskStoreError("Unable to retrieve task review metadata") from exc

    def cancel(
        self, *, api_key_id: uuid.UUID, candidate_digest: bytes,
        task_id: uuid.UUID,
    ) -> bool:
        if not isinstance(api_key_id, uuid.UUID) or not isinstance(task_id, uuid.UUID):
            raise ValueError("API key and task identifiers must be UUIDs")
        if not isinstance(candidate_digest, bytes) or len(candidate_digest) != 32:
            raise ValueError("candidate_digest must be 32 bytes")
        try:
            import psycopg
            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    "SELECT public.jas_si_agent_task_cancel(%s,%s,%s)",
                    (api_key_id, candidate_digest, task_id),
                )
                return bool(cursor.fetchone()[0])
        except Exception as exc:
            raise AgentTaskStoreError("Unable to cancel agent task") from exc

    def verify_review_schema(self) -> bool:
        """Verify the exact login identity and isolated human-review DB boundary."""
        import psycopg

        with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
            cursor.execute(
                """SELECT
                     session_user = 'jas_si_runtime',
                     pg_catalog.to_regclass('public.jas_si_agent_task_review_events') IS NOT NULL,
                     pg_catalog.to_regprocedure(
                       'public.jas_si_agent_task_human_review_decide(uuid,uuid,uuid,text,text,text)'
                     ) IS NOT NULL,
                     pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_human_review_decide(uuid,uuid,uuid,text,text,text)',
                       'EXECUTE'
                     ),
                     pg_catalog.to_regprocedure(
                       'public.jas_si_agent_task_human_review_queue(uuid,integer)'
                     ) IS NOT NULL,
                     pg_catalog.to_regprocedure(
                       'public.jas_si_agent_task_human_review_history(uuid,uuid,integer)'
                     ) IS NOT NULL,
                     pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_human_review_queue(uuid,integer)',
                       'EXECUTE'
                     ),
                     pg_catalog.has_function_privilege(
                       session_user,
                       'public.jas_si_agent_task_human_review_history(uuid,uuid,integer)',
                       'EXECUTE'
                     ),
                     (
                       SELECT count(*) = 3 AND pg_catalog.bool_and(
                         r.rolname='jas_si_agent_task_owner'
                         AND p.prosecdef
                         AND 'search_path=pg_catalog'=ANY(
                           COALESCE(p.proconfig,ARRAY[]::text[])
                         )
                         AND NOT EXISTS (
                           SELECT 1 FROM pg_catalog.aclexplode(
                             COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))
                           ) acl
                           WHERE acl.grantee=0 AND acl.privilege_type='EXECUTE'
                         )
                       )
                         FROM (VALUES
                           ('public.jas_si_agent_task_human_review_decide(uuid,uuid,uuid,text,text,text)'),
                           ('public.jas_si_agent_task_human_review_queue(uuid,integer)'),
                           ('public.jas_si_agent_task_human_review_history(uuid,uuid,integer)')
                         ) expected(signature)
                         JOIN pg_catalog.pg_proc p
                           ON p.oid=pg_catalog.to_regprocedure(expected.signature)
                         JOIN pg_catalog.pg_roles r ON r.oid=p.proowner
                     ),
                     EXISTS (
                       SELECT 1 FROM pg_catalog.pg_class c
                       WHERE c.oid='public.jas_si_agent_task_review_events'::regclass
                         AND c.relrowsecurity AND c.relforcerowsecurity
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_task_review_events','SELECT'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_task_review_events','INSERT'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_task_review_events','UPDATE'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_task_review_events','DELETE'
                     ),
                     NOT pg_catalog.has_table_privilege(
                       session_user,'public.jas_si_agent_task_review_events','TRUNCATE'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_task_review_events','SELECT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_task_review_events','INSERT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_task_review_events','UPDATE'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       session_user,'public.jas_si_agent_task_review_events','REFERENCES'
                     ),
                     pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','UPDATE'
                     ) OR pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','DELETE'
                     ) OR pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','TRUNCATE'
                     ) OR pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','REFERENCES'
                     ) OR pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','TRIGGER'
                     ) OR NOT pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','SELECT'
                     ) OR NOT pg_catalog.has_table_privilege(
                       'jas_si_agent_task_owner','public.jas_si_agent_task_review_events','INSERT'
                     ),
                     NOT EXISTS (
                       SELECT 1
                         FROM (VALUES
                           ('jas_si_runtime'),('jas_si_provisioner'),
                           ('jas_si_agent_worker'),('jas_si_agent_verifier')
                         ) principals(role_name)
                         CROSS JOIN (VALUES
                           ('SELECT'),('INSERT'),('UPDATE'),('DELETE'),
                           ('TRUNCATE'),('REFERENCES'),('TRIGGER')
                         ) privileges(privilege_name)
                        WHERE pg_catalog.has_table_privilege(
                          principals.role_name,
                          'public.jas_si_agent_task_review_events',
                          privileges.privilege_name
                        )
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_worker','public.jas_si_agent_task_review_events','SELECT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_worker','public.jas_si_agent_task_review_events','INSERT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_worker','public.jas_si_agent_task_review_events','UPDATE'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_verifier','public.jas_si_agent_task_review_events','SELECT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_verifier','public.jas_si_agent_task_review_events','INSERT'
                     ),
                     NOT pg_catalog.has_any_column_privilege(
                       'jas_si_agent_verifier','public.jas_si_agent_task_review_events','UPDATE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_worker',
                       'public.jas_si_agent_task_human_review_decide(uuid,uuid,uuid,text,text,text)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_verifier',
                       'public.jas_si_agent_task_human_review_decide(uuid,uuid,uuid,text,text,text)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_worker',
                       'public.jas_si_agent_task_human_review_queue(uuid,integer)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_worker',
                       'public.jas_si_agent_task_human_review_history(uuid,uuid,integer)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_verifier',
                       'public.jas_si_agent_task_human_review_queue(uuid,integer)',
                       'EXECUTE'
                     ),
                     NOT pg_catalog.has_function_privilege(
                       'jas_si_agent_verifier',
                       'public.jas_si_agent_task_human_review_history(uuid,uuid,integer)',
                       'EXECUTE'
                     ),
                     (
                       SELECT count(*) = 1 AND pg_catalog.bool_and(
                         a.attname='decision_event_id'
                         AND acl.privilege_type='REFERENCES'
                         AND NOT acl.is_grantable
                       )
                         FROM pg_catalog.pg_attribute a
                         CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
                        WHERE a.attrelid='public.jas_si_agent_task_review_events'::regclass
                          AND a.attnum>0 AND NOT a.attisdropped
                          AND acl.grantee=(
                            SELECT oid FROM pg_catalog.pg_roles
                             WHERE rolname='jas_si_agent_task_owner'
                          )
                     )
                     AND NOT EXISTS (
                       SELECT 1
                         FROM pg_catalog.pg_attribute a
                         CROSS JOIN LATERAL pg_catalog.aclexplode(a.attacl) acl
                        WHERE a.attrelid='public.jas_si_agent_task_review_events'::regclass
                          AND a.attnum>0 AND NOT a.attisdropped
                          AND acl.grantee=0
                     ),
                     EXISTS (
                       SELECT 1 FROM pg_catalog.pg_trigger t
                        WHERE t.tgrelid='public.jas_si_agent_task_review_events'::regclass
                          AND t.tgname='jas_si_agent_task_review_events_immutable'
                          AND t.tgenabled='A' AND t.tgtype=27
                     ),
                     EXISTS (
                       SELECT 1 FROM pg_catalog.pg_trigger t
                        WHERE t.tgrelid='public.jas_si_agent_task_review_events'::regclass
                          AND t.tgname='jas_si_agent_task_review_events_no_truncate'
                          AND t.tgenabled='A' AND t.tgtype=34
                     )
                """
            )
            row = cursor.fetchone()
        return bool(row and all(value is True for value in row))

    def record_human_review_decision(
        self, *, task_id: uuid.UUID, tenant_id: uuid.UUID,
        reviewer_account_id: uuid.UUID, decision: str, reason_code: str,
        idempotency_key: str,
    ) -> dict[str, Any]:
        """Record an authenticated tenant-owner decision through one DB routine."""
        if not all(isinstance(value, uuid.UUID) for value in (
            task_id, tenant_id, reviewer_account_id
        )):
            raise ValueError("Task, tenant, and reviewer identifiers must be UUIDs")
        if decision not in {"request_more_evidence", "close_unverified"}:
            raise ValueError("Unsupported human review decision")
        if not isinstance(reason_code, str) or re.fullmatch(
            r"[A-Z0-9_]{1,64}", reason_code
        ) is None:
            raise ValueError("Invalid human review reason code")
        if not isinstance(idempotency_key, str) or re.fullmatch(
            r"[A-Za-z0-9._:-]{1,128}", idempotency_key
        ) is None:
            raise ValueError("Invalid review idempotency key")
        try:
            import psycopg
            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT decision_event_id,task_status,created,decided_at
                       FROM public.jas_si_agent_task_human_review_decide(
                         %s,%s,%s,%s,%s,%s)""",
                    (task_id,tenant_id,reviewer_account_id,decision,reason_code,idempotency_key),
                )
                row = cursor.fetchone()
            if row is None:
                raise AgentTaskNotFound("Task is not available for this tenant")
            return {
                "decision_event_id": str(row[0]),
                "task_status": row[1],
                "created": bool(row[2]),
                "decided_at": row[3].isoformat(),
            }
        except (ValueError, AgentTaskStoreError):
            raise
        except Exception as exc:
            sqlstate = getattr(exc, "sqlstate", None)
            if sqlstate in {"J0001", "40001"}:
                raise AgentTaskReviewConflict(
                    "Task review decision conflicts with the current task state"
                ) from exc
            if sqlstate == "22023":
                raise ValueError("Invalid human review decision input") from exc
            if sqlstate == "55000":
                raise AgentTaskAuditIntegrityError(
                    "Human review append-only audit integrity guard rejected a mutation"
                ) from exc
            raise AgentTaskStoreError("Unable to record human review decision") from exc

    def list_human_review_queue(
        self, *, tenant_id: uuid.UUID, limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List sanitized human-review tasks for one authenticated tenant."""
        if not isinstance(tenant_id, uuid.UUID):
            raise ValueError("tenant_id must be a UUID")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("review queue limit must be between 1 and 100")
        try:
            import psycopg
            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT task_id,task_type,task_status,verification_status,
                              verification_reason_code,verifier_attempt_count,
                              created_at,updated_at
                         FROM public.jas_si_agent_task_human_review_queue(%s,%s)""",
                    (tenant_id,limit),
                )
                rows = cursor.fetchall()
            return [
                {
                    "task_id": str(row[0]),
                    "task_type": row[1],
                    "status": row[2],
                    "verification_status": row[3],
                    "verification_reason_code": row[4],
                    "verifier_attempt_count": row[5],
                    "created_at": row[6].isoformat(),
                    "updated_at": row[7].isoformat(),
                }
                for row in rows
            ]
        except (ValueError, AgentTaskStoreError):
            raise
        except Exception as exc:
            raise AgentTaskStoreError("Unable to retrieve human review queue") from exc

    def get_human_review_history(
        self, *, tenant_id: uuid.UUID, task_id: uuid.UUID, limit: int = 50,
    ) -> dict[str, Any] | None:
        """Return tenant-scoped review history without exposing the audit table."""
        if not isinstance(tenant_id, uuid.UUID) or not isinstance(task_id, uuid.UUID):
            raise ValueError("tenant_id and task_id must be UUIDs")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
            raise ValueError("review history limit must be between 1 and 100")
        try:
            import psycopg
            with psycopg.connect(self._dsn) as connection, connection.cursor() as cursor:
                cursor.execute(
                    """SELECT task_exists,decision_event_id,decision,reason_code,
                              previous_status,resulting_status,decided_at
                         FROM public.jas_si_agent_task_human_review_history(%s,%s,%s)""",
                    (tenant_id,task_id,limit),
                )
                rows = cursor.fetchall()
            if not rows or not rows[0][0]:
                return None
            return {
                "task_id": str(task_id),
                "items": [
                    {
                        "decision_event_id": str(row[1]),
                        "decision": row[2],
                        "reason_code": row[3],
                        "previous_status": row[4],
                        "resulting_status": row[5],
                        "decided_at": row[6].isoformat(),
                    }
                    for row in rows if row[1] is not None
                ],
            }
        except (ValueError, AgentTaskStoreError):
            raise
        except Exception as exc:
            raise AgentTaskStoreError("Unable to retrieve human review history") from exc

