"""Unit tests for bounded and canonical task-store request validation."""

import sys
import unittest
import uuid
from types import ModuleType
from unittest.mock import patch

from jas_si_agent.agent_task_store import (
    AgentTaskAuditIntegrityError,
    AgentTaskIdempotencyConflict,
    AgentTaskReviewConflict,
    AgentTaskStoreError,
    PostgresAgentTaskStore,
)


class TestAgentTaskStoreValidation(unittest.TestCase):
    def setUp(self):
        self.store = PostgresAgentTaskStore("postgresql://test-only")

    def valid(self):
        return dict(
            idempotency_key="request-1",
            task_type="research",
            input_payload={"question": "evidence"},
            max_attempts=3,
        )

    def test_one_time_gate_schema_verification_allows_only_gated_create_routine(self):
        class FakeCursor:
            def __init__(self, rows):
                self.rows = iter(rows)
                self.calls = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.calls.append((query, params))

            def fetchone(self):
                return next(self.rows)

        cursor = FakeCursor([(True,) * 17, (True,) * 9])
        connection = type("Connection", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: False,
            "cursor": lambda self: cursor,
        })()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: connection
        store = PostgresAgentTaskStore("postgresql://test-only", one_time_gate=True)

        with patch.dict(sys.modules, {"psycopg": psycopg}):
            self.assertTrue(store.verify_schema())

        self.assertEqual(len(cursor.calls), 2)
        self.assertEqual(cursor.calls[0][1], (True,))
        self.assertIn("(%s OR pg_catalog.has_function_privilege", cursor.calls[0][0])
        self.assertIn(
            "NOT pg_catalog.has_function_privilege",
            cursor.calls[1][0],
        )
        self.assertIn(
            "public.jas_si_agent_task_create(uuid,uuid,bytea,text,bytea,text,jsonb,integer)",
            cursor.calls[1][0],
        )

    def test_one_time_gate_schema_verification_rejects_direct_create_grant(self):
        class FakeCursor:
            def __init__(self):
                self.rows = iter([(True,) * 17, (True, True, False, True, True, True, True, True, True)])
                self.calls = []

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.calls.append((query, params))

            def fetchone(self):
                return next(self.rows)

        cursor = FakeCursor()
        connection = type("Connection", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: False,
            "cursor": lambda self: cursor,
        })()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: connection
        store = PostgresAgentTaskStore("postgresql://test-only", one_time_gate=True)

        with patch.dict(sys.modules, {"psycopg": psycopg}):
            self.assertFalse(store.verify_schema())

    def test_rejects_empty_dsn(self):
        with self.assertRaises(ValueError):
            PostgresAgentTaskStore(" ")

    def test_normalizes_json_and_produces_digest(self):
        payload, digest = self.store._validate_request(**self.valid())
        self.assertEqual(payload, {"question": "evidence"})
        self.assertEqual(len(digest), 32)

    def test_idempotency_key_is_bounded_and_ascii_safe(self):
        for value in ("", "white space", "x" * 129, "💥"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.store._validate_request(**{**self.valid(), "idempotency_key": value})

    def test_task_type_and_attempts_are_bounded(self):
        for task_type in ("", " " * 2, "x" * 65):
            with self.subTest(task_type=task_type), self.assertRaises(ValueError):
                self.store._validate_request(**{**self.valid(), "task_type": task_type})
        for attempts in (0, 11, True, 1.5):
            with self.subTest(attempts=attempts), self.assertRaises(ValueError):
                self.store._validate_request(**{**self.valid(), "max_attempts": attempts})

    def test_rejects_non_mapping_and_non_finite_json(self):
        for payload in (None, [], {"value": float("nan")}, {"value": object()}):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                self.store._validate_request(**{**self.valid(), "input_payload": payload})


    def test_create_logs_only_exception_type_and_sqlstate(self):
        class FakeDatabaseError(Exception):
            sqlstate = "42501"

        class FakeCursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params):
                raise FakeDatabaseError("SECRET_DSN api-key request-payload")

        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return FakeCursor()

        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: FakeConnection()
        psycopg_types = ModuleType("psycopg.types")
        psycopg_json = ModuleType("psycopg.types.json")
        psycopg_json.Jsonb = lambda value: value

        modules = {
            "psycopg": psycopg,
            "psycopg.types": psycopg_types,
            "psycopg.types.json": psycopg_json,
        }
        with patch.dict(sys.modules, modules):
            with self.assertLogs("jas_si_agent.agent_task_store", level="ERROR") as captured:
                with self.assertRaises(AgentTaskStoreError):
                    self.store.create(
                        api_key_id=uuid.uuid4(),
                        candidate_digest=b"x" * 32,
                        **self.valid(),
                    )

        output = "\\n".join(captured.output)
        self.assertIn("exception_type=FakeDatabaseError", output)
        self.assertIn("sqlstate=42501", output)
        self.assertNotIn("SECRET_DSN", output)
        self.assertNotIn("api-key", output)
        self.assertNotIn("request-payload", output)

    def _psycopg_with_sqlstate(self, sqlstate):
        class FakeDatabaseError(Exception):
            def __init__(self):
                super().__init__("database rejected review")
                self.sqlstate = sqlstate

        class FakeCursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params):
                raise FakeDatabaseError()

        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return FakeCursor()

        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: FakeConnection()
        return psycopg

    def _record_review(self):
        return self.store.record_human_review_decision(
            task_id=uuid.uuid4(),
            tenant_id=uuid.uuid4(),
            reviewer_account_id=uuid.uuid4(),
            decision="close_unverified",
            reason_code="OWNER_CONFIRMED",
            idempotency_key="review-001",
        )

    def test_review_idempotency_and_serialization_conflicts_map_to_409_error(self):
        for sqlstate in ("J0001", "40001"):
            with self.subTest(sqlstate=sqlstate):
                psycopg = self._psycopg_with_sqlstate(sqlstate)
                with patch.dict(sys.modules, {"psycopg": psycopg}):
                    with self.assertRaises(AgentTaskReviewConflict):
                        self._record_review()

    def test_review_invalid_parameter_sqlstate_is_not_a_conflict(self):
        psycopg = self._psycopg_with_sqlstate("22023")
        with patch.dict(sys.modules, {"psycopg": psycopg}):
            with self.assertRaises(ValueError):
                self._record_review()

    def test_append_only_trigger_sqlstate_is_integrity_error_not_conflict(self):
        psycopg = self._psycopg_with_sqlstate("55000")
        with patch.dict(sys.modules, {"psycopg": psycopg}):
            with self.assertRaises(AgentTaskAuditIntegrityError):
                self._record_review()

    def test_get_review_metadata_uses_tenant_scoped_database_routine(self):
        cursor = type("Cursor", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: False,
            "execute": lambda self, query, params: setattr(self, "call", (query, params)),
            "fetchone": lambda self: (True, "INCONCLUSIVE", "EVIDENCE_MISSING"),
        })()
        connection = type("Connection", (), {
            "__enter__": lambda self: self,
            "__exit__": lambda self, *args: False,
            "cursor": lambda self: cursor,
        })()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: connection
        api_key_id, task_id, digest = uuid.uuid4(), uuid.uuid4(), b"x" * 32

        with patch.dict(sys.modules, {"psycopg": psycopg}):
            result = self.store.get_review_metadata(
                api_key_id=api_key_id,
                candidate_digest=digest,
                task_id=task_id,
            )

        self.assertEqual(result, {
            "review_required": True,
            "verification_status": "INCONCLUSIVE",
            "verification_reason_code": "EVIDENCE_MISSING",
        })
        query, params = cursor.call
        self.assertIn("public.jas_si_agent_task_review_metadata(%s,%s,%s)", query)
        self.assertEqual(params, (api_key_id, digest, task_id))

    def test_get_review_metadata_rejects_invalid_identity_before_database_access(self):
        for api_key_id, digest, task_id in (
            ("not-a-uuid", b"x" * 32, uuid.uuid4()),
            (uuid.uuid4(), b"short", uuid.uuid4()),
            (uuid.uuid4(), b"x" * 32, "not-a-uuid"),
        ):
            with self.subTest(api_key_id=api_key_id, task_id=task_id):
                with self.assertRaises(ValueError):
                    self.store.get_review_metadata(
                        api_key_id=api_key_id,
                        candidate_digest=digest,
                        task_id=task_id,
                    )

    def test_rejects_payload_over_64_kib(self):
        with self.assertRaises(ValueError):
            self.store._validate_request(**{**self.valid(), "input_payload": {"x": "a" * 70000}})


if __name__ == "__main__":
    unittest.main()
