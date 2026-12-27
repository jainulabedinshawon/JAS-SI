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

    def test_metering_and_task_create_share_one_database_transaction(self):
        from datetime import datetime, timezone

        connection_state = {"entered": False, "exited": None, "cursor_calls": []}
        now = datetime.now(timezone.utc)

        class FakeCursor:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, query, params):
                connection_state["cursor_calls"].append(query)
            def fetchone(self):
                return (
                    uuid.uuid4(), "queued", True, "research",
                    {"question": "evidence"}, None, None, 0, 3, now, now, None,
                )

        class FakeConnection:
            def __enter__(self):
                connection_state["entered"] = True
                return self
            def __exit__(self, exc_type, exc, traceback):
                connection_state["exited"] = exc_type
                return False
            def cursor(self): return FakeCursor()

        connection = FakeConnection()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: connection
        psycopg_types = ModuleType("psycopg.types")
        psycopg_json = ModuleType("psycopg.types.json")
        psycopg_json.Jsonb = lambda value: value
        meter_calls = []

        class FakeMeter:
            def record_authenticated(self, **kwargs):
                meter_calls.append(kwargs)
                return {"event_id": "usage-1", "replayed": False}

        with patch.dict(sys.modules, {
            "psycopg": psycopg,
            "psycopg.types": psycopg_types,
            "psycopg.types.json": psycopg_json,
        }):
            result = self.store.create(
                api_key_id=uuid.uuid4(),
                candidate_digest=b"x" * 32,
                usage_meter=FakeMeter(),
                usage_request_id="request-1",
                usage_request_fingerprint="a" * 64,
                **self.valid(),
            )

        self.assertTrue(connection_state["entered"])
        self.assertIsNone(connection_state["exited"])
        self.assertEqual(len(meter_calls), 1)
        self.assertIs(meter_calls[0]["connection"], connection)
        self.assertEqual(meter_calls[0]["idempotency_key"], "request-1")
        self.assertEqual(meter_calls[0]["operation"], "agent.task.submit")
        self.assertEqual(result.usage_event["event_id"], "usage-1")

    def test_task_create_failure_rolls_back_usage_reservation_transaction(self):
        class FakeDatabaseError(Exception):
            sqlstate = "55000"

            def __init__(self):
                super().__init__("gate rejected")

        connection_state = {"exited": None}

        class FakeCursor:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def execute(self, query, params): raise FakeDatabaseError()
            def fetchone(self): return None

        class FakeConnection:
            def __enter__(self): return self
            def __exit__(self, exc_type, exc, traceback):
                connection_state["exited"] = exc_type
                return False
            def cursor(self): return FakeCursor()

        connection = FakeConnection()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: connection
        psycopg_types = ModuleType("psycopg.types")
        psycopg_json = ModuleType("psycopg.types.json")
        psycopg_json.Jsonb = lambda value: value

        class FakeMeter:
            def record_authenticated(self, **kwargs):
                self.connection = kwargs["connection"]
                return {"event_id": "rolled-back"}

        meter = FakeMeter()
        with patch.dict(sys.modules, {
            "psycopg": psycopg,
            "psycopg.types": psycopg_types,
            "psycopg.types.json": psycopg_json,
        }):
            with self.assertRaises(AgentTaskStoreError):
                self.store.create(
                    api_key_id=uuid.uuid4(),
                    candidate_digest=b"x" * 32,
                    usage_meter=meter,
                    usage_request_id="request-1",
                    usage_request_fingerprint="a" * 64,
                    **self.valid(),
                )

        self.assertIs(meter.connection, connection)
        self.assertIsNotNone(connection_state["exited"])
        self.assertEqual(connection_state["exited"].__name__, "FakeDatabaseError")

    def test_create_logs_only_exception_type_and_sqlstate(self):
        class FakeDatabaseError(Exception):
            sqlstate = "42501"

            def __init__(self, *args):
                super().__init__(*args)
                self.diag = type(
                    "Diagnostic",
                    (),
                    {"message_primary": "Agent task API key is not authorized"},
                )()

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
        self.assertIn("phase=database_api_key_authorization", output)
        self.assertNotIn("Agent task API key is not authorized", output)
        self.assertNotIn("SECRET_DSN", output)
        self.assertNotIn("api-key", output)
        self.assertNotIn("request-payload", output)

    def test_create_logs_one_time_gate_phase_only_for_exact_database_message(self):
        cases = (
            (
                "Task input is outside the one-time Staging gate allowlist",
                "one_time_gate_allowlist",
            ),
            (
                "Task input is outside the one-time Staging gate allowlist (detail)",
                "database_operation",
            ),
        )
        for database_message, expected_phase in cases:
            with self.subTest(database_message=database_message):
                class FakeDatabaseError(Exception):
                    sqlstate = "42501"

                    def __init__(self):
                        super().__init__("SECRET_DSN api-key request-payload")
                        self.diag = type(
                            "Diagnostic", (), {"message_primary": database_message}
                        )()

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
                psycopg_types = ModuleType("psycopg.types")
                psycopg_json = ModuleType("psycopg.types.json")
                psycopg_json.Jsonb = lambda value: value
                modules = {
                    "psycopg": psycopg,
                    "psycopg.types": psycopg_types,
                    "psycopg.types.json": psycopg_json,
                }
                with patch.dict(sys.modules, modules):
                    with self.assertLogs(
                        "jas_si_agent.agent_task_store", level="ERROR"
                    ) as captured:
                        with self.assertRaises(AgentTaskStoreError):
                            self.store.create(
                                api_key_id=uuid.uuid4(),
                                candidate_digest=b"x" * 32,
                                **self.valid(),
                            )
                output = "\\n".join(captured.output)
                self.assertIn(f"phase={expected_phase}", output)
                self.assertNotIn(database_message, output)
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

    def test_one_time_gate_schema_rejects_any_runtime_gate_table_privilege_drift(self):
        class FakeCursor:
            def __init__(self, gate_values):
                self.calls = 0
                self.gate_values = gate_values

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.calls += 1
                self.last_query = query
                self.last_params = params

            def fetchone(self):
                if self.calls == 1:
                    return (True,) * 16
                return self.gate_values

        class FakeConnection:
            def __init__(self, cursor):
                self._cursor = cursor

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return self._cursor

        for denied_check in range(13):
            with self.subTest(denied_check=denied_check):
                gate_values = [True] * 13
                gate_values[denied_check] = False
                cursor = FakeCursor(tuple(gate_values))
                psycopg = ModuleType("psycopg")
                psycopg.connect = lambda dsn, c=cursor: FakeConnection(c)
                store = PostgresAgentTaskStore(
                    "postgresql://test-only",
                    one_time_gate=True,
                )
                with patch.dict(sys.modules, {"psycopg": psycopg}):
                    self.assertFalse(store.verify_schema())
                self.assertIn("has_table_privilege", cursor.last_query)
                self.assertIn("has_any_column_privilege", cursor.last_query)
                self.assertIn("'TRUNCATE'", cursor.last_query)

    def test_human_review_schema_allows_only_narrow_reference_column_acl(self):
        class FakeCursor:
            def __init__(self, result):
                self.result = result

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.query = query

            def fetchone(self):
                return self.result

        class FakeConnection:
            def __init__(self, cursor):
                self._cursor = cursor

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return self._cursor

        cursor = FakeCursor((True,) * 36)
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: FakeConnection(cursor)
        with patch.dict(sys.modules, {"psycopg": psycopg}):
            self.assertTrue(self.store.verify_review_schema())

        self.assertIn("a.attname='decision_event_id'", cursor.query)
        self.assertIn("acl.privilege_type='REFERENCES'", cursor.query)
        self.assertIn("NOT acl.is_grantable", cursor.query)
        self.assertIn("AND acl.grantee=0", cursor.query)
        self.assertIn("count(*) = 1", cursor.query)

    def test_human_review_schema_fails_closed_when_exact_reference_acl_is_not_present(self):
        class FakeCursor:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, query, params=None):
                self.query = query

            def fetchone(self):
                return (True,) * 35 + (False,)

        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def cursor(self):
                return cursor

        cursor = FakeCursor()
        psycopg = ModuleType("psycopg")
        psycopg.connect = lambda dsn: FakeConnection()
        with patch.dict(sys.modules, {"psycopg": psycopg}):
            self.assertFalse(self.store.verify_review_schema())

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
