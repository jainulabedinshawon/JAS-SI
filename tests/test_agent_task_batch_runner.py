from __future__ import annotations

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from jas_si_agent.agent_task_batch_runner import (
    _BatchStageError,
    _connection_failure_stage,
    _EXPECTED_STAGING_BRANCH_ID,
    _run_stage,
    _validate_evidence_recollection_outcome,
    verify_neon_staging_dsn,
)


class _Cursor:
    def __init__(self, branch_id: str):
        self.branch_id = branch_id
        self.query = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, query: str):
        self.query = query

    def fetchone(self):
        return (self.branch_id,)


class _Connection:
    def __init__(self, branch_id: str):
        self.cursor_instance = _Cursor(branch_id)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return self.cursor_instance


class TargetTaskGateTests(unittest.TestCase):
    def test_target_task_id_is_required_and_parsed_as_uuid(self):
        from jas_si_agent.agent_task_batch_runner import run_batch
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaises(_BatchStageError) as caught:
                run_batch()
        self.assertEqual(caught.exception.stage, "target_task_id_missing_or_invalid")

    def test_target_task_id_rejects_malformed_uuid_before_database(self):
        from jas_si_agent.agent_task_batch_runner import run_batch
        with patch.dict("os.environ", {"JAS_SI_STAGING_TASK_ID": "not-a-uuid"}, clear=True):
            with self.assertRaises(_BatchStageError) as caught:
                run_batch()
        self.assertEqual(caught.exception.stage, "target_task_id_missing_or_invalid")


class EvidenceRecollectionOutcomeTests(unittest.TestCase):
    def test_accepts_empty_optional_recollection(self):
        _validate_evidence_recollection_outcome(
            SimpleNamespace(scanned=0, finalized=0, inconclusive=0, lost_claim=0)
        )

    def test_accepts_one_fully_finalized_request(self):
        _validate_evidence_recollection_outcome(
            SimpleNamespace(scanned=1, finalized=1, inconclusive=0, lost_claim=0)
        )

    def test_rejects_inconclusive_request(self):
        with self.assertRaises(_BatchStageError) as caught:
            _validate_evidence_recollection_outcome(
                SimpleNamespace(scanned=1, finalized=0, inconclusive=1, lost_claim=0)
            )
        self.assertEqual(caught.exception.stage, "evidence_target_task_not_fully_recollected")

    def test_rejects_lost_claim(self):
        with self.assertRaises(_BatchStageError) as caught:
            _validate_evidence_recollection_outcome(
                SimpleNamespace(scanned=1, finalized=0, inconclusive=0, lost_claim=1)
            )
        self.assertEqual(caught.exception.stage, "evidence_target_task_not_fully_recollected")

    def test_rejects_impossible_or_unbounded_counts(self):
        for outcome in (
            SimpleNamespace(scanned=2, finalized=0, inconclusive=0, lost_claim=0),
            SimpleNamespace(scanned=0, finalized=1, inconclusive=0, lost_claim=0),
            SimpleNamespace(scanned=-1, finalized=0, inconclusive=0, lost_claim=0),
            SimpleNamespace(scanned=True, finalized=0, inconclusive=0, lost_claim=0),
        ):
            with self.subTest(outcome=outcome):
                with self.assertRaises(_BatchStageError) as caught:
                    _validate_evidence_recollection_outcome(outcome)
                self.assertEqual(caught.exception.stage, "evidence_target_task_scope_invalid")


class StagingDsnGuardTests(unittest.TestCase):
    def _run_with_branch(self, branch_id: str):
        connection = _Connection(branch_id)
        fake_psycopg = SimpleNamespace(
            connect=lambda dsn, connect_timeout: connection,
            conninfo=SimpleNamespace(
                conninfo_to_dict=lambda dsn: {"sslmode": "verify-full"}
            ),
        )
        fake_conninfo = SimpleNamespace(
            conninfo_to_dict=lambda dsn: {"sslmode": "verify-full"}
        )
        with patch.dict(sys.modules, {
            "psycopg": fake_psycopg,
            "psycopg.conninfo": fake_conninfo,
        }):
            verify_neon_staging_dsn(
                "postgresql://staging-user:masked@staging.example/neondb?sslmode=verify-full"
            )
        return connection

    def test_accepts_only_the_exact_staging_branch(self):
        connection = self._run_with_branch(_EXPECTED_STAGING_BRANCH_ID)
        self.assertEqual(
            connection.cursor_instance.query,
            "SELECT pg_catalog.current_setting('neon.branch_id', true)",
        )

    def test_rejects_a_different_branch(self):
        with self.assertRaises(_BatchStageError) as caught:
            self._run_with_branch("br-silent-moon-b3mwkv8u")
        self.assertEqual(caught.exception.stage, "staging_connection_branch_mismatch")


class SafeFailureStageTests(unittest.TestCase):

    def test_classifies_authentication_failure_without_leaking_details(self):
        class DriverError(Exception):
            sqlstate = "28P01"

        exc = DriverError("password=super-secret")
        stage = _connection_failure_stage(exc, "worker_staging_connection")
        self.assertEqual(stage, "worker_staging_connection_authentication")
        self.assertNotIn("super-secret", stage)

    def test_classifies_tls_failure_without_leaking_details(self):
        exc = RuntimeError("certificate verify failed: private-path")
        stage = _connection_failure_stage(exc, "worker_staging_connection")
        self.assertEqual(stage, "worker_staging_connection_tls")
        self.assertNotIn("private-path", stage)

    def test_classifies_timeout_without_leaking_details(self):
        exc = TimeoutError("connection timed out to private-host")
        stage = _connection_failure_stage(exc, "worker_staging_connection")
        self.assertEqual(stage, "worker_staging_connection_timeout")
        self.assertNotIn("private-host", stage)

    def test_missing_dsn_reports_fixed_stage(self):
        with self.assertRaises(_BatchStageError) as caught:
            verify_neon_staging_dsn("", stage_prefix="worker_staging_connection")
        self.assertEqual(caught.exception.stage, "worker_staging_connection_dsn_missing")

    def test_stage_error_does_not_include_underlying_exception(self):
        secret_marker = "postgresql://private-user:super-secret@host/db"

        def fail():
            raise RuntimeError(secret_marker)

        with self.assertRaises(_BatchStageError) as caught:
            _run_stage("worker_staging_connection", fail)

        self.assertEqual(caught.exception.stage, "worker_staging_connection")
        self.assertNotIn(secret_marker, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_successful_stage_returns_operation_result(self):
        self.assertEqual(_run_stage("worker_run_once", lambda: "idle"), "idle")

    def test_preflight_stage_surfaces_only_allowlisted_reason_code(self):
        from jas_si_agent.agent_task_host_preflight import AgentHostPreflightError

        def fail():
            raise AgentHostPreflightError(
                "database error with password=must-not-leak",
                reason_code="identity_mismatch",
            )

        with self.assertRaises(_BatchStageError) as caught:
            _run_stage("verifier_database_acl_preflight", fail)
        self.assertEqual(
            caught.exception.stage,
            "verifier_database_acl_preflight_identity_mismatch",
        )
        self.assertNotIn("must-not-leak", str(caught.exception))

    def test_preflight_stage_does_not_forward_unknown_reason_code(self):
        class UnsafeError(RuntimeError):
            reason_code = "password=must-not-leak"

        with self.assertRaises(_BatchStageError) as caught:
            _run_stage(
                "verifier_database_acl_preflight",
                lambda: (_ for _ in ()).throw(UnsafeError("sensitive")),
            )
        self.assertEqual(
            caught.exception.stage,
            "verifier_database_acl_preflight",
        )
        self.assertNotIn("must-not-leak", str(caught.exception))

    def test_non_preflight_stage_does_not_forward_reason_code(self):
        class ClassifiedError(RuntimeError):
            reason_code = "identity_mismatch"

        with self.assertRaises(_BatchStageError) as caught:
            _run_stage(
                "worker_run_once",
                lambda: (_ for _ in ()).throw(ClassifiedError("sensitive")),
            )
        self.assertEqual(caught.exception.stage, "worker_run_once")


if __name__ == "__main__":
    unittest.main()
