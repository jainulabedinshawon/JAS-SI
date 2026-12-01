from __future__ import annotations

import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from jas_si_agent.agent_task_batch_runner import (
    _EXPECTED_STAGING_BRANCH_ID,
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
        with self.assertRaisesRegex(RuntimeError, "not the authorized Neon Staging branch"):
            self._run_with_branch("br-silent-moon-b3mwkv8u")


if __name__ == "__main__":
    unittest.main()
