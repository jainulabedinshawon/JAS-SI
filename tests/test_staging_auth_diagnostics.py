from __future__ import annotations

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from fastapi.testclient import TestClient
from jas_si_agent import api
from jas_si_agent.api_key_registry import _digest


class _ReadOnlyCursor:
    def __init__(self, row):
        self.row = row
        self.statements = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def execute(self, statement, params=None):
        self.statements.append((statement, params))

    def fetchone(self):
        return self.row


class _ReadOnlyConnection:
    def __init__(self, row):
        self.cursor_instance = _ReadOnlyCursor(row)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def cursor(self):
        return self.cursor_instance


class TestStagingAuthDiagnostics(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.original_settings = api.settings
        self.original_store = api.app.state.security_event_store
        self.settings_patch = patch.object(
            api,
            "settings",
            replace(
                api.settings,
                environment="preview",
                database_url=(
                    "postgresql://readonly:readonly@"
                    "ep-flat-brook-b3c3jzdw.c-4.ap-southeast-1.aws.neon.tech/db"
                ),
                api_key_pepper=b"staging-diagnostic-pepper-at-least-32-bytes",
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)
        self.env_patch = patch.dict(
            "os.environ",
            {
                "JAS_SI_STAGING_AUTH_DIAGNOSTICS_ENABLED": "true",
                "JAS_SI_STAGING_AUTH_DIAGNOSTICS_TOKEN": (
                    "diagnostic-token-for-tests-at-least-32-bytes"
                ),
                "VERCEL_ENV": "preview",
                "VERCEL_GIT_COMMIT_REF": (
                    "feat/staging-one-time-agent-task-gate-v1"
                ),
            },
            clear=False,
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.client = TestClient(api.app)
        self.diagnostic_token = (
            "diagnostic-token-for-tests-at-least-32-bytes"
        )

    def _post(self, token=None, api_key=None):
        headers = {}
        if token is not None:
            headers["X-JAS-SI-Staging-Diagnostic-Token"] = token
        return self.client.post(
            "/_internal/staging-auth-diagnostics",
            headers=headers,
            json={"api_key": api_key} if api_key is not None else {},
        )

    def test_missing_or_wrong_diagnostic_token_is_404(self):
        self.assertEqual(self._post().status_code, 404)
        self.assertEqual(
            self._post(token="wrong-diagnostic-token-value-at-least-32").status_code,
            404,
        )

    def test_production_and_wrong_branch_are_404(self):
        with patch.dict("os.environ", {"VERCEL_ENV": "production"}):
            self.assertEqual(
                self._post(token=self.diagnostic_token).status_code, 404
            )
        with patch.dict(
            "os.environ",
            {"VERCEL_GIT_COMMIT_REF": "main"},
        ):
            self.assertEqual(
                self._post(token=self.diagnostic_token).status_code, 404
            )

    def test_disabled_or_missing_gate_is_404(self):
        with patch.dict(
            "os.environ",
            {"JAS_SI_STAGING_AUTH_DIAGNOSTICS_ENABLED": "false"},
        ):
            self.assertEqual(
                self._post(token=self.diagnostic_token).status_code, 404
            )
        with patch.dict(
            "os.environ",
            {"JAS_SI_STAGING_AUTH_DIAGNOSTICS_TOKEN": ""},
        ):
            self.assertEqual(
                self._post(token=self.diagnostic_token).status_code, 404
            )

    def test_returns_only_two_booleans_and_uses_read_only_lookup(self):
        secret = b"s" * 32
        key_id = uuid4()
        token = (
            "jassi_live_"
            + key_id.hex
            + "_"
            + __import__("base64").urlsafe_b64encode(secret)
            .decode("ascii")
            .rstrip("=")
        )
        connection = _ReadOnlyConnection(
            (_digest(secret, api.settings.api_key_pepper), 1)
        )
        with patch("psycopg.connect", return_value=connection) as connect:
            response = self._post(
                token=self.diagnostic_token,
                api_key=token,
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            set(response.json()),
            {"matches_staging_endpoint", "digest_matches"},
        )
        self.assertEqual(
            response.json(),
            {
                "matches_staging_endpoint": True,
                "digest_matches": True,
            },
        )
        connect.assert_called_once_with(api.settings.database_url)
        statements = connection.cursor_instance.statements
        self.assertEqual(statements[0][0], "SET TRANSACTION READ ONLY")
        self.assertIn("SELECT secret_digest, pepper_version", statements[1][0])
        self.assertEqual(statements[1][1], (key_id,))
        self.assertNotIn("UPDATE", " ".join(statement for statement, _ in statements))
        self.assertNotIn(token, response.text)
        self.assertNotIn(secret.decode("ascii"), response.text)

    def test_digest_mismatch_returns_false_without_authenticate(self):
        secret = b"z" * 32
        key_id = uuid4()
        token = (
            "jassi_live_"
            + key_id.hex
            + "_"
            + __import__("base64").urlsafe_b64encode(secret)
            .decode("ascii")
            .rstrip("=")
        )
        connection = _ReadOnlyConnection((b"x" * 32, 1))
        with (
            patch("psycopg.connect", return_value=connection),
            patch.object(api.PostgresApiKeyRegistry, "authenticate") as auth,
        ):
            response = self._post(
                token=self.diagnostic_token,
                api_key=token,
            )
        self.assertEqual(response.status_code, 200)
        self.assertIs(response.json()["digest_matches"], False)
        auth.assert_not_called()

    def test_missing_key_or_database_failure_returns_null_not_secret_details(self):
        response = self._post(token=self.diagnostic_token)
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.json()["digest_matches"])
        self.assertEqual(
            set(response.json()),
            {"matches_staging_endpoint", "digest_matches"},
        )


if __name__ == "__main__":
    unittest.main()
