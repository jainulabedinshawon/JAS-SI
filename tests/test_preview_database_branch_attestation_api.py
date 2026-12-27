"""HTTP security tests for the Preview-only database branch attestation route."""
from __future__ import annotations

import os
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from fastapi.testclient import TestClient

from jas_si_agent import api


class FakeCustomerIdentityStore:
    def authenticate_session(self, token):
        if token != "test-customer-session":
            return None
        return SimpleNamespace(
            account_id="11111111-1111-4111-8111-111111111111",
            tenant_id="22222222-2222-4222-8222-222222222222",
            status="active",
        )


class FakeRegistry:
    def __init__(self, branch_id):
        self.branch_id = branch_id

    def preview_neon_branch_id(self):
        return self.branch_id


class PreviewDatabaseBranchAttestationRouteTests(unittest.TestCase):
    def setUp(self):
        self.startup_patch = patch.object(api.app.router, "on_startup", [])
        self.startup_patch.start()
        self.addCleanup(self.startup_patch.stop)

        self.settings_patch = patch.object(
            api,
            "settings",
            replace(
                api.settings,
                environment="preview",
                api_enabled=True,
                database_url="postgresql://runtime.invalid/db",
                customer_api_key_database_url="postgresql://issuance.invalid/db",
                api_key_pepper=b"test-pepper-with-at-least-32-bytes-long",
                rate_limit_requests=1000,
            ),
        )
        self.settings_patch.start()
        self.addCleanup(self.settings_patch.stop)

        self.identity_patch = patch.object(
            api, "_get_customer_identity_store", return_value=FakeCustomerIdentityStore()
        )
        self.identity_patch.start()
        self.addCleanup(self.identity_patch.stop)

        class FakeSharedLimiter:
            def check(self, client_ip, *, limit, window_seconds):
                return True, max(0, limit - 1), 0

        self.rate_limiter_patch = patch.object(
            api, "_get_api_rate_limiter", return_value=FakeSharedLimiter()
        )
        self.rate_limiter_patch.start()
        self.addCleanup(self.rate_limiter_patch.stop)

        self.client = TestClient(
            api.app,
            headers={"X-Vercel-Forwarded-For": "203.0.113.25"},
        )

    def test_missing_customer_session_is_rejected(self):
        with patch.dict(os.environ, {"VERCEL_ENV": "preview"}):
            response = self.client.get("/v1/customer/api-keys/diagnostics")
        self.assertEqual(response.status_code, 401)

    def test_authenticated_non_preview_request_is_not_found(self):
        with (
            patch.object(api, "settings", replace(api.settings, environment="test")),
            patch.dict(os.environ, {"VERCEL_ENV": "production"}),
        ):
            response = self.client.get(
                "/v1/customer/api-keys/diagnostics",
                cookies={"jassi_customer_session": "test-customer-session"},
            )
        self.assertEqual(response.status_code, 404)

    def test_preview_route_returns_only_database_branch_attestation(self):
        runtime = FakeRegistry("br-wandering-bonus-b32u1xg2")
        issuance = FakeRegistry("br-wandering-bonus-b32u1xg2")
        with (
            patch.dict(os.environ, {"VERCEL_ENV": "preview"}),
            patch.object(api, "PostgresApiKeyRegistry", return_value=runtime),
            patch.object(api, "_get_customer_api_key_registry", return_value=issuance),
        ):
            response = self.client.get(
                "/v1/customer/api-keys/diagnostics",
                cookies={"jassi_customer_session": "test-customer-session"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["database_branch_match"])
        self.assertTrue(response.json()["expected_staging_branch_match"])
        self.assertNotIn("br-wandering-bonus-b32u1xg2", response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        self.assertEqual(response.headers["pragma"], "no-cache")
        self.assertNotIn("pepper", response.text.lower())
        self.assertNotIn("dsn", response.text.lower())

    def test_preview_wrong_branch_returns_false_without_disclosing_ids(self):
        runtime = FakeRegistry("br-unexpected-runtime")
        issuance = FakeRegistry("br-unexpected-issuance")
        with (
            patch.dict(os.environ, {"VERCEL_ENV": "preview"}),
            patch.object(api, "PostgresApiKeyRegistry", return_value=runtime),
            patch.object(api, "_get_customer_api_key_registry", return_value=issuance),
        ):
            response = self.client.get(
                "/v1/customer/api-keys/diagnostics",
                cookies={"jassi_customer_session": "test-customer-session"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["database_branch_match"])
        self.assertFalse(response.json()["expected_staging_branch_match"])
        self.assertNotIn("br-unexpected-runtime", response.text)
        self.assertNotIn("br-unexpected-issuance", response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")

    def test_preview_missing_database_configuration_fails_closed(self):
        with (
            patch.dict(os.environ, {"VERCEL_ENV": "preview"}),
            patch.object(api, "settings", replace(api.settings, database_url=None)),
        ):
            response = self.client.get(
                "/v1/customer/api-keys/diagnostics",
                cookies={"jassi_customer_session": "test-customer-session"},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Preview database diagnostics are not configured",
        )

    def test_preview_probe_failure_is_sanitized(self):
        with (
            patch.dict(os.environ, {"VERCEL_ENV": "preview"}),
            patch.object(api, "PostgresApiKeyRegistry", side_effect=RuntimeError("secret DSN leaked")),
        ):
            response = self.client.get(
                "/v1/customer/api-keys/diagnostics",
                cookies={"jassi_customer_session": "test-customer-session"},
            )
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json()["detail"],
            "Preview database diagnostics are temporarily unavailable",
        )
        self.assertNotIn("secret DSN leaked", response.text)


if __name__ == "__main__":
    unittest.main()
