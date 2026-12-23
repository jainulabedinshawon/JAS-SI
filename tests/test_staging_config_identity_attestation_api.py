"""Route-level security tests for the internal Staging identity attestation."""

from __future__ import annotations

import os
import unittest
from dataclasses import replace
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from jas_si_agent import api


class TestStagingConfigIdentityAttestationRoute(unittest.TestCase):
    def setUp(self):
        self.settings_patcher = patch.object(
            api, "settings", replace(api.settings, environment="preview")
        )
        self.settings_patcher.start()
        self.addCleanup(self.settings_patcher.stop)
        self.client = TestClient(api.app)
        # Middleware rate limiting is external to the route under test.
        # Keep route tests deterministic and entirely free of DB connections.
        self.client_ip_patcher = patch.object(
            api, "_api_client_ip", return_value="192.0.2.10"
        )
        self.client_ip_patcher.start()
        self.addCleanup(self.client_ip_patcher.stop)
        self.shared_limiter = Mock()
        self.shared_limiter.check.return_value = (
            True, api.settings.rate_limit_requests - 1, 0
        )
        self.limiter_patcher = patch.object(
            api, "_get_api_rate_limiter", return_value=self.shared_limiter
        )
        self.limiter_patcher.start()
        self.addCleanup(self.limiter_patcher.stop)
        self.env_patcher = patch.dict(
            os.environ,
            {
                "VERCEL_ENV": "preview",
                "JAS_SI_STAGING_GIT_BRANCH": "feat/staging-config-identity-attestation-v1",
                "VERCEL_GIT_COMMIT_REF": "feat/staging-config-identity-attestation-v1",
                "JAS_SI_STAGING_ATTESTATION_TOKEN": "test-attestation-token-0123456789abcdef",
                "JAS_SI_EXPECTED_NEON_BRANCH_ID": "br-wandering-bonus-b32u1xg2",
                "JAS_SI_NEON_PROJECT_ID": "odd-violet-93299575",
                "JAS_SI_NEON_API_KEY": "test-neon-token",
            },
        )
        self.env_patcher.start()
        self.addCleanup(self.env_patcher.stop)

    def test_route_is_hidden_outside_preview_environment(self):
        with patch.object(
            api, "settings", replace(api.settings, environment="production")
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(response.status_code, 404)

    def test_route_is_hidden_when_vercel_environment_is_not_preview(self):
        with patch.dict(os.environ, {"VERCEL_ENV": "production"}):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(response.status_code, 404)

    def test_route_is_hidden_when_expected_staging_branch_is_missing(self):
        with patch.dict(os.environ, {"JAS_SI_STAGING_GIT_BRANCH": ""}):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(response.status_code, 404)

    def test_route_is_hidden_when_deployed_git_ref_is_missing(self):
        with patch.dict(os.environ, {"VERCEL_GIT_COMMIT_REF": ""}):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(response.status_code, 404)

    def test_route_is_hidden_when_deployed_git_ref_does_not_match_staging_branch(self):
        with patch.dict(os.environ, {"VERCEL_GIT_COMMIT_REF": "another-preview-branch"}):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(response.status_code, 404)

    def test_route_is_hidden_without_valid_separate_attestation_token(self):
        for headers in ({}, {"X-JAS-SI-Staging-Attestation": "wrong-token"}):
            with self.subTest(headers=headers):
                response = self.client.get(
                    "/internal/staging/config-identity-attestation",
                    headers=headers,
                )
                self.assertEqual(response.status_code, 404)

    def test_valid_token_returns_attestation_without_exposing_credentials(self):
        expected = {
            "status": "NOT_VERIFIED",
            "database_probe_performed": False,
            "api_key_pepper_fingerprint": None,
        }
        with patch.object(
            api,
            "build_staging_config_identity_attestation",
            return_value=expected,
        ) as build:
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), expected)
        build.assert_called_once_with(
            runtime_database_url=api.settings.database_url,
            issuance_database_url=api.settings.customer_api_key_database_url,
            api_key_pepper=api.settings.api_key_pepper,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-neon-token",
        )
        self.assertNotIn("test-attestation-token-0123456789abcdef", response.text)
        self.assertNotIn("test-neon-token", response.text)


    def test_attestation_rate_limit_runs_after_token_and_before_builder(self):
        with (
            patch.object(api, "_api_client_ip", return_value="192.0.2.10"),
            patch.object(api, "_rate_limit_decision", return_value=(False, 0, 37)) as decision,
            patch.object(api, "_get_api_rate_limiter") as get_shared_limiter,
            patch.object(api, "build_staging_config_identity_attestation") as build,
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "37")
        decision.assert_called_once_with("staging-config-identity-attestation")
        get_shared_limiter.assert_not_called()
        build.assert_not_called()

    def test_invalid_token_is_rejected_after_consuming_local_rate_limit(self):
        with patch.object(
            api, "_rate_limit_decision", return_value=(True, 9, 0)
        ) as decision:
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "wrong-token"},
            )

        self.assertEqual(response.status_code, 404)
        decision.assert_called_once_with("staging-config-identity-attestation")

    def test_rate_limit_blocks_invalid_token_before_authentication_comparison(self):
        with (
            patch.object(api, "_rate_limit_decision", return_value=(False, 0, 23)) as decision,
            patch.object(api, "build_staging_config_identity_attestation") as build,
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "wrong-token"},
            )

        self.assertEqual(response.status_code, 429)
        self.assertEqual(response.headers.get("Retry-After"), "23")
        decision.assert_called_once_with("staging-config-identity-attestation")
        build.assert_not_called()

    def test_short_configured_attestation_token_fails_closed(self):
        with (
            patch.dict(os.environ, {"JAS_SI_STAGING_ATTESTATION_TOKEN": "short-token"}),
            patch.object(api, "_rate_limit_decision", return_value=(True, 9, 0)) as decision,
            patch.object(api, "build_staging_config_identity_attestation") as build,
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "short-token"},
            )

        self.assertEqual(response.status_code, 404)
        decision.assert_called_once_with("staging-config-identity-attestation")
        build.assert_not_called()

    def test_non_ascii_configured_attestation_token_fails_closed(self):
        with (
            patch.dict(os.environ, {"JAS_SI_STAGING_ATTESTATION_TOKEN": "é" + "a" * 32}),
            patch.object(api, "_rate_limit_decision", return_value=(True, 9, 0)) as decision,
            patch.object(api, "build_staging_config_identity_attestation") as build,
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "é" + "a" * 32},
            )

        self.assertEqual(response.status_code, 404)
        decision.assert_called_once_with("staging-config-identity-attestation")
        build.assert_not_called()

    def test_non_ascii_supplied_attestation_token_fails_closed(self):
        with (
            patch.object(api, "_rate_limit_decision", return_value=(True, 9, 0)) as decision,
            patch.object(api, "build_staging_config_identity_attestation") as build,
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "é" + "a" * 32},
            )

        self.assertEqual(response.status_code, 404)
        decision.assert_called_once_with("staging-config-identity-attestation")
        build.assert_not_called()

    def test_attestation_route_never_initializes_shared_database_limiter(self):
        expected = {
            "status": "NOT_VERIFIED",
            "database_probe_performed": False,
            "api_key_pepper_fingerprint": None,
        }
        with (
            patch.object(
                api, "_get_api_rate_limiter",
                side_effect=AssertionError("shared PostgreSQL limiter must not run"),
            ) as get_shared_limiter,
            patch.object(api, "build_staging_config_identity_attestation", return_value=expected),
        ):
            response = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )

        self.assertEqual(response.status_code, 200)
        get_shared_limiter.assert_not_called()

    def test_attestation_responses_are_not_cacheable(self):
        expected = {
            "status": "NOT_VERIFIED",
            "database_probe_performed": False,
            "api_key_pepper_fingerprint": None,
        }
        with patch.object(
            api,
            "build_staging_config_identity_attestation",
            return_value=expected,
        ):
            success = self.client.get(
                "/internal/staging/config-identity-attestation",
                headers={"X-JAS-SI-Staging-Attestation": "test-attestation-token-0123456789abcdef"},
            )
        self.assertEqual(success.status_code, 200)
        self.assertEqual(success.headers.get("Cache-Control"), "no-store")
        self.assertEqual(success.headers.get("Pragma"), "no-cache")

        hidden = self.client.get(
            "/internal/staging/config-identity-attestation",
            headers={"X-JAS-SI-Staging-Attestation": "wrong-token"},
        )
        self.assertEqual(hidden.status_code, 404)
        self.assertEqual(hidden.headers.get("Cache-Control"), "no-store")
        self.assertEqual(hidden.headers.get("Pragma"), "no-cache")


if __name__ == "__main__":
    unittest.main()
