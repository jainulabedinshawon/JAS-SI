
from __future__ import annotations

import os
import unittest
from unittest.mock import patch

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"

if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from jas_si_agent.config import Settings


class TestTrustedAnchorEnvironmentConfig(unittest.TestCase):
    def test_api_and_customer_api_key_dsns_remain_distinct(self) -> None:
        env = {
            "JAS_SI_DATABASE_URL": "postgresql://runtime.example/db",
            "JAS_SI_CUSTOMER_API_KEY_DATABASE_URL": "postgresql://customer.example/db",
            "JAS_SI_API_KEY_PEPPER": "p" * 40,
        }
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.database_url, env["JAS_SI_DATABASE_URL"])
        self.assertEqual(settings.customer_api_key_database_url, env["JAS_SI_CUSTOMER_API_KEY_DATABASE_URL"])
        self.assertNotEqual(settings.database_url, settings.customer_api_key_database_url)

    def test_branch_metadata_parity_is_not_verified_when_metadata_is_missing(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings.from_env()
        self.assertIsNone(settings.database_branch_metadata_parity)

    def test_branch_metadata_parity_is_boolean_when_both_labels_exist(self) -> None:
        with patch.dict(os.environ, {
            "VERCEL_GIT_COMMIT_REF": "feat/staging-one-time-agent-task-gate-v1",
            "JAS_SI_EXPECTED_DATABASE_BRANCH": "feat/staging-one-time-agent-task-gate-v1",
        }, clear=True):
            matching = Settings.from_env()
        self.assertIs(matching.database_branch_metadata_parity, True)
        with patch.dict(os.environ, {
            "VERCEL_GIT_COMMIT_REF": "main",
            "JAS_SI_EXPECTED_DATABASE_BRANCH": "feat/staging-one-time-agent-task-gate-v1",
        }, clear=True):
            mismatching = Settings.from_env()
        self.assertIs(mismatching.database_branch_metadata_parity, False)

    def test_standalone_github_app_id_is_ignored_when_oauth_is_disabled(self) -> None:
        with patch.dict(os.environ, {"JAS_SI_GITHUB_APP_ID": "5818164"}, clear=True):
            settings = Settings.from_env()
        self.assertIsNone(settings.github_app_id)
        self.assertIsNone(settings.github_oauth_client_id)

    def test_github_capability_workload_identity_registry_is_optional(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings.from_env()
        self.assertIsNone(settings.github_capability_workload_identities)

    def test_github_capability_workload_identity_registry_is_loaded(self) -> None:
        import json
        fingerprint = "a" * 64
        env = {
            "JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES": json.dumps({
                fingerprint: {"principal_id": "worker-east-1", "role": "worker"}
            })
        }
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()
        self.assertIsNotNone(settings.github_capability_workload_identities)
        identity = settings.github_capability_workload_identities._identities[fingerprint]
        self.assertEqual(identity.principal_id, "worker-east-1")
        self.assertEqual(identity.role, "worker")

    def test_invalid_github_capability_workload_identity_config_fails_closed(self) -> None:
        invalid_values = [
            "{not-json",
            "[]",
            '{"' + ("z" * 64) + '":{"principal_id":"worker-east-1","role":"worker"}}',
            '{"' + ("a" * 64) + '":{"principal_id":"worker-east-1","role":"admin"}}',
            '{"' + ("a" * 64) + '":{"principal_id":"worker-east-1"}}',
        ]
        for value in invalid_values:
            with self.subTest(value=value), patch.dict(
                os.environ,
                {"JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES": value},
                clear=True,
            ):
                with self.assertRaises(ValueError):
                    Settings.from_env()

    def test_missing_anchor_credentials_are_allowed(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            settings = Settings.from_env()

        self.assertIsNone(settings.trusted_anchor_hmac_secret)
        self.assertIsNone(settings.trusted_anchor_provider_id)
        self.assertEqual(settings.environment, "development")

    def test_valid_anchor_credentials_are_loaded(self) -> None:
        secret = "test-secret-with-at-least-32-bytes-long"

        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_HMAC_SECRET": secret,
                "JAS_SI_TRUSTED_ANCHOR_PROVIDER_ID": "test-provider",
            },
            clear=True,
        ):
            settings = Settings.from_env()

        self.assertEqual(
            settings.trusted_anchor_hmac_secret,
            secret.encode("utf-8"),
        )
        self.assertEqual(
            settings.trusted_anchor_provider_id,
            "test-provider",
        )

    def test_short_secret_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_HMAC_SECRET": "too-short",
                "JAS_SI_TRUSTED_ANCHOR_PROVIDER_ID": "test-provider",
            },
            clear=True,
        ):
            with self.assertRaisesRegex(
                ValueError,
                "at least 32 UTF-8 bytes",
            ):
                Settings.from_env()

    def test_secret_without_provider_id_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_HMAC_SECRET":
                    "test-secret-with-at-least-32-bytes-long",
            },
            clear=True,
        ):
            with self.assertRaisesRegex(
                ValueError,
                "must be configured together",
            ):
                Settings.from_env()

    def test_provider_id_without_secret_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_PROVIDER_ID": "test-provider",
            },
            clear=True,
        ):
            with self.assertRaisesRegex(
                ValueError,
                "must be configured together",
            ):
                Settings.from_env()

    def test_provider_id_with_surrounding_whitespace_is_rejected(self) -> None:
        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_HMAC_SECRET":
                    "test-secret-with-at-least-32-bytes-long",
                "JAS_SI_TRUSTED_ANCHOR_PROVIDER_ID": " test-provider ",
            },
            clear=True,
        ):
            with self.assertRaisesRegex(
                ValueError,
                "surrounding whitespace",
            ):
                Settings.from_env()

    def test_secret_is_not_exposed_in_settings_repr(self) -> None:
        secret = "test-secret-with-at-least-32-bytes-long"

        with patch.dict(
            os.environ,
            {
                "JAS_SI_TRUSTED_ANCHOR_HMAC_SECRET": secret,
                "JAS_SI_TRUSTED_ANCHOR_PROVIDER_ID": "test-provider",
            },
            clear=True,
        ):
            settings = Settings.from_env()

        self.assertNotIn(secret, repr(settings))


    def test_vercel_environment_is_used_when_application_override_is_absent(self) -> None:
        with patch.dict(os.environ, {"VERCEL_ENV": "production"}, clear=True):
            settings = Settings.from_env()
        self.assertEqual(settings.environment, "production")

    def test_explicit_application_environment_overrides_vercel(self) -> None:
        with patch.dict(
            os.environ,
            {"JAS_SI_ENVIRONMENT": "test", "VERCEL_ENV": "production"},
            clear=True,
        ):
            settings = Settings.from_env()
        self.assertEqual(settings.environment, "test")

    def test_invalid_vercel_environment_is_rejected(self) -> None:
        with patch.dict(os.environ, {"VERCEL_ENV": "unknown"}, clear=True):
            with self.assertRaisesRegex(ValueError, "Invalid JAS_SI_ENVIRONMENT"):
                Settings.from_env()

    def test_valid_github_oauth_config_accepts_standard_client_id(self) -> None:
        import json

        key = b"0123456789abcdef0123456789abcdef"
        env = {
            "JAS_SI_GITHUB_OAUTH_CLIENT_ID": "Iv1.1234567890abcdef",
            "JAS_SI_GITHUB_OAUTH_CLIENT_SECRET": "gho-client-secret-test-0123456789",
            "JAS_SI_GITHUB_OAUTH_REDIRECT_URI": "https://jas-si.vercel.app/v1/github/oauth/callback",
            "JAS_SI_GITHUB_OAUTH_ENCRYPTION_KEYRING": json.dumps({
                "v1": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
            }),
            "JAS_SI_GITHUB_OAUTH_ACTIVE_KEY_VERSION": "v1",
            "JAS_SI_GITHUB_APP_ID": "5818164",
        }
        with patch.dict(os.environ, env, clear=True):
            settings = Settings.from_env()

        self.assertEqual(settings.github_oauth_client_id, "Iv1.1234567890abcdef")
        self.assertEqual(settings.github_oauth_encryption_keyring, {"v1": key})
        self.assertEqual(settings.github_oauth_active_key_version, "v1")
        self.assertEqual(settings.github_app_id, 5818164)




if __name__ == "__main__":
    unittest.main()
