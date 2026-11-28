from __future__ import annotations

import os
import sys
import types
import unittest
from unittest.mock import patch

from jas_si_agent.config import Settings, load_github_capability_broker_settings


class GitHubCapabilityBrokerConfigTests(unittest.TestCase):
    def test_shared_settings_never_reads_generic_or_broker_private_key(self):
        with patch.dict(
            os.environ,
            {
                "JAS_SI_GITHUB_APP_ID": "not-an-integer",
                "JAS_SI_GITHUB_APP_PRIVATE_KEY_B64": "not-valid-base64",
                "JAS_SI_GITHUB_CAPABILITY_APP_ID": "also-invalid",
                "JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_B64": "also-invalid",
            },
            clear=True,
        ):
            settings = Settings.from_env()

        self.assertIsNone(settings.github_capability_app_id)
        self.assertIsNone(settings.github_capability_app_private_key_pem)
        self.assertIsNone(settings.github_capability_app_private_key_path)
        self.assertFalse(settings.github_capability_broker_enabled)

    def test_disabled_broker_does_not_decode_any_private_key(self):
        with patch.dict(
            os.environ,
            {
                "JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED": "false",
                "JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_B64": "malformed",
                "JAS_SI_GITHUB_APP_PRIVATE_KEY_B64": "malformed",
            },
            clear=True,
        ):
            settings = load_github_capability_broker_settings(Settings())

        self.assertFalse(settings.github_capability_broker_enabled)
        self.assertIsNone(settings.github_capability_app_private_key_pem)

    def test_broker_requires_dedicated_app_id_and_key_without_fallback(self):
        conninfo = types.ModuleType("psycopg.conninfo")
        conninfo.conninfo_to_dict = lambda _dsn: {"sslmode": "verify-full"}
        psycopg = types.ModuleType("psycopg")
        psycopg.conninfo = conninfo
        with patch.dict(sys.modules, {"psycopg": psycopg, "psycopg.conninfo": conninfo}):
            with patch.dict(
                os.environ,
                {
                    "JAS_SI_ENVIRONMENT": "preview",
                    "JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED": "true",
                    "JAS_SI_GITHUB_CAPABILITY_BROKER_DATABASE_URL": "postgresql://broker",
                    "JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES": '{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"principal_id":"worker.1","role":"worker"}}',
                    "JAS_SI_GITHUB_APP_ID": "5818164",
                    "JAS_SI_GITHUB_APP_PRIVATE_KEY_B64": "generic-key-must-not-be-used",
                },
                clear=True,
            ):
                with self.assertRaisesRegex(ValueError, "Dedicated GitHub Capability App ID"):
                    load_github_capability_broker_settings(Settings.from_env())

    def test_broker_accepts_only_dedicated_key_source(self):
        conninfo = types.ModuleType("psycopg.conninfo")
        conninfo.conninfo_to_dict = lambda _dsn: {"sslmode": "verify-full"}
        psycopg = types.ModuleType("psycopg")
        psycopg.conninfo = conninfo
        fake_decoder = types.ModuleType("jas_si_agent.github_app_tokens")
        fake_decoder.decode_github_app_private_key_b64 = lambda value: b"-----BEGIN PRIVATE KEY-----\n"
        with patch.dict(sys.modules, {
            "psycopg": psycopg,
            "psycopg.conninfo": conninfo,
            "jas_si_agent.github_app_tokens": fake_decoder,
        }):
            with patch.dict(
                os.environ,
                {
                    "JAS_SI_ENVIRONMENT": "preview",
                    "JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED": "true",
                    "JAS_SI_GITHUB_CAPABILITY_BROKER_DATABASE_URL": "postgresql://broker",
                    "JAS_SI_GITHUB_CAPABILITY_APP_ID": "5818164",
                    "JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_B64": "dedicated-key",
                    "JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES": '{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":{"principal_id":"worker.1","role":"worker"}}',
                },
                clear=True,
            ):
                settings = load_github_capability_broker_settings(Settings.from_env())

        self.assertTrue(settings.github_capability_broker_enabled)
        self.assertEqual(settings.github_capability_app_id, 5818164)
        self.assertEqual(settings.github_capability_app_private_key_pem, b"-----BEGIN PRIVATE KEY-----\n")


if __name__ == "__main__":
    unittest.main()
