from __future__ import annotations

import unittest

from jas_si_agent.config_identity_attestation import (
    api_key_pepper_fingerprint,
    build_staging_config_identity_attestation,
    neon_endpoint_id_from_dsn,
)


class TestConfigIdentityAttestation(unittest.TestCase):
    def test_pepper_fingerprint_is_stable_and_domain_separated(self):
        pepper = b"p" * 40
        fingerprint = api_key_pepper_fingerprint(pepper)
        self.assertEqual(fingerprint, api_key_pepper_fingerprint(pepper))
        self.assertEqual(len(fingerprint), 24)
        self.assertNotIn(pepper.decode(), fingerprint)
        self.assertNotEqual(fingerprint, api_key_pepper_fingerprint(b"q" * 40))

    def test_missing_or_short_pepper_has_no_fingerprint(self):
        self.assertIsNone(api_key_pepper_fingerprint(None))
        self.assertIsNone(api_key_pepper_fingerprint(b"short"))

    def test_extracts_neon_endpoint_id_without_exposing_dsn(self):
        self.assertEqual(
            neon_endpoint_id_from_dsn(
                "postgresql://user:secret@ep-cool-darkness-a5b6c7d8-pooler.us-east-2.aws.neon.tech/db"
            ),
            "ep-cool-darkness-a5b6c7d8",
        )
        self.assertIsNone(neon_endpoint_id_from_dsn("postgresql://user:secret@db.example.com/db"))
        self.assertIsNone(neon_endpoint_id_from_dsn("not a uri"))

    def test_endpoint_expectations_are_compared_but_branch_stays_not_verified(self):
        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8-pooler.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            expected_runtime_endpoint_id="ep-cool-darkness-a5b6c7d8",
            expected_issuance_endpoint_id="ep-cool-darkness-a5b6c7d8",
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["endpoint_identity_status"], "VERIFIED")
        self.assertEqual(result["branch_identity_status"], "NOT_VERIFIED")
        self.assertIsNone(result["runtime_branch_id"])
        self.assertIsNone(result["branches_match"])
        self.assertTrue(result["api_key_pepper_fingerprint"])
        self.assertFalse(result["database_probe_performed"])
        self.assertFalse(result["neon_control_plane_api_called"])

    def test_endpoint_mismatch_is_failed_without_promoting_branch_status(self):
        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-warm-sunset-a1b2c3d4.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            expected_runtime_endpoint_id="ep-cool-darkness-a5b6c7d8",
            expected_issuance_endpoint_id="ep-cool-darkness-a5b6c7d8",
        )
        self.assertEqual(result["endpoint_identity_status"], "FAILED")
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["branch_identity_status"], "NOT_VERIFIED")

    def test_missing_endpoint_expectations_remain_not_verified(self):
        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url=None,
            api_key_pepper=None,
            expected_branch_id=None,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["endpoint_identity_status"], "NOT_VERIFIED")
        self.assertEqual(result["api_key_pepper_status"], "MISSING_OR_INVALID")
        self.assertIsNone(result["expected_branch_id"])


if __name__ == "__main__":
    unittest.main()
