from __future__ import annotations

import unittest

from jas_si_agent.config_identity_attestation import (
    api_key_pepper_fingerprint,
    build_staging_config_identity_attestation,
    read_neon_branch_id,
)


class FakeCursor:
    def __init__(self, branch_id):
        self.branch_id = branch_id
        self.statements = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, statement):
        self.statements.append(statement)

    def fetchone(self):
        return (self.branch_id,)


class FakeConnection:
    def __init__(self, branch_id):
        self.cursor_instance = FakeCursor(branch_id)
        self.closed = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.closed = True
        return False

    def cursor(self):
        return self.cursor_instance


class TestConfigIdentityAttestation(unittest.TestCase):
    def test_pepper_fingerprint_is_stable_and_does_not_return_secret(self):
        pepper = b"p" * 40
        fingerprint = api_key_pepper_fingerprint(pepper)
        self.assertEqual(fingerprint, api_key_pepper_fingerprint(pepper))
        self.assertEqual(len(fingerprint), 24)
        self.assertNotIn(pepper.decode(), fingerprint)
        self.assertNotEqual(
            fingerprint,
            api_key_pepper_fingerprint(b"q" * 40),
        )

    def test_missing_or_short_pepper_has_no_fingerprint(self):
        self.assertIsNone(api_key_pepper_fingerprint(None))
        self.assertIsNone(api_key_pepper_fingerprint(b"short"))

    def test_reads_only_validated_neon_branch_id_in_read_only_transaction(self):
        connection = FakeConnection("br-wandering-bonus-b32u1xg2")
        seen = []

        def connect(dsn, connect_timeout):
            seen.append((dsn, connect_timeout))
            return connection

        branch_id = read_neon_branch_id("postgresql://unused", connect)
        self.assertEqual(branch_id, "br-wandering-bonus-b32u1xg2")
        self.assertEqual(seen, [("postgresql://unused", 5)])
        self.assertEqual(connection.cursor_instance.statements, [
            "SET TRANSACTION READ ONLY",
            "SELECT current_setting('neon.branch_id', true)",
        ])
        self.assertTrue(connection.closed)

    def test_invalid_or_missing_branch_id_is_not_verified(self):
        for branch_id in (None, "", "not-a-neon-branch", "br-short"):
            with self.subTest(branch_id=branch_id):
                connection = FakeConnection(branch_id)
                self.assertIsNone(
                    read_neon_branch_id("postgresql://unused", lambda *a, **k: connection)
                )

    def test_matching_runtime_and_issuance_branch_and_pepper_is_verified(self):
        branch_id = "br-wandering-bonus-b32u1xg2"
        connections = iter([FakeConnection(branch_id), FakeConnection(branch_id)])
        seen_dsns = []

        def connect(dsn, connect_timeout):
            seen_dsns.append(dsn)
            return next(connections)

        result = build_staging_config_identity_attestation(
            runtime_database_url="runtime-dsn",
            issuance_database_url="issuance-dsn",
            api_key_pepper=b"p" * 40,
            expected_branch_id=branch_id,
            connect=connect,
        )
        self.assertEqual(result["status"], "VERIFIED")
        self.assertTrue(result["branches_match"])
        self.assertTrue(result["runtime_matches_expected"])
        self.assertTrue(result["issuance_matches_expected"])
        self.assertEqual(seen_dsns, ["runtime-dsn", "issuance-dsn"])
        self.assertEqual(result["pepper_usage"], "one_shared_api_process_setting")

    def test_branch_mismatch_fails(self):
        connections = iter([
            FakeConnection("br-runtime-branch-123456"),
            FakeConnection("br-issuance-branch-123456"),
        ])
        result = build_staging_config_identity_attestation(
            runtime_database_url="runtime-dsn",
            issuance_database_url="issuance-dsn",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-expected-branch-123456",
            connect=lambda *a, **k: next(connections),
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertFalse(result["runtime_matches_expected"])
        self.assertFalse(result["issuance_matches_expected"])
        self.assertFalse(result["branches_match"])

    def test_connection_errors_are_collapsed_without_sensitive_details(self):
        def fail_with_secret(*args, **kwargs):
            raise RuntimeError("postgresql://user:password@host/private")

        result = build_staging_config_identity_attestation(
            runtime_database_url="runtime-dsn",
            issuance_database_url="issuance-dsn",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-expected-branch-123456",
            connect=fail_with_secret,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertNotIn("password", repr(result))
        self.assertNotIn("private", repr(result))
        self.assertTrue(result["runtime_read_failed"])
        self.assertTrue(result["issuance_read_failed"])

    def test_missing_expected_branch_fails_closed_without_connecting(self):
        def forbidden_connect(*args, **kwargs):
            self.fail("database connection must not be attempted")

        result = build_staging_config_identity_attestation(
            runtime_database_url="runtime-dsn",
            issuance_database_url="issuance-dsn",
            api_key_pepper=b"p" * 40,
            expected_branch_id=None,
            connect=forbidden_connect,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["reason"], "expected_branch_id_missing_or_invalid")


if __name__ == "__main__":
    unittest.main()
