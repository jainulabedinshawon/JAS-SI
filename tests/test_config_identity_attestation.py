from __future__ import annotations

import unittest

from jas_si_agent.config_identity_attestation import (
    api_key_pepper_fingerprint,
    build_staging_config_identity_attestation,
    neon_endpoint_id_from_dsn,
    resolve_neon_endpoint_branch_id,
)


class FakeResponse:
    def __init__(self, payload, status=200):
        self.payload = payload
        self.status = status

    def raise_for_status(self):
        if self.status >= 400:
            raise RuntimeError("provider error containing secret-like details")

    def json(self):
        return self.payload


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
        self.assertIsNone(neon_endpoint_id_from_dsn("postgresql://user:secret@ep-cool-darkness-a5b6c7d8.attacker.example/db"))
        self.assertIsNone(neon_endpoint_id_from_dsn("https://user:secret@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db"))
        self.assertIsNone(neon_endpoint_id_from_dsn("not a uri"))

    def test_control_plane_resolves_endpoint_to_branch_with_get_only(self):
        seen = []

        def fake_get(url, **kwargs):
            seen.append((url, kwargs))
            return FakeResponse({"endpoint": {
                "id": "ep-cool-darkness-a5b6c7d8",
                "project_id": "odd-violet-93299575",
                "branch_id": "br-wandering-bonus-b32u1xg2",
            }})

        branch_id = resolve_neon_endpoint_branch_id(
            project_id="odd-violet-93299575",
            endpoint_id="ep-cool-darkness-a5b6c7d8",
            api_key="test-token",
            get=fake_get,
        )
        self.assertEqual(branch_id, "br-wandering-bonus-b32u1xg2")
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0][0].endswith(
            "/projects/odd-violet-93299575/endpoints/ep-cool-darkness-a5b6c7d8"
        ))
        self.assertEqual(seen[0][1]["headers"]["Authorization"], "Bearer test-token")
        self.assertFalse(seen[0][1]["follow_redirects"])

    def test_rejects_control_plane_endpoint_or_project_mismatch(self):
        def fake_get(url, **kwargs):
            return FakeResponse({"endpoint": {
                "id": "ep-other-endpoint-a1b2c3d4",
                "project_id": "odd-violet-93299575",
                "branch_id": "br-wandering-bonus-b32u1xg2",
            }})

        self.assertIsNone(resolve_neon_endpoint_branch_id(
            project_id="odd-violet-93299575",
            endpoint_id="ep-cool-darkness-a5b6c7d8",
            api_key="test-token",
            get=fake_get,
        ))

    def test_missing_credentials_or_invalid_ids_do_not_call_provider(self):
        def forbidden_get(*args, **kwargs):
            self.fail("provider must not be called without validated inputs")

        self.assertIsNone(resolve_neon_endpoint_branch_id(
            project_id="bad project", endpoint_id="ep-cool-darkness-a5b6c7d8",
            api_key="token", get=forbidden_get,
        ))
        self.assertIsNone(resolve_neon_endpoint_branch_id(
            project_id="odd-violet-93299575", endpoint_id="ep-cool-darkness-a5b6c7d8",
            api_key=None, get=forbidden_get,
        ))

    def test_matching_control_plane_branches_and_pepper_are_verified(self):
        def fake_get(url, **kwargs):
            endpoint_id = url.rsplit("/", 1)[-1]
            return FakeResponse({"endpoint": {
                "id": endpoint_id,
                "project_id": "odd-violet-93299575",
                "branch_id": "br-wandering-bonus-b32u1xg2",
            }})

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8-pooler.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-token",
            get=fake_get,
        )
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["branch_identity_status"], "VERIFIED")
        self.assertTrue(result["branches_match"])
        self.assertFalse(result["database_probe_performed"])
        self.assertTrue(result["neon_control_plane_api_called"])

    def test_control_plane_branch_mismatch_fails_closed(self):
        def fake_get(url, **kwargs):
            endpoint_id = url.rsplit("/", 1)[-1]
            branch_id = (
                "br-runtime-branch-123456"
                if endpoint_id == "ep-cool-darkness-a5b6c7d8"
                else "br-issuance-branch-123456"
            )
            return FakeResponse({"endpoint": {
                "id": endpoint_id,
                "project_id": "odd-violet-93299575",
                "branch_id": branch_id,
            }})

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-warm-sunset-a1b2c3d4.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-runtime-branch-123456",
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-token",
            get=fake_get,
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertFalse(result["branches_match"])

    def test_known_runtime_branch_mismatch_fails_even_if_issuance_unavailable(self):
        def fake_get(url, **kwargs):
            return FakeResponse({"endpoint": {
                "id": "ep-cool-darkness-a5b6c7d8",
                "project_id": "odd-violet-93299575",
                "branch_id": "br-runtime-branch-123456",
            }})

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-warm-sunset-a1b2c3d4.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-token",
            get=fake_get,
        )
        self.assertEqual(result["status"], "FAILED")
        self.assertEqual(result["branch_identity_status"], "FAILED")
        self.assertIsNone(result["issuance_branch_id"])

    def test_control_plane_call_flag_is_false_when_inputs_prevent_request(self):
        def forbidden_get(*args, **kwargs):
            self.fail("provider must not be called for an invalid DSN")

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@db.example.com/db",
            issuance_database_url=None,
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            neon_project_id="odd-violet-93299575",
            neon_api_key="configured-token",
            get=forbidden_get,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertFalse(result["neon_control_plane_api_called"])

    def test_provider_error_is_not_disclosed(self):
        def fail_get(*args, **kwargs):
            raise RuntimeError("https://secret-user:secret-pass@host")

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            api_key_pepper=b"p" * 40,
            expected_branch_id="br-wandering-bonus-b32u1xg2",
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-token",
            get=fail_get,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertTrue(result["neon_control_plane_api_called"])
        self.assertNotIn("secret-pass", repr(result))
        self.assertNotIn("secret-user", repr(result))

    def test_missing_expected_branch_remains_not_verified(self):
        def fake_get(url, **kwargs):
            endpoint_id = url.rsplit("/", 1)[-1]
            return FakeResponse({"endpoint": {
                "id": endpoint_id,
                "project_id": "odd-violet-93299575",
                "branch_id": "br-wandering-bonus-b32u1xg2",
            }})

        result = build_staging_config_identity_attestation(
            runtime_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            issuance_database_url="postgresql://u:p@ep-cool-darkness-a5b6c7d8.us-east-2.aws.neon.tech/db",
            api_key_pepper=None,
            expected_branch_id=None,
            neon_project_id="odd-violet-93299575",
            neon_api_key="test-token",
            get=fake_get,
        )
        self.assertEqual(result["status"], "NOT_VERIFIED")
        self.assertEqual(result["api_key_pepper_status"], "MISSING_OR_INVALID")


if __name__ == "__main__":
    unittest.main()
