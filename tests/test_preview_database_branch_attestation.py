"""Tests for preview database identity pinning and pepper parity attestation."""
import unittest

from jas_si_agent.api import (
    _EXPECTED_STAGING_NEON_BRANCH_ID,
    _preview_database_branch_attestation,
)


class PreviewDatabaseBranchAttestationTests(unittest.TestCase):
    def test_both_connections_must_match_the_pinned_staging_branch(self):
        result = _preview_database_branch_attestation(
            _EXPECTED_STAGING_NEON_BRANCH_ID,
            _EXPECTED_STAGING_NEON_BRANCH_ID,
        )
        self.assertTrue(result["database_branch_match"])
        self.assertTrue(result["expected_staging_branch_match"])
        self.assertEqual(
            result["expected_staging_database_branch_id"],
            _EXPECTED_STAGING_NEON_BRANCH_ID,
        )

    def test_matching_wrong_branch_is_not_accepted_as_staging(self):
        wrong = "br-another-staging-branch"
        result = _preview_database_branch_attestation(wrong, wrong)
        self.assertTrue(result["database_branch_match"])
        self.assertFalse(result["expected_staging_branch_match"])

    def test_one_wrong_connection_fails_expected_branch_attestation(self):
        result = _preview_database_branch_attestation(
            _EXPECTED_STAGING_NEON_BRANCH_ID,
            "br-unexpected-branch",
        )
        self.assertFalse(result["database_branch_match"])
        self.assertFalse(result["expected_staging_branch_match"])

    def test_missing_expected_branch_fails_closed(self):
        result = _preview_database_branch_attestation(
            _EXPECTED_STAGING_NEON_BRANCH_ID,
            _EXPECTED_STAGING_NEON_BRANCH_ID,
            expected_branch="",
        )
        self.assertTrue(result["database_branch_match"])
        self.assertFalse(result["expected_staging_branch_match"])


if __name__ == "__main__":
    unittest.main()
