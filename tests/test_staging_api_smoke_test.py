import unittest

from tools.staging_api_smoke_test import (
    EXPECTED_CHECKS,
    cleanup_privileges_sufficient,
    smoke_checks_succeeded,
)


class StagingApiSmokeFailClosedTests(unittest.TestCase):
    def passing_checks(self):
        return [(name, True) for name in sorted(EXPECTED_CHECKS)]

    def test_all_required_smoke_checks_must_pass(self):
        self.assertTrue(smoke_checks_succeeded(self.passing_checks()))

    def test_missing_check_fails_closed(self):
        self.assertFalse(smoke_checks_succeeded(self.passing_checks()[:-1]))

    def test_duplicate_check_fails_closed(self):
        checks = self.passing_checks()
        checks.append(checks[0])
        self.assertFalse(smoke_checks_succeeded(checks))

    def test_failed_check_fails_closed(self):
        checks = self.passing_checks()
        checks[0] = (checks[0][0], False)
        self.assertFalse(smoke_checks_succeeded(checks))

    def test_execution_exception_fails_closed_even_if_remaining_checks_pass(self):
        self.assertFalse(
            smoke_checks_succeeded(self.passing_checks(), execution_error=True)
        )

    def test_cleanup_preflight_requires_both_update_columns(self):
        self.assertTrue(cleanup_privileges_sufficient(True, True))
        self.assertFalse(cleanup_privileges_sufficient(True, False))
        self.assertFalse(cleanup_privileges_sufficient(False, True))
        self.assertFalse(cleanup_privileges_sufficient(False, False))
        self.assertFalse(cleanup_privileges_sufficient(None, True))


if __name__ == "__main__":
    unittest.main()
