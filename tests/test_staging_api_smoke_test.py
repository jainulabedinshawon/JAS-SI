from tools.staging_api_smoke_test import EXPECTED_CHECKS, smoke_checks_succeeded


def _passing_checks():
    return [(name, True) for name in sorted(EXPECTED_CHECKS)]


def test_all_required_smoke_checks_must_pass():
    assert smoke_checks_succeeded(_passing_checks())


def test_missing_check_fails_closed():
    assert not smoke_checks_succeeded(_passing_checks()[:-1])


def test_duplicate_check_fails_closed():
    checks = _passing_checks()
    checks.append(checks[0])
    assert not smoke_checks_succeeded(checks)


def test_failed_check_fails_closed():
    checks = _passing_checks()
    checks[0] = (checks[0][0], False)
    assert not smoke_checks_succeeded(checks)


def test_execution_exception_fails_closed_even_if_remaining_checks_pass():
    assert not smoke_checks_succeeded(_passing_checks(), execution_error=True)