from __future__ import annotations

import unittest
import uuid
from unittest.mock import patch
from types import SimpleNamespace

from jas_si_agent.github_app_api import GitHubAppAPIError
from jas_si_agent.github_installation_reconciler import (
    ClaimedInstallation,
    ClaimedWebhook,
    PostgresGitHubInstallationReconciler,
    GitHubReconcilerSettings,
    main,
)


class FakeGitHub:
    def __init__(self, snapshot=None, error=None):
        self.snapshot_value = snapshot
        self.error = error
        self.calls = []

    def snapshot(self, *, installation_id):
        self.calls.append(installation_id)
        if self.error:
            raise self.error
        return self.snapshot_value


class FakeReconciler(PostgresGitHubInstallationReconciler):
    def __init__(self, github, *, state=("active", "active", 1), processed=True, failed=True):
        self._github = github
        self._events = (
            ClaimedWebhook(
                delivery_id="delivery-1",
                event_name="installation",
                action="created",
                installation_id=98765,
                attempt_count=1,
                claim_token=uuid.uuid4(),
            ),
        )
        self._state = state
        self._processed = processed
        self._failed = failed
        self.processed = []
        self.failed = []
        self.applied = []
        self.pending = (
            ClaimedInstallation(
                installation_id=98765, attempt_count=1, claim_token=uuid.uuid4(),
                lease_expires_at=None, reconcile_fence=1,
            ),
        )

    def claim_pending(self, *, limit=10, lease_seconds=120):
        return self.pending

    def mark_pending_failed(self, *, claim, error_code, retry_delay_seconds=60):
        self.pending_failed = (claim.installation_id, error_code, retry_delay_seconds)
        return True

    def claim(self, *, limit=10, lease_seconds=120):
        return self._events

    def apply_snapshot(self, *, installation_id, snapshot, claim_token, reconcile_fence):
        self.applied.append((installation_id, snapshot, claim_token, reconcile_fence))
        return self._state

    def mark_processed_verified(self, *, event, snapshot):
        # Model the SQL routine: an unverified snapshot does not acknowledge
        # the delivery and leaves its lease available for bounded retry.
        if self._state[0] not in {"active", "suspended", "revoked"}:
            return False
        if self._processed:
            self.processed.append((event.delivery_id, event.claim_token, snapshot))
            return True
        return False

    def mark_failed(self, *, delivery_id, error_code, claim_token, retry_delay_seconds=60):
        self.failed.append((delivery_id, error_code, retry_delay_seconds))
        return self._failed


class GitHubInstallationReconcilerTests(unittest.TestCase):
    def test_healthcheck_cli_validates_database_and_exits_without_polling(self):
        settings = GitHubReconcilerSettings(
            app_id=123456, private_key_pem=b"not-used-by-healthcheck",
            database_url="postgresql://redacted", poll_seconds=15,
        )
        reconciler = unittest.mock.Mock()
        with patch(
            "jas_si_agent.github_installation_reconciler.GitHubReconcilerSettings.from_env",
            return_value=settings,
        ), patch(
            "jas_si_agent.github_installation_reconciler.build_reconciler",
            return_value=reconciler,
        ):
            main(["--healthcheck"])
        reconciler.healthcheck.assert_called_once_with()
        reconciler.process_pending_claims.assert_not_called()
        reconciler.process_batch.assert_not_called()

    def test_webhook_is_only_a_wakeup_and_github_snapshot_is_applied(self):
        snapshot = SimpleNamespace(
            app_id=123456, account_id=7654321,
            account_login="jas-org", account_type="Organization",
            suspended=False, repositories=(),
        )
        github = FakeGitHub(snapshot=snapshot)
        reconciler = FakeReconciler(github)
        reconciler.process_pending_claims()
        result = reconciler.process_batch()
        self.assertEqual(github.calls, [98765, 98765])
        self.assertEqual(reconciler.applied[0][:2], (98765, snapshot))
        self.assertEqual(result, {
            "claimed": 1, "processed": 1, "retry": 0, "lease_lost": 0,
            "retry_recording_failed": 0,
        })
        self.assertEqual(len(reconciler.processed), 1)

    def test_missing_pending_claim_is_retried_not_marked_processed(self):
        github = FakeGitHub(snapshot=None)
        reconciler = FakeReconciler(github, state=("NO_CLAIM", "UNCHANGED", 0))
        reconciler.process_pending_claims()
        result = reconciler.process_batch()
        self.assertEqual(result["retry"], 1)
        self.assertEqual(result["processed"], 0)
        self.assertEqual(result["retry_recording_failed"], 0)
        self.assertEqual(reconciler.pending_failed[1], "UNEXPECTED_RECONCILIATION_STATE")
        self.assertEqual(reconciler.processed, [])

    def test_github_api_outage_is_retried_without_logging_provider_details(self):
        github = FakeGitHub(error=GitHubAppAPIError("sensitive provider body must not escape"))
        reconciler = FakeReconciler(github)
        reconciler.process_pending_claims()
        result = reconciler.process_batch()
        self.assertEqual(result["retry"], 1)
        self.assertEqual(result["retry_recording_failed"], 0)
        self.assertEqual(reconciler.pending_failed[1], "GITHUB_API_UNAVAILABLE")

    def test_pending_claims_are_reconciled_even_without_webhook_delivery(self):
        snapshot = SimpleNamespace(
            app_id=123456, account_id=7654321,
            account_login="jas-org", account_type="Organization",
            suspended=False, repositories=(),
        )
        github = FakeGitHub(snapshot=snapshot)
        reconciler = FakeReconciler(github)
        result = reconciler.process_pending_claims()
        self.assertEqual(github.calls, [98765])
        self.assertEqual(reconciler.applied[0][:2], (98765, snapshot))
        self.assertEqual(result, {"claimed": 1, "reconciled": 1, "needs_review": 0, "retry": 0, "lease_lost": 0, "retry_recording_failed": 0})

    def test_needs_review_is_reported_separately_from_successful_reconciliation(self):
        snapshot = SimpleNamespace(app_id=123456, account_id=7654321,
            account_login="jas-org", account_type="Organization",
            suspended=False, repositories=())
        reconciler = FakeReconciler(FakeGitHub(snapshot=snapshot),
            state=("needs_review", "active", 1))
        result = reconciler.process_pending_claims()
        self.assertEqual(result, {"claimed": 1, "reconciled": 0,
            "needs_review": 1, "retry": 0, "lease_lost": 0,
            "retry_recording_failed": 0})
        self.assertEqual(reconciler._last_reconciled_installations, set())

    def test_pending_claim_api_outage_is_left_for_bounded_retry(self):
        github = FakeGitHub(error=GitHubAppAPIError("secret provider response"))
        reconciler = FakeReconciler(github)
        result = reconciler.process_pending_claims()
        self.assertEqual(result, {"claimed": 1, "reconciled": 0, "needs_review": 0, "retry": 1, "lease_lost": 0, "retry_recording_failed": 0})
        self.assertEqual(reconciler.failed, [])
        self.assertEqual(reconciler.pending_failed[1], "GITHUB_API_UNAVAILABLE")

    def test_terminal_needs_review_claim_is_not_acknowledged_without_verified_snapshot(self):
        github = FakeGitHub(snapshot=None)
        reconciler = FakeReconciler(
            github, state=("needs_review", "UNCHANGED", 0)
        )
        reconciler.process_pending_claims()
        result = reconciler.process_batch()
        self.assertEqual(result, {
            "claimed": 1, "processed": 0, "retry": 1, "lease_lost": 0,
            "retry_recording_failed": 0,
        })
        self.assertEqual(reconciler.processed, [])
        self.assertEqual(reconciler.failed[0][1], "INSTALLATION_SNAPSHOT_NOT_VERIFIED")

    def test_expired_lease_is_not_reported_as_processed(self):
        github = FakeGitHub(snapshot=None)
        reconciler = FakeReconciler(
            github, state=("revoked", "revoked", 0), processed=False, failed=False
        )
        reconciler.process_pending_claims()
        result = reconciler.process_batch()
        self.assertEqual(result["lease_lost"], 1)
        self.assertEqual(result["retry_recording_failed"], 0)
        self.assertEqual(result["processed"], 0)



    def test_pending_retry_false_result_is_reported_as_lease_lost(self):
        class LostLeaseReconciler(FakeReconciler):
            def mark_pending_failed(self, *, claim, error_code, retry_delay_seconds=60):
                return False

        github = FakeGitHub(error=GitHubAppAPIError("provider unavailable"))
        reconciler = LostLeaseReconciler(github)
        result = reconciler.process_pending_claims()
        self.assertEqual(result["retry"], 0)
        self.assertEqual(result["lease_lost"], 1)
        self.assertEqual(result["retry_recording_failed"], 0)

    def test_pending_retry_recording_exception_does_not_abort_later_claims(self):
        class TwoClaimReconciler(FakeReconciler):
            def __init__(self, github):
                super().__init__(github)
                self.pending = (
                    self.pending[0],
                    ClaimedInstallation(
                        installation_id=98766, attempt_count=1,
                        claim_token=uuid.uuid4(), lease_expires_at=None,
                        reconcile_fence=2,
                    ),
                )
                self.retry_calls = 0

            def mark_pending_failed(self, *, claim, error_code, retry_delay_seconds=60):
                self.retry_calls += 1
                if self.retry_calls == 1:
                    raise RuntimeError("database acknowledgement unavailable")
                return True

        github = FakeGitHub(error=GitHubAppAPIError("provider unavailable"))
        reconciler = TwoClaimReconciler(github)
        result = reconciler.process_pending_claims()
        self.assertEqual(result["claimed"], 2)
        self.assertEqual(result["retry"], 1)
        self.assertEqual(result["retry_recording_failed"], 1)
        self.assertEqual(result["lease_lost"], 0)
        self.assertEqual(reconciler.retry_calls, 2)
        self.assertEqual(github.calls, [98765, 98766])


    def test_pending_generic_reconciliation_failure_ack_exception_does_not_abort_later_claims(self):
        class TwoClaimReconciler(FakeReconciler):
            def __init__(self, github):
                super().__init__(github)
                self.pending = (
                    self.pending[0],
                    ClaimedInstallation(
                        installation_id=98766, attempt_count=1,
                        claim_token=uuid.uuid4(), lease_expires_at=None,
                        reconcile_fence=2,
                    ),
                )
                self.apply_calls = 0
                self.retry_calls = 0

            def apply_snapshot(self, *, installation_id, snapshot, claim_token, reconcile_fence):
                self.apply_calls += 1
                if self.apply_calls == 1:
                    raise RuntimeError("sensitive internal detail")
                return ("active", "active", 1)

            def mark_pending_failed(self, *, claim, error_code, retry_delay_seconds=60):
                self.retry_calls += 1
                self.asserted_error_code = error_code
                raise RuntimeError("database acknowledgement unavailable")

        github = FakeGitHub(snapshot=SimpleNamespace(
            app_id=123456, account_id=7654321,
            account_login="jas-org", account_type="Organization",
            suspended=False, repositories=(),
        ))
        reconciler = TwoClaimReconciler(github)
        with self.assertLogs("jas_si_agent.github_installation_reconciler", level="WARNING") as captured:
            result = reconciler.process_pending_claims()
        self.assertEqual(result["claimed"], 2)
        self.assertEqual(result["reconciled"], 1)
        self.assertEqual(result["retry"], 0)
        self.assertEqual(result["retry_recording_failed"], 1)
        self.assertEqual(reconciler.asserted_error_code, "RECONCILIATION_FAILED")
        self.assertTrue(any("RuntimeError" in line for line in captured.output))
        self.assertFalse(any("sensitive internal detail" in line for line in captured.output))


    def test_webhook_retry_false_result_is_reported_as_lease_lost(self):
        class LostLeaseReconciler(FakeReconciler):
            def mark_failed(self, *, delivery_id, error_code, claim_token, retry_delay_seconds=60):
                return False

        github = FakeGitHub(error=GitHubAppAPIError("provider unavailable"))
        reconciler = LostLeaseReconciler(github)
        result = reconciler.process_batch()
        self.assertEqual(result["retry"], 0)
        self.assertEqual(result["lease_lost"], 1)
        self.assertEqual(result["retry_recording_failed"], 0)

    def test_webhook_retry_ack_exception_does_not_abort_later_events(self):
        class TwoEventReconciler(FakeReconciler):
            def __init__(self, github):
                super().__init__(github)
                first = self._events[0]
                self._events = (
                    first,
                    ClaimedWebhook(
                        delivery_id="delivery-2",
                        event_name="installation",
                        action="repositories_added",
                        installation_id=98766,
                        attempt_count=1,
                        claim_token=uuid.uuid4(),
                    ),
                )
                self.retry_calls = 0

            def mark_failed(self, *, delivery_id, error_code, claim_token, retry_delay_seconds=60):
                self.retry_calls += 1
                if self.retry_calls == 1:
                    raise RuntimeError("database acknowledgement unavailable")
                self.failed.append((delivery_id, error_code, retry_delay_seconds))
                return True

        github = FakeGitHub(error=GitHubAppAPIError("provider unavailable"))
        reconciler = TwoEventReconciler(github)
        result = reconciler.process_batch()
        self.assertEqual(result["claimed"], 2)
        self.assertEqual(result["retry"], 1)
        self.assertEqual(result["retry_recording_failed"], 1)
        self.assertEqual(result["lease_lost"], 0)
        self.assertEqual(reconciler.retry_calls, 2)
        self.assertEqual(github.calls, [98765, 98766])

if __name__ == "__main__":
    unittest.main(verbosity=2)
