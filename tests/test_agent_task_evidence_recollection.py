from __future__ import annotations

import hashlib
import unittest
import uuid
from datetime import datetime, timezone
from threading import Event
from unittest.mock import Mock, patch

from jas_si_agent.agent_task_evidence_recollection import AgentTaskEvidenceRecollector
from jas_si_agent.agent_task_worker_store import AgentTaskLease
from jas_si_agent.github_capability_evidence import (
    BrokerGitHubEvidenceCollector,
    build_broker_github_repository_read_handler,
)
from jas_si_agent.github_task_verifier import PersistedTask, TaskVerificationDecision, WorkerTaskReport
from jas_si_agent.verification import VerificationStatus


TASK_ID = uuid.UUID("00000000-0000-0000-0000-000000000061")
TENANT_ID = uuid.UUID("00000000-0000-0000-0000-000000000062")
REQUEST_ID = uuid.UUID("00000000-0000-0000-0000-000000000063")
CLAIM_TOKEN = uuid.UUID("00000000-0000-0000-0000-000000000064")


def claimed_request():
    task = PersistedTask(
        task_id=TASK_ID,
        tenant_id=TENANT_ID,
        task_type="github.read_repository",
        input_payload={
            "repository": "owner/project",
            "commit_sha": "a" * 40,
            "paths": ["README.md"],
        },
        verifier_claim_token=CLAIM_TOKEN,
    )
    report = WorkerTaskReport(
        task_id=TASK_ID,
        claimed_success=True,
        result_payload={
            "task_type": "github.read_repository",
            "repository": "owner/project",
            "commit_sha": "a" * 40,
        },
    )
    return REQUEST_ID, task, report


class AgentTaskEvidenceRecollectorTests(unittest.TestCase):
    def test_verified_evidence_finalizes_only_the_evidence_request(self):
        store, collector = Mock(), Mock()
        store.claim_pending.return_value = [claimed_request()]
        decision = TaskVerificationDecision(
            status=VerificationStatus.VERIFIED_SUCCESS,
            reason="INDEPENDENT_GITHUB_COMMIT_AND_FILE_INTEGRITY_VERIFIED",
            task_id=TASK_ID,
        )
        with patch(
            "jas_si_agent.agent_task_evidence_recollection.verify_github_repository_task",
            return_value=decision,
        ) as verify:
            store.finalize_success.return_value = True
            result = AgentTaskEvidenceRecollector(
                store=store, collector=collector, batch_size=3,
            ).run_once()

        verify.assert_called_once()
        store.finalize_success.assert_called_once_with(
            request_id=REQUEST_ID, task=claimed_request()[1], decision=decision,
        )
        store.record_inconclusive.assert_not_called()
        self.assertEqual(result.scanned, 1)
        self.assertEqual(result.finalized, 1)
        self.assertEqual(result.inconclusive, 0)
        self.assertEqual(result.lost_claim, 0)

    def test_targeted_recollection_claims_only_requested_task(self):
        store, collector = Mock(), Mock()
        store.claim_targeted.return_value = [claimed_request()]
        store.record_inconclusive.return_value = "pending"
        decision = TaskVerificationDecision(
            status=VerificationStatus.INCONCLUSIVE,
            reason="INDEPENDENT_EVIDENCE_COLLECTION_FAILED",
            task_id=TASK_ID,
        )
        with patch(
            "jas_si_agent.agent_task_evidence_recollection.verify_github_repository_task",
            return_value=decision,
        ):
            result = AgentTaskEvidenceRecollector(
                store=store, collector=collector,
            ).run_once(task_id=TASK_ID)
        store.claim_targeted.assert_called_once_with(task_id=TASK_ID, lease_seconds=120)
        store.claim_pending.assert_not_called()
        self.assertEqual(result.scanned, 1)

    def test_targeted_recollection_rejects_wrong_task(self):
        store, collector = Mock(), Mock()
        request_id, task, report = claimed_request()
        wrong_task = PersistedTask(
            task_id=uuid.uuid4(), tenant_id=task.tenant_id,
            task_type=task.task_type, input_payload=task.input_payload,
            verifier_claim_token=task.verifier_claim_token,
        )
        store.claim_targeted.return_value = [(request_id, wrong_task, report)]
        with self.assertRaisesRegex(RuntimeError, "different task"):
            AgentTaskEvidenceRecollector(
                store=store, collector=collector,
            ).run_once(task_id=TASK_ID)
        store.claim_pending.assert_not_called()

    def test_inconclusive_evidence_never_calls_success_finalizer(self):
        store, collector = Mock(), Mock()
        store.claim_pending.return_value = [claimed_request()]
        decision = TaskVerificationDecision(
            status=VerificationStatus.INCONCLUSIVE,
            reason="INDEPENDENT_EVIDENCE_COLLECTION_FAILED",
            task_id=TASK_ID,
        )
        store.record_inconclusive.return_value = "pending"
        with patch(
            "jas_si_agent.agent_task_evidence_recollection.verify_github_repository_task",
            return_value=decision,
        ):
            result = AgentTaskEvidenceRecollector(
                store=store, collector=collector,
            ).run_once()

        store.record_inconclusive.assert_called_once_with(
            request_id=REQUEST_ID, task=claimed_request()[1],
            reason_code="INDEPENDENT_EVIDENCE_COLLECTION_FAILED",
        )
        store.finalize_success.assert_not_called()
        self.assertEqual(result.inconclusive, 1)
        self.assertEqual(result.finalized, 0)

    def test_lost_claim_is_not_reported_as_success_or_inconclusive(self):
        store, collector = Mock(), Mock()
        store.claim_pending.return_value = [claimed_request()]
        decision = TaskVerificationDecision(
            status=VerificationStatus.INCONCLUSIVE,
            reason="INDEPENDENT_EVIDENCE_COLLECTION_FAILED",
            task_id=TASK_ID,
        )
        store.record_inconclusive.return_value = None
        with patch(
            "jas_si_agent.agent_task_evidence_recollection.verify_github_repository_task",
            return_value=decision,
        ):
            result = AgentTaskEvidenceRecollector(store=store, collector=collector).run_once()
        self.assertEqual(result.lost_claim, 1)
        store.finalize_success.assert_not_called()

    def test_batch_size_is_bounded(self):
        for size in (0, 21, True, 1.5):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    AgentTaskEvidenceRecollector(
                        store=Mock(), collector=Mock(), batch_size=size,
                    )


class FakeBrokerClient:
    def __init__(self):
        self.calls = []

    def read_commit(self, **kwargs):
        self.calls.append(("commit", kwargs))
        return {
            "repository": "owner/private",
            "commit_sha": "a" * 40,
            "tree_sha": "b" * 40,
        }

    def read_file(self, **kwargs):
        self.calls.append(("file", kwargs))
        content = b"independent broker evidence\n"
        blob_sha = hashlib.sha1(
            b"blob " + str(len(content)).encode("ascii") + b"\0" + content
        ).hexdigest()
        return {
            "repository": "owner/private",
            "commit_sha": "a" * 40,
            "path": kwargs["path"],
            "blob_sha": blob_sha,
            "sha256": hashlib.sha256(content).hexdigest(),
            "content": content,
        }


class BrokerEvidenceRecollectionContractTests(unittest.TestCase):
    def test_recollection_requests_finalization_with_claim_bound_broker_evidence(self):
        broker = FakeBrokerClient()
        lease = AgentTaskLease(
            task_id=TASK_ID,
            tenant_id=TENANT_ID,
            task_type="github.read_repository",
            input_payload={
                "repository": "owner/private",
                "commit_sha": "a" * 40,
                "paths": ["README.md"],
            },
            attempt_count=1,
            max_attempts=3,
            lease_fence=7,
            lease_expires_at=datetime.now(timezone.utc),
        )
        handler = build_broker_github_repository_read_handler(broker)
        report = WorkerTaskReport(
            task_id=TASK_ID,
            claimed_success=True,
            result_payload=handler.execute(lease, Event()),
        )
        task = PersistedTask(
            task_id=TASK_ID,
            tenant_id=TENANT_ID,
            task_type="github.read_repository",
            input_payload=lease.input_payload,
            verifier_claim_token=CLAIM_TOKEN,
        )
        store = Mock()
        store.claim_pending.return_value = [(REQUEST_ID, task, report)]
        store.finalize_success.return_value = True
        collector = BrokerGitHubEvidenceCollector(
            collector_id="test-broker-recollector",
            broker_client=broker,
        )

        result = AgentTaskEvidenceRecollector(
            store=store, collector=collector, batch_size=1,
        ).run_once()

        self.assertEqual(result.finalized, 1)
        store.finalize_success.assert_called_once()
        decision = store.finalize_success.call_args.kwargs["decision"]
        self.assertEqual(decision.status, VerificationStatus.VERIFIED_SUCCESS)
        verifier_calls = [
            call for call in broker.calls if call[1].get("role") == "verifier"
        ]
        self.assertEqual(len(verifier_calls), 2)
        self.assertTrue(all(
            call[1].get("task_id") == TASK_ID
            and call[1].get("verifier_claim_token") == CLAIM_TOKEN
            for call in verifier_calls
        ))
        self.assertTrue(all(call[1].get("lease_fence") is None for call in verifier_calls))


if __name__ == "__main__":
    unittest.main()
