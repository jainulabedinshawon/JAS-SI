"""PostgreSQL integration test: a forged Worker report never becomes success.

Run after the clean migration replay. Uses real Worker/Verifier SQL routines
and the real Python verification decision function. Only the independent
GitHub read is represented by a deterministic collector fixture.
"""
import hashlib
import os
import unittest
import uuid
from datetime import datetime, timezone

import psycopg
from psycopg.types.json import Json

from jas_si_agent.github_task_verifier import (
    CollectedGitHubEvidence,
    PersistedTask,
    WorkerTaskReport,
    verify_github_repository_task,
)
from jas_si_agent.verification import VerificationStatus


DSN = os.environ.get("JAS_SI_MIGRATION_REPLAY_DATABASE_URL")
REPOSITORY = "jainulabedinshawon/JAS-SI"
COMMIT = "a" * 40
TREE = "b" * 40
OBSERVED_BLOB = "c" * 40
OBSERVED_SHA256 = "d" * 64


class DeterministicIndependentCollector:
    """Deterministic stand-in for a fresh independent GitHub read."""

    def collect(self, *, tenant_id, repository, commit_sha, paths):
        canonical = (
            f"{repository}|{commit_sha}|{TREE}|"
            f"README.md:{OBSERVED_BLOB}:{OBSERVED_SHA256}"
        )
        return CollectedGitHubEvidence(
            collector_id="postgres-forged-report-independent-collector",
            collected_at=datetime.now(timezone.utc),
            repository=repository,
            commit_sha=commit_sha,
            tree_sha=TREE,
            files=({
                "path": "README.md",
                "blob_sha": OBSERVED_BLOB,
                "sha256": OBSERVED_SHA256,
                "size_bytes": 10,
                "integrity": "VERIFIED",
            },),
            content_digest=hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        )


def forged_worker_report():
    """Claims a different blob hash from the independently observed file."""
    return {
        "task_type": "github.read_repository",
        "repository": REPOSITORY,
        "commit_sha": COMMIT,
        "semantic_truth_verified": False,
        "evidence_integrity": {
            "status": "EVIDENCE_INTEGRITY_VERIFIED",
            "verification_scope": "github_commit_and_file_integrity",
            "repository": REPOSITORY,
            "commit_sha": COMMIT,
            "tree_sha": TREE,
            "files_verified": 1,
            "read_only": True,
            "semantic_truth_verified": False,
            "files": [{
                "path": "README.md",
                "blob_sha": "f" * 40,
                "sha256": OBSERVED_SHA256,
                "size_bytes": 10,
                "integrity": "VERIFIED",
            }],
        },
    }


@unittest.skipUnless(DSN, "PostgreSQL migration replay DSN is not configured")
class ForgedWorkerReportPostgresTests(unittest.TestCase):
    def setUp(self):
        self.conn = psycopg.connect(DSN)
        self.cur = self.conn.cursor()

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def _submit_claim_and_report(self):
        cur = self.cur
        tenant_id, key_id, task_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        digest = bytes([17]) * 32
        cur.execute(
            "INSERT INTO public.jas_si_tenants(tenant_id,tenant_name,status) "
            "VALUES (%s,%s,'active')",
            (tenant_id, f"forged-worker-{tenant_id.hex}"),
        )
        cur.execute("SET ROLE jas_si_customer_key_owner")
        cur.execute(
            """
            INSERT INTO public.jas_si_api_keys(
                key_id,tenant_id,key_name,key_prefix,secret_digest,
                pepper_version,scopes,created_by,expires_at
            ) VALUES (%s,%s,'forged Worker fixture',%s,%s,1,
                      ARRAY['agent:tasks:write']::text[],'forged-report-test',
                      clock_timestamp()+interval '1 hour')
            """,
            (key_id, tenant_id, f"test-forged-{key_id.hex}", digest),
        )
        cur.execute("RESET ROLE")

        # Seed only this disposable test task through the protected owner role.
        # The migration replay intentionally has no general task-create bypass.
        cur.execute("SET ROLE jas_si_agent_task_owner")
        cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET next_attempt_at=clock_timestamp()+interval '1 day' "
            "WHERE status='queued'"
        )
        cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_next_attempt_at=clock_timestamp()+interval '1 day' "
            "WHERE status='awaiting_verification'"
        )
        payload = Json({
            "repository": REPOSITORY,
            "commit_sha": COMMIT,
            "paths": ["README.md"],
        })
        cur.execute(
            """
            INSERT INTO public.jas_si_agent_tasks(
                task_id,tenant_id,api_key_id,idempotency_key,request_hash,
                task_type,status,input_payload,max_attempts,next_attempt_at
            ) VALUES (
                %s,%s,%s,%s,%s,'github.read_repository','queued',%s,3,
                clock_timestamp()-interval '1 second'
            )
            """,
            (
                task_id,tenant_id,key_id,f"forged-report-{task_id.hex}",
                hashlib.sha256(task_id.bytes).digest(),payload,
            ),
        )
        cur.execute("RESET ROLE")

        worker_id = uuid.uuid4()
        cur.execute("SET SESSION AUTHORIZATION jas_si_agent_worker_login")
        cur.execute("SET ROLE jas_si_agent_worker")
        cur.execute(
            "SELECT task_id,lease_fence "
            "FROM public.jas_si_agent_task_claim(%s,60)",
            (worker_id,),
        )
        claimed = cur.fetchone()
        self.assertIsNotNone(claimed)
        self.assertEqual(claimed[0], task_id)
        cur.execute(
            "SELECT public.jas_si_agent_task_report(%s,%s,%s,%s)",
            (worker_id, task_id, claimed[1], Json(forged_worker_report())),
        )
        self.assertIs(cur.fetchone()[0], True)
        cur.execute("RESET ROLE")
        cur.execute("RESET SESSION AUTHORIZATION")
        return task_id, tenant_id

    def _claim_verification(self, task_id):
        self.cur.execute("SET SESSION AUTHORIZATION jas_si_agent_verifier_login")
        self.cur.execute("SET ROLE jas_si_agent_verifier")
        self.cur.execute(
            "SELECT task_id,tenant_id,task_type,input_payload,result_payload,"
            "verifier_claim_token "
            "FROM public.jas_si_agent_task_verification_claim(20,120)"
        )
        rows = self.cur.fetchall()
        self.cur.execute("RESET ROLE")
        self.cur.execute("RESET SESSION AUTHORIZATION")
        return next((row for row in rows if row[0] == task_id), None)

    def _verify_and_record_inconclusive(self, row):
        task_id, tenant_id, task_type, input_payload, result_payload, token = row
        decision = verify_github_repository_task(
            PersistedTask(task_id, tenant_id, task_type, input_payload, token),
            WorkerTaskReport(task_id, True, result_payload),
            collector=DeterministicIndependentCollector(),
        )
        self.assertEqual(decision.status, VerificationStatus.INCONCLUSIVE)
        self.assertEqual(decision.reason, "WORKER_EVIDENCE_FILE_MISMATCH")

        self.cur.execute("SET SESSION AUTHORIZATION jas_si_agent_verifier_login")
        self.cur.execute("SET ROLE jas_si_agent_verifier")
        self.cur.execute(
            "SELECT public.jas_si_agent_task_verification_record_inconclusive("
            "%s,%s,%s,%s)",
            (task_id, tenant_id, token, decision.reason),
        )
        outcome = self.cur.fetchone()[0]
        self.cur.execute("RESET ROLE")
        self.cur.execute("RESET SESSION AUTHORIZATION")
        return outcome

    def _status(self, task_id):
        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "SELECT status::text,verifier_attempt_count "
            "FROM public.jas_si_agent_tasks WHERE task_id=%s",
            (task_id,),
        )
        row = self.cur.fetchone()
        self.cur.execute("RESET ROLE")
        return row

    def test_forged_report_reaches_human_review_without_verified_success(self):
        task_id, tenant_id = self._submit_claim_and_report()
        outcomes = []

        for attempt in range(3):
            row = self._claim_verification(task_id)
            self.assertIsNotNone(row, f"Verifier did not claim attempt {attempt + 1}")
            outcomes.append(self._verify_and_record_inconclusive(row))
            # Advance only this disposable fixture past its bounded backoff.
            self.cur.execute("SET ROLE jas_si_agent_task_owner")
            self.cur.execute(
                "UPDATE public.jas_si_agent_tasks "
                "SET verifier_next_attempt_at=clock_timestamp() "
                "WHERE task_id=%s",
                (task_id,),
            )
            self.cur.execute("RESET ROLE")

        self.assertEqual(
            outcomes,
            ["awaiting_verification", "awaiting_verification", "human_review_required"],
        )
        self.assertEqual(self._status(task_id), ("human_review_required", 3))
        self.assertIsNone(self._claim_verification(task_id))

        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "SELECT count(*) FROM public.jas_si_agent_evidence_records "
            "WHERE task_id=%s AND tenant_id=%s",
            (task_id, tenant_id),
        )
        self.assertEqual(self.cur.fetchone()[0], 0)
        self.cur.execute(
            "SELECT count(*) FROM public.jas_si_agent_evidence_records "
            "WHERE task_id=%s AND tenant_id=%s "
            "AND verification_status='VERIFIED_SUCCESS'",
            (task_id, tenant_id),
        )
        self.assertEqual(self.cur.fetchone()[0], 0)
        self.cur.execute("RESET ROLE")


if __name__ == "__main__":
    unittest.main()
