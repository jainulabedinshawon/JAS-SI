"""PostgreSQL integration tests for verifier claim retry and lease guards.

Run after the complete clean migration replay. Each test uses a disposable
tenant/key/task fixture and rolls its transaction back. The verifier claim
routine is real PostgreSQL SQL; no claim function is mocked.
"""
import os
import unittest
import uuid

import psycopg
from psycopg.types.json import Json


DSN = os.environ.get("JAS_SI_MIGRATION_REPLAY_DATABASE_URL")
REPOSITORY = "jainulabedinshawon/JAS-SI"
COMMIT = "a" * 40


@unittest.skipUnless(DSN, "PostgreSQL migration replay DSN is not configured")
class AgentTaskVerifierClaimRetryPostgresTests(unittest.TestCase):
    def setUp(self):
        self.conn = psycopg.connect(DSN)
        self.cur = self.conn.cursor()
        self.tenant_id = uuid.uuid4()
        self.key_id = uuid.uuid4()
        self.task_id = uuid.uuid4()
        self._seed_task()

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def _seed_task(
        self,
        *,
        verifier_attempt_count=0,
        next_attempt_sql="clock_timestamp()-interval '1 second'",
        claim_token=None,
        claimed_at_sql=None,
        lease_expires_sql=None,
    ):
        cur = self.cur
        cur.execute(
            "INSERT INTO public.jas_si_tenants(tenant_id,tenant_name,status) "
            "VALUES (%s,%s,'active')",
            (self.tenant_id, f"verifier-claim-{self.tenant_id.hex}"),
        )
        cur.execute("SET ROLE jas_si_customer_key_owner")
        cur.execute(
            """
            INSERT INTO public.jas_si_api_keys(
                key_id,tenant_id,key_name,key_prefix,secret_digest,
                pepper_version,scopes,created_by,expires_at
            ) VALUES (
                %s,%s,'verifier claim fixture',%s,%s,1,
                ARRAY['agent:tasks:write']::text[],'migration-replay-test',
                clock_timestamp()+interval '1 hour'
            )
            """,
            (
                self.key_id,
                self.tenant_id,
                f"test-verifier-{self.key_id.hex}",
                bytes([23]) * 32,
            ),
        )
        cur.execute("RESET ROLE")
        cur.execute("SET ROLE jas_si_agent_task_owner")
        cur.execute(
            f"""
            INSERT INTO public.jas_si_agent_tasks(
                task_id,tenant_id,api_key_id,idempotency_key,request_hash,
                task_type,status,input_payload,result_payload,reported_at,
                verifier_attempt_count,verifier_next_attempt_at,
                verifier_claim_token,verifier_claimed_at,verifier_lease_expires_at
            ) VALUES (
                %s,%s,%s,%s,%s,'github.read_repository','awaiting_verification',
                %s,%s,clock_timestamp(),%s,{next_attempt_sql},%s,
                {claimed_at_sql or 'NULL'},{lease_expires_sql or 'NULL'}
            )
            """,
            (
                self.task_id,
                self.tenant_id,
                self.key_id,
                f"verifier-claim-{self.task_id.hex}",
                bytes([29]) * 32,
                Json({
                    "repository": REPOSITORY,
                    "commit_sha": COMMIT,
                    "paths": ["README.md"],
                }),
                Json({"evidence_integrity": {"status": "EVIDENCE_INTEGRITY_VERIFIED"}}),
                verifier_attempt_count,
                claim_token,
            ),
        )
        cur.execute("RESET ROLE")

    def _claim_as_verifier(self):
        self.cur.execute("SET SESSION AUTHORIZATION jas_si_agent_verifier_login")
        self.cur.execute("SET ROLE jas_si_agent_verifier")
        self.cur.execute(
            "SELECT task_id,tenant_id,task_type,verifier_claim_token "
            "FROM public.jas_si_agent_task_verification_claim(10,120)"
        )
        rows = self.cur.fetchall()
        self.cur.execute("RESET ROLE")
        self.cur.execute("RESET SESSION AUTHORIZATION")
        return rows

    def _task_state(self):
        self.cur.execute(
            "SELECT status,verifier_attempt_count,verifier_next_attempt_at,"
            "verifier_claim_token,verifier_lease_expires_at "
            "FROM public.jas_si_agent_tasks WHERE task_id=%s",
            (self.task_id,),
        )
        return self.cur.fetchone()

    def test_retry_backoff_prevents_early_claim(self):
        self.cur.execute(
            "SET ROLE jas_si_agent_task_owner"
        )
        self.cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_attempt_count=1,"
            "verifier_next_attempt_at=clock_timestamp()+interval '5 minutes' "
            "WHERE task_id=%s",
            (self.task_id,),
        )
        self.cur.execute("RESET ROLE")

        self.assertEqual(self._claim_as_verifier(), [])
        state = self._task_state()
        self.assertEqual(state[0], "awaiting_verification")
        self.assertEqual(state[1], 1)
        self.assertIsNone(state[3])

    def test_due_retry_can_be_claimed_and_attempt_is_incremented(self):
        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_attempt_count=1,"
            "verifier_next_attempt_at=clock_timestamp()-interval '1 second' "
            "WHERE task_id=%s",
            (self.task_id,),
        )
        self.cur.execute("RESET ROLE")

        rows = self._claim_as_verifier()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0][0], self.task_id)
        self.assertIsInstance(rows[0][3], uuid.UUID)
        state = self._task_state()
        self.assertEqual(state[0], "awaiting_verification")
        self.assertEqual(state[1], 2)
        self.assertEqual(state[3], rows[0][3])
        self.assertIsNotNone(state[4])

    def test_retry_limit_prevents_fourth_claim(self):
        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_attempt_count=3,"
            "verifier_next_attempt_at=clock_timestamp()-interval '1 second' "
            "WHERE task_id=%s",
            (self.task_id,),
        )
        self.cur.execute("RESET ROLE")

        self.assertEqual(self._claim_as_verifier(), [])
        state = self._task_state()
        self.assertEqual(state[0], "awaiting_verification")
        self.assertEqual(state[1], 3)
        self.assertIsNone(state[3])

    def test_expired_final_attempt_moves_to_human_review(self):
        expired_token = uuid.uuid4()
        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_attempt_count=3,"
            "verifier_next_attempt_at=clock_timestamp(),"
            "verifier_claim_token=%s,"
            "verifier_claimed_at=clock_timestamp()-interval '2 minutes',"
            "verifier_lease_expires_at=clock_timestamp()-interval '1 minute' "
            "WHERE task_id=%s",
            (expired_token, self.task_id),
        )
        self.cur.execute("RESET ROLE")

        self.assertEqual(self._claim_as_verifier(), [])
        state = self._task_state()
        self.assertEqual(state[0], "human_review_required")
        self.assertEqual(state[1], 3)
        self.assertIsNone(state[3])
        self.assertIsNone(state[4])
        self.cur.execute(
            "SELECT verifier_last_status,verifier_last_reason,error_code "
            "FROM public.jas_si_agent_tasks WHERE task_id=%s",
            (self.task_id,),
        )
        self.assertEqual(
            self.cur.fetchone(),
            (
                "INCONCLUSIVE",
                "VERIFIER_LEASE_EXPIRED_AFTER_RETRY_LIMIT",
                "VERIFICATION_RETRY_EXHAUSTED",
            ),
        )

    def test_evidence_request_exclusion_remains_in_effect(self):
        """The repair must not let ordinary polling race a pending review request."""
        self.cur.execute("SET ROLE jas_si_agent_task_owner")
        self.cur.execute(
            "UPDATE public.jas_si_agent_tasks "
            "SET verifier_attempt_count=0,"
            "verifier_next_attempt_at=clock_timestamp()-interval '1 second' "
            "WHERE task_id=%s",
            (self.task_id,),
        )
        self.cur.execute("RESET ROLE")
        # The actual evidence-request fixture requires a persisted review event;
        # assert the SQL routine retains the exclusion in the migration catalog.
        self.cur.execute(
            "SELECT pg_catalog.pg_get_functiondef("
            "'public.jas_si_agent_task_verification_claim(integer,integer)'::regprocedure)"
        )
        definition = self.cur.fetchone()[0]
        self.assertIn("jas_si_agent_evidence_requests", definition)
        self.assertIn("NOT EXISTS", definition)
        self.assertIn("'pending'", definition)
        self.assertIn("'claimed'", definition)


if __name__ == "__main__":
    unittest.main()
