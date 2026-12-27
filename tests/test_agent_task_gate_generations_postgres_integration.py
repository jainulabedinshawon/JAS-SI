"""PostgreSQL integration tests for append-only one-time Agent gate generations."""
import os
import unittest
import uuid

import psycopg


@unittest.skipUnless(
    os.environ.get("JAS_SI_MIGRATION_REPLAY_DATABASE_URL"),
    "PostgreSQL migration replay DSN is not configured",
)
class AgentGateGenerationPostgresTests(unittest.TestCase):
    def setUp(self):
        self.conn = psycopg.connect(os.environ["JAS_SI_MIGRATION_REPLAY_DATABASE_URL"])

    def tearDown(self):
        self.conn.rollback()
        self.conn.close()

    def _seed_eligible_api_key(self, cur):
        """Create a disposable key through its owner boundary for gate tests."""
        tenant_id = uuid.uuid4()
        api_key_id = uuid.uuid4()
        cur.execute("RESET ROLE")
        cur.execute(
            """
            INSERT INTO public.jas_si_tenants (tenant_id,tenant_name,status)
            VALUES (%s,%s,'active')
            """,
            (tenant_id, f"gate-replay-{tenant_id}"),
        )
        cur.execute("SET ROLE jas_si_customer_key_owner")
        cur.execute(
            """
            INSERT INTO public.jas_si_api_keys (
                key_id,tenant_id,key_name,key_prefix,secret_digest,
                pepper_version,scopes,created_by,expires_at
            ) VALUES (
                %s,%s,'migration replay gate fixture',%s,%s,
                1,ARRAY['agent:tasks:write']::text[],
                'migration-replay-test',clock_timestamp()+interval '1 hour'
            )
            """,
            (
                api_key_id,
                tenant_id,
                f"test-gate-{api_key_id.hex}",
                bytes([17]) * 32,
            ),
        )
        cur.execute("RESET ROLE")
        return api_key_id

    def test_closed_history_is_preserved_and_new_generations_are_allocated(self):
        commit_sha = "a" * 40
        path = "docs/operations/staging-agent-batch-diagnostics.md"

        with self.conn.cursor() as cur:
            api_key_id = self._seed_eligible_api_key(cur)
            cur.execute("SET ROLE jas_si_agent_task_owner")
            # Seed a historical closed generation to model an earlier Staging run.
            cur.execute(
                """
                INSERT INTO public.jas_si_agent_one_time_gate (
                    gate_id,state,expires_at,allowed_task_type,allowed_repository,
                    allowed_commit_sha,allowed_api_key_id,allowed_path,
                    closed_at,created_at
                ) VALUES (
                    1,'closed',clock_timestamp(),'github.read_repository',
                    'jainulabedinshawon/JAS-SI',%s,%s,%s,
                    clock_timestamp(),clock_timestamp()
                )
                """,
                (commit_sha, api_key_id, path),
            )
            cur.execute("RESET ROLE")
            cur.execute("SELECT pg_catalog.setval('public.jas_si_agent_one_time_gate_gate_id_seq',1,true)")
            cur.execute("SET ROLE jas_si_agent_task_owner")

            cur.execute(
                "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                (api_key_id, commit_sha, path),
            )
            self.assertIs(cur.fetchone()[0], True)

            cur.execute(
                "SELECT gate_id,state FROM public.jas_si_agent_one_time_gate ORDER BY gate_id"
            )
            self.assertEqual(cur.fetchall(), [(1, "closed"), (2, "open")])

            # A second open is denied while the current generation is active.
            with self.assertRaises(psycopg.Error) as duplicate:
                cur.execute(
                    "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                    (api_key_id, commit_sha, path),
                )
            self.assertEqual(duplicate.exception.sqlstate, "55000")
            self.conn.rollback()

        with self.conn.cursor() as cur:
            # The expected duplicate-open error rolled back the first fixture too.
            api_key_id = self._seed_eligible_api_key(cur)
            cur.execute("SET ROLE jas_si_agent_task_owner")
            # Re-seed after rollback and exercise the full open/close/new-open path.
            cur.execute(
                """
                INSERT INTO public.jas_si_agent_one_time_gate (
                    gate_id,state,expires_at,allowed_task_type,allowed_repository,
                    allowed_commit_sha,allowed_api_key_id,allowed_path,
                    closed_at,created_at
                ) VALUES (
                    1,'closed',clock_timestamp(),'github.read_repository',
                    'jainulabedinshawon/JAS-SI',%s,%s,%s,
                    clock_timestamp(),clock_timestamp()
                )
                """,
                (commit_sha, api_key_id, path),
            )
            cur.execute("RESET ROLE")
            cur.execute("SELECT pg_catalog.setval('public.jas_si_agent_one_time_gate_gate_id_seq',1,true)")
            cur.execute("SET ROLE jas_si_agent_task_owner")
            cur.execute(
                "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                (api_key_id, commit_sha, path),
            )
            self.assertIs(cur.fetchone()[0], True)
            cur.execute("SELECT public.jas_si_agent_one_time_gate_close()")
            self.assertIs(cur.fetchone()[0], True)
            cur.execute(
                "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                (api_key_id, commit_sha, path),
            )
            self.assertIs(cur.fetchone()[0], True)

            cur.execute(
                "SELECT gate_id,state FROM public.jas_si_agent_one_time_gate ORDER BY gate_id"
            )
            self.assertEqual(
                cur.fetchall(),
                [(1, "closed"), (2, "closed"), (3, "open")],
            )

            # Closed rows cannot be rewritten, even by the table owner.
            cur.execute("SAVEPOINT gate_closed_update")
            with self.assertRaises(psycopg.Error) as immutable:
                cur.execute(
                    """
                    UPDATE public.jas_si_agent_one_time_gate
                       SET allowed_path='tampered'
                     WHERE gate_id=1
                    """
                )
            self.assertEqual(immutable.exception.sqlstate, "55000")
            cur.execute("ROLLBACK TO SAVEPOINT gate_closed_update")

            # Run as the migration/session owner so the DELETE reaches the
            # ENABLE ALWAYS history trigger instead of failing at the ACL layer.
            cur.execute("SAVEPOINT gate_closed_delete")
            cur.execute("RESET ROLE")
            with self.assertRaises(psycopg.Error) as deleted:
                cur.execute(
                    "DELETE FROM public.jas_si_agent_one_time_gate WHERE gate_id=1"
                )
            self.assertEqual(deleted.exception.sqlstate, "55000")
            cur.execute("ROLLBACK TO SAVEPOINT gate_closed_delete")
            cur.execute("SET ROLE jas_si_agent_task_owner")

            # TRUNCATE must also be blocked by the ENABLE ALWAYS statement trigger.
            cur.execute("SAVEPOINT gate_truncate")
            cur.execute("RESET ROLE")
            with self.assertRaises(psycopg.Error) as truncate:
                cur.execute("TRUNCATE public.jas_si_agent_one_time_gate")
            self.assertEqual(truncate.exception.sqlstate, "55000")
            cur.execute("ROLLBACK TO SAVEPOINT gate_truncate")
            cur.execute("SET ROLE jas_si_agent_task_owner")

            cur.execute(
                """
                SELECT count(*),bool_and(
                    (gate_id=1 AND state='closed' AND allowed_path=%s)
                    OR (gate_id=2 AND state='closed' AND allowed_path=%s)
                    OR (gate_id=3 AND state='open' AND allowed_path=%s)
                )
                  FROM public.jas_si_agent_one_time_gate
                """,
                (path, path, path),
            )
            self.assertEqual(cur.fetchone(), (3, True))


    def test_expired_open_generation_is_closed_before_new_generation(self):
        commit_sha = "b" * 40
        path = "docs/operations/staging-agent-batch-diagnostics.md"
        with self.conn.cursor() as cur:
            api_key_id = self._seed_eligible_api_key(cur)
            cur.execute("SET ROLE jas_si_agent_task_owner")
            cur.execute(
                """
                INSERT INTO public.jas_si_agent_one_time_gate (
                    state,expires_at,allowed_task_type,allowed_repository,
                    allowed_commit_sha,allowed_api_key_id,allowed_path
                ) VALUES (
                    'open',clock_timestamp()-interval '1 minute',
                    'github.read_repository','jainulabedinshawon/JAS-SI',
                    %s,%s,%s
                ) RETURNING gate_id
                """,
                (commit_sha, api_key_id, path),
            )
            expired_gate_id = cur.fetchone()[0]
            cur.execute("RESET ROLE")
            cur.execute(
                "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                (api_key_id, commit_sha, path),
            )
            self.assertIs(cur.fetchone()[0], True)
            cur.execute(
                """
                SELECT gate_id,state,closed_at
                  FROM public.jas_si_agent_one_time_gate
                 ORDER BY gate_id
                """
            )
            rows = cur.fetchall()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0][0], expired_gate_id)
            self.assertEqual(rows[0][1], "closed")
            self.assertIsNotNone(rows[0][2])
            self.assertEqual(rows[1][1], "open")
            self.assertGreater(rows[1][0], expired_gate_id)

    def test_unexpired_open_generation_is_not_auto_closed(self):
        commit_sha = "c" * 40
        path = "docs/operations/staging-agent-batch-diagnostics.md"
        with self.conn.cursor() as cur:
            api_key_id = self._seed_eligible_api_key(cur)
            cur.execute("SET ROLE jas_si_agent_task_owner")
            cur.execute(
                """
                INSERT INTO public.jas_si_agent_one_time_gate (
                    state,expires_at,allowed_task_type,allowed_repository,
                    allowed_commit_sha,allowed_api_key_id,allowed_path
                ) VALUES (
                    'open',clock_timestamp()+interval '5 minutes',
                    'github.read_repository','jainulabedinshawon/JAS-SI',
                    %s,%s,%s
                )
                """,
                (commit_sha, api_key_id, path),
            )
            with self.assertRaises(psycopg.Error) as blocked:
                cur.execute(
                    "SELECT public.jas_si_agent_one_time_gate_open(%s,%s,%s,5)",
                    (api_key_id, commit_sha, path),
                )
            self.assertEqual(blocked.exception.sqlstate, "55000")
            self.conn.rollback()

    def test_gate_opener_requires_active_unexpired_task_write_key(self):
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT public.jas_si_agent_api_key_gate_eligible(k.key_id),
                       (k.status='active' AND k.revoked_at IS NULL
                        AND (k.expires_at IS NULL OR k.expires_at > pg_catalog.clock_timestamp())
                        AND k.scopes @> ARRAY['agent:tasks:write']::text[])
                  FROM public.jas_si_api_keys AS k
                 ORDER BY k.key_id
                """
            )
            for actual, expected in cur.fetchall():
                self.assertIs(actual, expected)
            cur.execute(
                "SELECT public.jas_si_agent_api_key_gate_eligible(%s)",
                (uuid.UUID("00000000-0000-0000-0000-000000000000"),),
            )
            self.assertIs(cur.fetchone()[0], False)


if __name__ == "__main__":
    unittest.main()
