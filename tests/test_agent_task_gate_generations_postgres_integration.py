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

    def test_closed_history_is_preserved_and_new_generations_are_allocated(self):
        api_key_id = uuid.uuid4()
        commit_sha = "a" * 40
        path = "docs/operations/staging-agent-batch-diagnostics.md"

        with self.conn.cursor() as cur:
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
                    OR (gate_id=3 AND state='closed' AND allowed_path=%s)
                    OR (gate_id=4 AND state='open' AND allowed_path=%s)
                )
                  FROM public.jas_si_agent_one_time_gate
                """,
                (path, path, path),
            )
            self.assertEqual(cur.fetchone(), (3, True))


if __name__ == "__main__":
    unittest.main()
