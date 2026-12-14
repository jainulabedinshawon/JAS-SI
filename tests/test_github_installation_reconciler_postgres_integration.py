"""PostgreSQL integration tests for GitHub Installation reconciliation fencing."""
from __future__ import annotations

import json
import os
import threading
import time
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor

import psycopg


DSN = os.environ.get("JAS_SI_MIGRATION_REPLAY_DATABASE_URL")


@unittest.skipUnless(DSN, "PostgreSQL migration replay DSN is not configured")
class GitHubInstallationReconcilerPostgresTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin_dsn = DSN
        cls.login_role = "jas_si_github_reconciler_test_" + uuid.uuid4().hex
        with psycopg.connect(cls.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                f'CREATE ROLE "{cls.login_role}" LOGIN NOINHERIT '
                "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            )
            cur.execute(
                f'GRANT jas_si_github_reconciler TO "{cls.login_role}" '
                "WITH ADMIN FALSE, INHERIT FALSE, SET TRUE"
            )

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "login_role", None):
            with psycopg.connect(cls.admin_dsn) as conn, conn.cursor() as cur:
                cur.execute(
                    f'REVOKE jas_si_github_reconciler FROM "{cls.login_role}"'
                )
                cur.execute(f'DROP ROLE "{cls.login_role}"')
        super().tearDownClass()

    def _reconciler_connection(self):
        conn = psycopg.connect(self.admin_dsn)
        with conn.cursor() as cur:
            cur.execute(f'SET SESSION AUTHORIZATION "{self.login_role}"')
            cur.execute("SET ROLE jas_si_github_reconciler")
        return conn

    def _fixture(self, *, repository=None):
        tenant_id = uuid.uuid4()
        account_id = uuid.uuid4()
        installation_id = (uuid.uuid4().int & ((1 << 62) - 1)) or 1
        repository_id = (uuid.uuid4().int & ((1 << 62) - 1)) or 2
        claim_id = uuid.uuid4()
        email = account_id.hex + "@example.test"

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO public.jas_si_tenants(tenant_id,tenant_name) VALUES (%s,%s)",
                (tenant_id, "reconciler-it-" + tenant_id.hex),
            )
            cur.execute(
                """INSERT INTO public.jas_si_customer_accounts(
                     account_id,tenant_id,email,email_normalized,organization_name
                   ) VALUES (%s,%s,%s,%s,%s)""",
                (account_id, tenant_id, email, email, "Reconciler Integration"),
            )
            cur.execute(
                """UPDATE public.jas_si_customer_accounts
                      SET status='active',email_verified_at=clock_timestamp()
                    WHERE account_id=%s""",
                (account_id,),
            )
            cur.execute(
                """INSERT INTO public.jas_si_github_installation_claims(
                     claim_id,installation_id,tenant_id,customer_account_id,
                     github_user_id,github_user_login,github_account_id,
                     github_account_login,github_account_type,app_id
                   ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    claim_id, installation_id, tenant_id, account_id,
                    123456, "test-user", 7654321, "test-org", "Organization", 4567,
                ),
            )
            if repository is not None:
                cur.execute(
                    """INSERT INTO public.jas_si_github_app_installations(
                         installation_id,tenant_id,account_login,status,verified_at
                       ) VALUES (%s,%s,%s,'active',clock_timestamp())""",
                    (installation_id, tenant_id, "test-org"),
                )
                cur.execute(
                    """INSERT INTO public.jas_si_github_app_installation_repositories(
                         installation_id,tenant_id,repository_full_name,status,verified_at,
                         github_repository_id,is_private
                       ) VALUES (%s,%s,%s,'active',clock_timestamp(),%s,true)""",
                    (installation_id, tenant_id, repository, repository_id),
                )
        return {
            "tenant_id": tenant_id,
            "account_id": account_id,
            "installation_id": installation_id,
            "repository_id": repository_id,
            "claim_id": claim_id,
        }

    def _claim(self, installation_id, lease_seconds=120):
        with self._reconciler_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT installation_id,attempt_count,claim_token,
                          lease_expires_at,reconcile_fence
                     FROM public.jas_si_github_installation_claim_pending(10,%s)
                    WHERE installation_id=%s""",
                (lease_seconds, installation_id),
            )
            row = cur.fetchone()
        self.assertIsNotNone(row, "expected pending Installation claim to be leased")
        return row

    def _apply(self, fixture, claim, repositories):
        with self._reconciler_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT claim_status,installation_status,repository_count
                     FROM public.jas_si_github_installation_reconcile_apply(
                       %s,%s,%s,%s,%s,%s,%s,false,false,%s::jsonb
                     )""",
                (
                    fixture["installation_id"], claim[2], claim[4],
                    4567, 7654321, "test-org", "Organization",
                    json.dumps(repositories),
                ),
            )
            return cur.fetchone()

    def test_reclaimed_fence_rejects_stale_apply_and_failure(self):
        fixture = self._fixture()
        first = self._claim(fixture["installation_id"])
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE public.jas_si_github_installation_claims
                      SET reconcile_lease_expires_at=clock_timestamp()-interval '1 second',
                          reconcile_next_attempt_at=clock_timestamp()-interval '1 second'
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
        second = self._claim(fixture["installation_id"])
        self.assertNotEqual(first[2], second[2])
        self.assertEqual(second[4], first[4] + 1)

        with self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState):
            self._apply(
                fixture, first,
                [{"id": str(fixture["repository_id"]), "full_name": "test-org/repo", "private": False}],
            )

        self.assertEqual(
            self._apply(
                fixture, second,
                [{"id": str(fixture["repository_id"]), "full_name": "test-org/repo", "private": False}],
            ),
            ("active", "active", 1),
        )
        with self._reconciler_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT public.jas_si_github_installation_reconcile_fail(
                     %s,%s,%s,'STALE_WORKER',5)""",
                (fixture["installation_id"], first[2], first[4]),
            )
            self.assertIs(cur.fetchone()[0], False)

    def test_case_only_repository_rename_updates_existing_row_in_place(self):
        fixture = self._fixture(repository="Org/Repo")
        claim = self._claim(fixture["installation_id"])
        result = self._apply(
            fixture, claim,
            [{
                "id": str(fixture["repository_id"]),
                "full_name": "org/repo",
                "private": False,
            }],
        )
        self.assertEqual(result, ("active", "active", 1))
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT repository_full_name,github_repository_id,is_private,status
                     FROM public.jas_si_github_app_installation_repositories
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
            rows = cur.fetchall()
        self.assertEqual(
            rows,
            [("org/repo", fixture["repository_id"], False, "active")],
        )

    def _assert_lease_expiry_after_lock_wait(self, *, apply):
        fixture = self._fixture()
        claim = self._claim(fixture["installation_id"])
        started = threading.Event()
        worker_pid = []
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/lock-wait",
            "private": False,
        }]

        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                """UPDATE public.jas_si_github_installation_claims
                      SET reconcile_lease_expires_at=clock_timestamp()+interval '0.8 seconds'
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
            cur.execute(
                """SELECT claim_id FROM public.jas_si_github_installation_claims
                    WHERE installation_id=%s FOR UPDATE""",
                (fixture["installation_id"],),
            )

            def blocked_call():
                with self._reconciler_connection() as conn, conn.cursor() as worker_cur:
                    worker_cur.execute("SELECT pg_backend_pid()")
                    worker_pid.append(worker_cur.fetchone()[0])
                    started.set()
                    if apply:
                        worker_cur.execute(
                            """SELECT * FROM public.jas_si_github_installation_reconcile_apply(
                                 %s,%s,%s,4567,7654321,'test-org','Organization',
                                 false,false,%s::jsonb)""",
                            (
                                fixture["installation_id"], claim[2], claim[4],
                                json.dumps(repositories),
                            ),
                        )
                        return "APPLIED"
                    worker_cur.execute(
                        """SELECT public.jas_si_github_installation_reconcile_fail(
                             %s,%s,%s,'LOCK_WAIT_EXPIRED',5)""",
                        (fixture["installation_id"], claim[2], claim[4]),
                    )
                    return worker_cur.fetchone()[0]

            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(blocked_call)
                self.assertTrue(started.wait(timeout=5), "worker did not start")
                deadline = time.monotonic() + 5
                waiting = False
                while time.monotonic() < deadline:
                    cur.execute(
                        """SELECT wait_event_type FROM pg_catalog.pg_stat_activity
                            WHERE pid=%s""",
                        (worker_pid[0],),
                    )
                    row = cur.fetchone()
                    if row and row[0] == "Lock":
                        waiting = True
                        break
                    time.sleep(0.02)
                self.assertTrue(waiting, "worker did not block on the locked claim row")

                deadline = time.monotonic() + 5
                expired = False
                while time.monotonic() < deadline:
                    cur.execute(
                        """SELECT reconcile_lease_expires_at<=clock_timestamp()
                             FROM public.jas_si_github_installation_claims
                            WHERE installation_id=%s""",
                        (fixture["installation_id"],),
                    )
                    expired = cur.fetchone()[0]
                    if expired:
                        break
                    time.sleep(0.02)
                self.assertTrue(expired, "lease did not expire while worker waited")
                locker.commit()

                if apply:
                    with self.assertRaises(psycopg.errors.ObjectNotInPrerequisiteState):
                        future.result(timeout=5)
                else:
                    self.assertIs(future.result(timeout=5), False)

    def test_apply_rechecks_lease_after_waiting_for_claim_row_lock(self):
        self._assert_lease_expiry_after_lock_wait(apply=True)

    def test_failure_rechecks_lease_after_waiting_for_claim_row_lock(self):
        self._assert_lease_expiry_after_lock_wait(apply=False)

    def test_repository_snapshot_apply_rolls_back_all_rows_on_late_invalid_entry(self):
        fixture = self._fixture()
        claim = self._claim(fixture["installation_id"])

        # The first repository is valid and is written before the second
        # entry fails bigint validation. The function call must remain atomic:
        # neither the Installation upsert nor the first repository may persist.
        repositories = [
            {
                "id": str(fixture["repository_id"]),
                "full_name": "test-org/valid-first",
                "private": False,
            },
            {
                "id": "9223372036854775808",
                "full_name": "test-org/invalid-late",
                "private": False,
            },
        ]
        with self.assertRaises(psycopg.errors.InvalidParameterValue):
            self._apply(fixture, claim, repositories)

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT count(*) FROM public.jas_si_github_app_installations
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute(
                """SELECT count(*) FROM public.jas_si_github_app_installation_repositories
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute(
                """SELECT status,reconcile_claim_token,reconcile_fence
                     FROM public.jas_si_github_installation_claims
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
            self.assertEqual(
                cur.fetchone(),
                ("pending_reconciliation", claim[2], claim[4]),
            )

    def _insert_processing_delivery(self, installation_id):
        delivery_id = "delivery-" + uuid.uuid4().hex
        webhook_token = uuid.uuid4()
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO public.jas_si_github_webhook_inbox(
                     delivery_id,event_name,action,installation_id,raw_body_sha256,
                     payload,status,attempt_count,processing_started_at,
                     lease_expires_at,lease_token
                   ) VALUES (%s,'installation','created',%s,%s,%s::jsonb,
                             'PROCESSING',1,clock_timestamp(),
                             clock_timestamp()+interval '120 seconds',%s)""",
                (
                    delivery_id, installation_id, b"w" * 32,
                    json.dumps({"action":"created","installation":{"id":installation_id}}),
                    webhook_token,
                ),
            )
        return delivery_id, webhook_token

    def _verified_ack(self, delivery_id, webhook_token, fixture, repositories, *, account_login="test-org"):
        with self._reconciler_connection() as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT public.jas_si_github_webhook_mark_processed_verified(
                     %s,%s,%s,4567,7654321,%s,'Organization',false,false,%s::jsonb
                   )""",
                (
                    delivery_id, webhook_token, fixture["installation_id"],
                    account_login, json.dumps(repositories),
                ),
            )
            return cur.fetchone()[0]

    def test_out_of_order_webhook_acknowledges_against_prior_authoritative_reconciliation(self):
        fixture = self._fixture(repository="test-org/repo")
        claim = self._claim(fixture["installation_id"])
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/repo",
            "private": True,
        }]
        self.assertEqual(
            self._apply(fixture, claim, repositories),
            ("active", "active", 1),
        )
        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])

        # The Installation claim was reconciled in an earlier worker cycle.
        # A later webhook can still be acknowledged only after a fresh exact
        # GitHub snapshot matches the database-owned state.
        self.assertIs(
            self._verified_ack(delivery_id, webhook_token, fixture, repositories),
            True,
        )
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status,processed_at,lease_token FROM public.jas_si_github_webhook_inbox WHERE delivery_id=%s",
                (delivery_id,),
            )
            status, processed_at, lease_token = cur.fetchone()
        self.assertEqual(status, "PROCESSED")
        self.assertIsNotNone(processed_at)
        self.assertIsNone(lease_token)

    def test_verified_webhook_ack_rejects_stale_repository_snapshot(self):
        fixture = self._fixture(repository="test-org/repo")
        claim = self._claim(fixture["installation_id"])
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/repo",
            "private": True,
        }]
        self._apply(fixture, claim, repositories)
        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])
        stale = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/old-name",
            "private": True,
        }]
        self.assertIs(
            self._verified_ack(delivery_id, webhook_token, fixture, stale),
            False,
        )
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status,lease_token FROM public.jas_si_github_webhook_inbox WHERE delivery_id=%s",
                (delivery_id,),
            )
            status, lease_token = cur.fetchone()
        self.assertEqual(status, "PROCESSING")
        self.assertEqual(lease_token, webhook_token)

    def test_snapshot_ack_rejects_consecutive_hyphens_in_account_and_repo_owner(self):
        fixture = self._fixture(repository="test-org/repo")
        claim = self._claim(fixture["installation_id"])
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/repo",
            "private": True,
        }]
        self._apply(fixture, claim, repositories)

        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])
        self.assertIs(
            self._verified_ack(
                delivery_id, webhook_token, fixture, repositories,
                account_login="test--org",
            ),
            False,
        )

        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])
        invalid_owner = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test--org/repo",
            "private": True,
        }]
        self.assertIs(
            self._verified_ack(delivery_id, webhook_token, fixture, invalid_owner),
            False,
        )

    def test_verified_webhook_ack_rejects_needs_review_claim(self):
        fixture = self._fixture(repository="test-org/repo")
        claim = self._claim(fixture["installation_id"])
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/repo",
            "private": True,
        }]
        self._apply(fixture, claim, repositories)
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """UPDATE public.jas_si_github_installation_claims
                      SET status='needs_review'
                    WHERE installation_id=%s""",
                (fixture["installation_id"],),
            )
        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])
        self.assertIs(
            self._verified_ack(delivery_id, webhook_token, fixture, repositories),
            False,
        )

    def test_verified_ack_rechecks_claim_after_concurrent_state_change(self):
        fixture = self._fixture(repository="test-org/repo")
        claim = self._claim(fixture["installation_id"])
        repositories = [{
            "id": str(fixture["repository_id"]),
            "full_name": "test-org/repo",
            "private": True,
        }]
        self._apply(fixture, claim, repositories)
        delivery_id, webhook_token = self._insert_processing_delivery(fixture["installation_id"])
        started = threading.Event()
        worker_pid = []

        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                """SELECT claim_id FROM public.jas_si_github_installation_claims
                    WHERE installation_id=%s FOR UPDATE""",
                (fixture["installation_id"],),
            )

            def acknowledge():
                with self._reconciler_connection() as conn, conn.cursor() as worker_cur:
                    worker_cur.execute("SELECT pg_backend_pid()")
                    worker_pid.append(worker_cur.fetchone()[0])
                    started.set()
                    worker_cur.execute(
                        """SELECT public.jas_si_github_webhook_mark_processed_verified(
                             %s,%s,%s,4567,7654321,'test-org','Organization',
                             false,false,%s::jsonb)""",
                        (
                            delivery_id, webhook_token, fixture["installation_id"],
                            json.dumps(repositories),
                        ),
                    )
                    return worker_cur.fetchone()[0]

            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(acknowledge)
                self.assertTrue(started.wait(timeout=5), "acknowledgement worker did not start")
                deadline = time.monotonic() + 5
                waiting = False
                while time.monotonic() < deadline:
                    cur.execute(
                        """SELECT wait_event_type FROM pg_catalog.pg_stat_activity
                            WHERE pid=%s""",
                        (worker_pid[0],),
                    )
                    row = cur.fetchone()
                    if row and row[0] == "Lock":
                        waiting = True
                        break
                    time.sleep(0.02)
                self.assertTrue(waiting, "acknowledgement did not lock the authoritative claim row")
                cur.execute(
                    """UPDATE public.jas_si_github_installation_claims
                          SET status='needs_review'
                        WHERE installation_id=%s""",
                    (fixture["installation_id"],),
                )
                locker.commit()
                self.assertIs(future.result(timeout=5), False)

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT status,lease_token FROM public.jas_si_github_webhook_inbox WHERE delivery_id=%s",
                (delivery_id,),
            )
            status, lease_token = cur.fetchone()
        self.assertEqual(status, "PROCESSING")
        self.assertEqual(lease_token, webhook_token)

    def test_reconciler_login_cannot_read_claim_tables_directly(self):
        fixture = self._fixture()
        with self._reconciler_connection() as conn, conn.cursor() as cur:
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cur.execute(
                    "SELECT installation_id FROM public.jas_si_github_installation_claims"
                )
            conn.rollback()
        self.assertIsNotNone(fixture["claim_id"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
