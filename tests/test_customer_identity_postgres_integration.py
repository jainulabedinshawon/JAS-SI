"""PostgreSQL integration tests for standalone customer identity."""
from __future__ import annotations

import os
import sys
import unittest
import uuid
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

DATABASE_URL = os.getenv("JAS_SI_TEST_DATABASE_URL")
try:
    import psycopg
    from psycopg.conninfo import make_conninfo
except ImportError:
    psycopg = None
    make_conninfo = None

from jas_si_agent.api_key_registry import PostgresApiKeyRegistry
from jas_si_agent.customer_rate_limit import (
    CustomerRateLimitError,
    PostgresCustomerRateLimiter,
)
from jas_si_agent.customer_identity import (
    CustomerIdentityConflict,
    CustomerIdentityError,
    PostgresCustomerIdentityStore,
)


@unittest.skipUnless(
    DATABASE_URL and psycopg is not None,
    "PostgreSQL integration database is not configured",
)
class TestPostgresCustomerIdentity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.admin_dsn = DATABASE_URL
        with psycopg.connect(cls.admin_dsn) as conn, conn.cursor() as cur:
            for role in (
                "jas_si_customer_runtime",
                "jas_si_runtime",
                "jas_si_provisioner",
            ):
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (role,))
                if cur.fetchone() is None:
                    cur.execute(f'CREATE ROLE "{role}" NOLOGIN')
            # Match Neon migration execution: the bootstrap connection is
            # administrative, while migrations execute as the non-superuser DB
            # owner. RESET ROLE within SQL must return to neondb_owner.
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname='neondb_owner'")
            if cur.fetchone() is None:
                cur.execute("CREATE ROLE neondb_owner NOLOGIN CREATEDB CREATEROLE")
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname='cloud_admin'")
            if cur.fetchone() is None:
                cur.execute("CREATE ROLE cloud_admin LOGIN SUPERUSER CREATEDB CREATEROLE")
            else:
                # Neon staging confirms cloud_admin is the managed superuser
                # grantor. Reconcile a role left by earlier shared CI suites
                # to that exact provider role model before creating grants.
                cur.execute(
                    "ALTER ROLE cloud_admin WITH LOGIN SUPERUSER CREATEDB CREATEROLE"
                )
            cur.execute("ALTER SCHEMA public OWNER TO neondb_owner")
            cur.execute("SELECT pg_catalog.format('ALTER DATABASE %I OWNER TO neondb_owner', current_database())")
            cur.execute(cur.fetchone()[0])
            # Earlier integration suites share this CI database and may have
            # created platform tables as their own connection role. The clean
            # migration fixture must own every pre-existing table it replays;
            # otherwise CREATE INDEX / ALTER TABLE fails before the migration
            # under test is reached. This is test-only fixture normalization.
            for table in (
                "jas_si_tenants", "jas_si_api_keys", "jas_si_api_key_provisioning_runs",
                "jas_si_usage_events", "jas_si_customer_accounts",
                "jas_si_customer_auth_tokens", "jas_si_customer_sessions",
                "jas_si_customer_rate_limits", "jas_si_audit_chain_state",
                "jas_si_audit_events",
            ):
                cur.execute(
                    f'ALTER TABLE IF EXISTS public."{table}" OWNER TO neondb_owner'
                )
            cur.execute("ALTER TABLE IF EXISTS public.jas_si_audit_chain_state OWNER TO neondb_owner")
            cur.execute("SELECT pg_catalog.to_regprocedure('public.jas_si_reject_usage_event_mutation()')")
            if cur.fetchone()[0] is not None:
                cur.execute("ALTER FUNCTION public.jas_si_reject_usage_event_mutation() OWNER TO neondb_owner")
            cur.execute("ALTER TABLE IF EXISTS public.jas_si_audit_events OWNER TO neondb_owner")
            # Simulate the managed Neon grantor chain for every role whose
            # migration reasserts membership while running as neondb_owner.
            # cloud_admin first receives ADMIN OPTION from the bootstrap
            # principal, then grants it to neondb_owner; the migration can
            # safely narrow that membership to ADMIN FALSE / SET TRUE.
            owner_roles = [
                "jas_si_customer_identity_owner",
                "jas_si_customer_key_owner",
                "jas_si_api_key_auth_owner",
                "jas_si_audit_writer_owner",
                "jas_si_customer_rate_limit_owner",
            ]
            for owner_role in owner_roles:
                cur.execute("SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=%s", (owner_role,))
                if cur.fetchone() is None:
                    cur.execute(
                        f'CREATE ROLE "{owner_role}" NOLOGIN NOSUPERUSER NOCREATEDB '
                        "NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
                    )
            # PostgreSQL preserves the original grantor when an existing
            # membership is re-granted. Remove any stale fixture membership
            # before cloud_admin creates the Neon-equivalent ADMIN grant.
            for owner_role in owner_roles:
                cur.execute(f'REVOKE "{owner_role}" FROM neondb_owner')
            platform_roles = (
                "jas_si_customer_runtime", "jas_si_runtime", "jas_si_provisioner",
            )
            for managed_role in platform_roles:
                cur.execute(
                    f'GRANT "{managed_role}" TO cloud_admin '
                    "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE"
                )
            # cloud_admin is the PostgreSQL 16 bootstrap superuser in every
            # integration workflow using this fixture. It can issue GRANTED BY
            # cloud_admin without a self-membership grant. Do not make
            # cloud_admin a member of protected owner roles: the production
            # migration intentionally rejects every member except neondb_owner.
            # PostgreSQL records membership GRANTs issued by a superuser
            # as granted by the bootstrap superuser, even after SET ROLE.
            # GRANTED BY explicitly models Neon's observed cloud_admin grantor
            # in this disposable CI fixture; it does not change production SQL.
            for managed_role in platform_roles:
                cur.execute(
                    f'GRANT "{managed_role}" TO neondb_owner '
                    "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE "
                    "GRANTED BY cloud_admin"
                )
            for owner_role in owner_roles:
                cur.execute(
                    f'GRANT "{owner_role}" TO neondb_owner '
                    "WITH ADMIN TRUE, INHERIT FALSE, SET FALSE "
                    "GRANTED BY cloud_admin"
                )
            cur.execute("SET SESSION AUTHORIZATION neondb_owner")
            # Build the same tenant/RLS foundation used by the customer
            # application before exercising its dedicated runtime role.
            for name in (
                "001_create_audit_tables.sql",
                "002_create_tenant_api_keys.sql",
                "003_atomic_api_key_provisioning.sql",
                "004_audit_event_id_identity.sql",
                "005_provisioner_tenant_row_lock.sql",
                "006_api_key_registry_role_grants.sql",
                "20261110_customer_identity.sql",
                "007_customer_api_key_self_service.sql",
                "20261112_customer_identity_routines.sql",
                "20261113_customer_api_key_routines.sql",
                "20261110_customer_rate_limits.sql",
                "20261110_usage_metering.sql",
                "20261110_usage_idempotency_fingerprint.sql",
                "20261111_usage_append_only_role_grants.sql",
                "20261114_customer_usage_read_routines.sql",
                "20261115_api_key_auth_boundary.sql",
                "20261119_general_runtime_customer_identity_acl.sql",
                "20261121_security_audit_writer_boundary.sql",
                "20261122_customer_rate_limit_owner_boundary.sql",
                "20261130b_customer_identity_tenant_lock_acl_reassert.sql",
                "20261204b_customer_identity_tenant_active_read_policy.sql",
            ):
                migration_path = ROOT / "src" / "jas_si_agent" / "migrations" / name
                try:
                    cur.execute(migration_path.read_text(encoding="utf-8"))
                except Exception as exc:
                    raise RuntimeError(f"Customer identity migration failed: {name}") from exc
            cur.execute("RESET SESSION AUTHORIZATION")
            # The admin DSN is fixture-only; app traffic uses a dedicated NOINHERIT login.
            cls.login_role = "jas_si_identity_login_" + uuid.uuid4().hex
            cls.login_password = uuid.uuid4().hex + uuid.uuid4().hex
            cur.execute(
                f"CREATE ROLE \"{cls.login_role}\" LOGIN NOINHERIT "
                f"PASSWORD '{cls.login_password}' NOSUPERUSER NOCREATEDB "
                "NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            )
            cur.execute(f'GRANT jas_si_customer_runtime TO "{cls.login_role}" WITH INHERIT FALSE, SET TRUE, ADMIN FALSE')
        cls.login_dsn = make_conninfo(
            cls.admin_dsn, user=cls.login_role, password=cls.login_password
        )
        # Exercise the application-owned SET LOCAL ROLE path: the DSN
        # authenticates as the dedicated login and does not preselect a role.
        cls.identity_dsn = cls.login_dsn
        # The shared rate-limiter implementation still consumes its own
        # runtime-role DSN; keep that fixture separate from identity-store tests.
        cls.dsn = make_conninfo(
            cls.login_dsn, options="-c role=jas_si_customer_runtime"
        )
        cls.pepper = b"customer-identity-test-pepper-32-bytes-minimum"
        cls.store = PostgresCustomerIdentityStore(cls.identity_dsn, cls.pepper)
        if not cls.store.verify_schema():
            raise AssertionError("Customer identity DSN did not validate its dedicated LOGIN principal")
        if PostgresCustomerIdentityStore(cls.admin_dsn, cls.pepper).verify_schema():
            raise AssertionError("Administrative test DSN unexpectedly passed the customer role guard")

    @classmethod
    def tearDownClass(cls):
        if getattr(cls, "login_role", None):
            with psycopg.connect(cls.admin_dsn) as conn, conn.cursor() as cur:
                cur.execute(f'REVOKE jas_si_customer_runtime FROM "{cls.login_role}"')
                cur.execute(f'DROP ROLE "{cls.login_role}"')
        super().tearDownClass()

    def test_runtime_login_is_separate_non_inheriting_and_cannot_assume_operator_role(self):
        with self.store._connect(psycopg) as conn, conn.cursor() as cur:
            cur.execute("SELECT session_user, current_user")
            self.assertEqual(cur.fetchone(), (self.login_role, "jas_si_customer_runtime"))
            cur.execute("RESET ROLE")
            cur.execute("SELECT session_user, current_user")
            self.assertEqual(cur.fetchone(), (self.login_role, self.login_role))
            with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                cur.execute("SET ROLE jas_si_provisioner")
        self.assertTrue(
            PostgresCustomerIdentityStore(self.login_dsn, self.pepper).verify_schema(),
            "Application connection helper must activate the runtime role from a plain login DSN",
        )
        self.assertFalse(PostgresCustomerIdentityStore(self.admin_dsn, self.pepper).verify_schema())

    def setUp(self):
        self.email = f"customer-{uuid.uuid4().hex}@example.test"
        self.organization = "JAS-SI Integration Test"

    def _has_runtime_table_privilege(self, table, privilege, column=None):
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            if column is None:
                cur.execute(
                    """SELECT has_table_privilege(%s, %s, %s)
                              OR has_any_column_privilege(%s, %s, %s)""",
                    (
                        "jas_si_customer_runtime", table, privilege,
                        "jas_si_customer_runtime", table, privilege,
                    ),
                )
            else:
                cur.execute(
                    "SELECT has_column_privilege(%s, %s, %s, %s)",
                    ("jas_si_customer_runtime", table, column, privilege),
                )
            return bool(cur.fetchone()[0])


    def test_registration_email_verification_login_and_revocation(self):
        verification = self.store.register(self.email, self.organization)
        self.assertEqual(verification.purpose, "verify_email")
        self.assertNotIn(verification.token, repr(verification.account_id))
        account = self.store.verify_email(verification.token)
        self.assertEqual(account.email, self.email)
        self.assertEqual(account.status, "active")

        login = self.store.issue_login_link(self.email)
        self.assertIsNotNone(login)
        session = self.store.consume_login_link(login.token)
        self.assertEqual(session.account.account_id, account.account_id)
        self.assertEqual(
            self.store.authenticate_session(session.token).account_id,
            account.account_id,
        )
        self.assertTrue(self.store.revoke_session(session.token))
        self.assertIsNone(self.store.authenticate_session(session.token))

    def test_verification_and_login_links_are_single_use(self):
        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        with self.assertRaises(CustomerIdentityError):
            self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        self.store.consume_login_link(login.token)
        with self.assertRaises(CustomerIdentityError):
            self.store.consume_login_link(login.token)

    def test_duplicate_registration_is_a_conflict(self):
        self.store.register(self.email, self.organization)
        with self.assertRaises(CustomerIdentityConflict):
            self.store.register(self.email, self.organization)

    def test_login_link_does_not_exist_for_unknown_or_pending_account(self):
        self.assertIsNone(self.store.issue_login_link(self.email))
        self.store.register(self.email, self.organization)
        self.assertIsNone(self.store.issue_login_link(self.email))

    def test_pending_account_can_resend_verification_link(self):
        self.store.register(self.email, self.organization)
        link = self.store.issue_verification_link(self.email)
        self.assertIsNotNone(link)
        self.assertEqual(link.purpose, "verify_email")
        self.store.verify_email(link.token)

    def test_identity_security_boundary_fails_closed_when_active_tenant_policy_is_missing(self):
        with psycopg.connect(self.admin_dsn, autocommit=True) as conn, conn.cursor() as cur:
            cur.execute(
                "DROP POLICY jas_si_tenants_customer_identity_owner_read_active "
                "ON public.jas_si_tenants"
            )
            try:
                self.assertFalse(
                    self.store.verify_security_boundary(),
                    "Identity readiness must fail closed when active-tenant SELECT policy is missing",
                )
            finally:
                cur.execute("""
                    CREATE POLICY jas_si_tenants_customer_identity_owner_read_active
                    ON public.jas_si_tenants
                    FOR SELECT
                    TO jas_si_customer_identity_owner
                    USING (status = 'active')
                """)

    def test_active_tenant_select_policy_allows_pending_verification_resend(self):
        self.store.register(self.email, self.organization)
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT
                    EXISTS (
                        SELECT 1 FROM pg_catalog.pg_policies
                         WHERE schemaname='public'
                           AND tablename='jas_si_tenants'
                           AND policyname='jas_si_tenants_customer_identity_owner_read_active'
                           AND cmd='SELECT'
                           AND roles @> ARRAY['jas_si_customer_identity_owner']::name[]
                    ),
                    pg_catalog.has_table_privilege(
                        'jas_si_customer_identity_owner',
                        'public.jas_si_tenants','SELECT'
                    ),
                    pg_catalog.has_column_privilege(
                        'jas_si_customer_identity_owner',
                        'public.jas_si_tenants','tenant_id','SELECT'
                    ),
                    pg_catalog.has_column_privilege(
                        'jas_si_customer_identity_owner',
                        'public.jas_si_tenants','status','SELECT'
                    ),
                    pg_catalog.has_column_privilege(
                        'jas_si_customer_identity_owner',
                        'public.jas_si_tenants','provisioning_lock_version','UPDATE'
                    )
            """)
            policy_exists, table_select, tenant_id_select, status_select, lock_update = cur.fetchone()
        self.assertTrue(policy_exists)
        self.assertFalse(table_select, "Identity owner must not receive table-wide tenant SELECT")
        self.assertTrue(tenant_id_select)
        self.assertTrue(status_select)
        self.assertTrue(lock_update)

        link = self.store.issue_verification_link(self.email)
        self.assertIsNotNone(link, "Active tenant pending account must receive a verification link")
        self.assertEqual(link.purpose, "verify_email")
        account = self.store.verify_email(link.token)
        self.assertEqual(account.status, "active")

    def test_shared_rate_limit_is_atomic_and_shared_across_instances(self):
        pepper = b"customer-rate-limit-test-pepper-32-bytes-minimum"
        # Exercise the production model: authenticate with the restricted LOGIN
        # principal and let the limiter activate its runtime role transactionally.
        first = PostgresCustomerRateLimiter(self.login_dsn, pepper)
        second = PostgresCustomerRateLimiter(self.login_dsn, pepper)
        ip = "203.0.113.77"
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "DELETE FROM jas_si_customer_rate_limits WHERE bucket_key = %s",
                (first._bucket_key(ip),),
            )
        self.assertTrue(first.verify_schema())
        with self.assertRaisesRegex(
            CustomerRateLimitError,
            "schema verification failed",
            msg="Administrative DSN must fail closed at the customer rate-limiter role guard",
        ):
            PostgresCustomerRateLimiter(self.admin_dsn, pepper).verify_schema()
        self.assertEqual(first.check(ip, limit=2, window_seconds=60)[0], True)
        self.assertEqual(second.check(ip, limit=2, window_seconds=60)[0], True)
        allowed, retry_after = first.check(ip, limit=2, window_seconds=60)
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry_after, 1)
        self.assertFalse(second.check(ip, limit=2, window_seconds=60)[0])

    def test_rate_limiter_readiness_rejects_unneeded_table_and_column_grants(self):
        # Mutate ACLs as the schema owner and verify through the separate
        # customer-runtime connection. Always restore the migration grants.
        limiter = PostgresCustomerRateLimiter(
            self.login_dsn, b"customer-rate-limit-test-pepper-32-bytes-minimum"
        )
        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            with conn.cursor() as cur:
                try:
                    cur.execute(
                        "GRANT DELETE ON public.jas_si_customer_rate_limits "
                        "TO jas_si_customer_runtime"
                    )
                    self.assertFalse(limiter.verify_schema())

                    cur.execute(
                        "REVOKE DELETE ON public.jas_si_customer_rate_limits "
                        "FROM jas_si_customer_runtime"
                    )
                    cur.execute(
                        "GRANT UPDATE (bucket_key) ON public.jas_si_customer_rate_limits "
                        "TO jas_si_customer_runtime"
                    )
                    self.assertFalse(limiter.verify_schema())
                finally:
                    cur.execute(
                        "REVOKE DELETE ON public.jas_si_customer_rate_limits "
                        "FROM jas_si_customer_runtime"
                    )
                    cur.execute(
                        "REVOKE UPDATE (bucket_key) ON public.jas_si_customer_rate_limits "
                        "FROM jas_si_customer_runtime"
                    )
        self.assertTrue(limiter.verify_schema())

    def test_rate_limit_persists_only_keyed_ip_digest(self):
        limiter = PostgresCustomerRateLimiter(
            self.login_dsn, b"customer-rate-limit-test-pepper-32-bytes-minimum"
        )
        ip = "198.51.100.23"
        key = limiter._bucket_key(ip)
        self.assertEqual(len(key), 32)
        self.assertNotIn(ip.encode("ascii"), key)
        self.assertTrue(limiter.check(ip, limit=5, window_seconds=60)[0])
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT bucket_key FROM jas_si_customer_rate_limits WHERE bucket_key=%s",
                (key,),
            )
            row = cur.fetchone()
        self.assertIsNotNone(row)

    def test_rate_limit_cleanup_removes_old_buckets_in_bounded_batches(self):
        limiter = PostgresCustomerRateLimiter(
            self.login_dsn, b"customer-rate-limit-test-pepper-32-bytes-minimum"
        )
        stale_key = uuid.uuid4().bytes + uuid.uuid4().bytes
        active_ip = "198.51.100.24"
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO public.jas_si_customer_rate_limits
                       (bucket_key,window_started_at,request_count,updated_at)
                   VALUES (%s,NOW()-INTERVAL '15 days',1,NOW()-INTERVAL '15 days')""",
                (stale_key,),
            )
        self.assertTrue(limiter.check(active_ip, limit=5, window_seconds=60)[0])
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT 1 FROM public.jas_si_customer_rate_limits WHERE bucket_key=%s",
                (stale_key,),
            )
            self.assertIsNone(cur.fetchone())

    def test_customer_rate_limit_runtime_cannot_access_table_directly(self):
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM public.jas_si_customer_rate_limits LIMIT 1")
        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("DELETE FROM public.jas_si_customer_rate_limits WHERE false")

    def test_identity_routines_are_database_owned_and_ready(self):
        self.assertTrue(self.store.verify_security_boundary())
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT count(*), bool_and(prosecdef),
                          bool_and(proconfig @> ARRAY['search_path=pg_catalog']),
                          bool_and(pg_get_userbyid(proowner) = 'jas_si_customer_identity_owner')
                   FROM pg_proc
                   WHERE pronamespace = 'public'::regnamespace
                     AND proname IN ('customer_register','customer_issue_link',
                         'customer_consume_link','customer_authenticate_session',
                         'customer_revoke_session')"""
            )
            self.assertEqual(cur.fetchone(), (5, True, True, True))
            cur.execute(
                """SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole,
                          rolreplication, rolbypassrls, rolinherit,
                          EXISTS (SELECT 1 FROM pg_auth_members m WHERE
                                  m.member = r.oid OR (m.roleid = r.oid AND NOT EXISTS (
                                      SELECT 1 FROM pg_catalog.pg_roles platform_member
                                      JOIN pg_catalog.pg_roles membership_grantor ON membership_grantor.oid=m.grantor
                                      WHERE platform_member.oid=m.member
                                        AND ((platform_member.rolname='neondb_owner'
                                        AND NOT m.admin_option AND NOT m.inherit_option AND m.set_option) OR
                                        (platform_member.rolname='neondb_owner' AND membership_grantor.rolname='cloud_admin' AND m.admin_option
                                        AND NOT m.inherit_option AND NOT m.set_option)))))
                   FROM pg_roles r WHERE rolname='jas_si_customer_identity_owner'"""
            )
            self.assertEqual(cur.fetchone(), (False, False, False, False, False, False, False, False))

    def test_identity_and_usage_readiness_reject_unsafe_owner_role_drift(self):
        owner = "jas_si_customer_identity_owner"
        temporary_role = "jas_si_owner_membership_" + uuid.uuid4().hex
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(f'ALTER ROLE "{owner}" LOGIN')
        try:
            self.assertFalse(self.store.verify_security_boundary())
            self.assertFalse(self.store.verify_usage_read_boundary())
        finally:
            with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
                cur.execute(f'ALTER ROLE "{owner}" NOLOGIN')

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(f'ALTER ROLE "{owner}" CREATEDB')
        try:
            self.assertFalse(self.store.verify_security_boundary())
            self.assertFalse(self.store.verify_usage_read_boundary())
        finally:
            with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
                cur.execute(f'ALTER ROLE "{owner}" NOCREATEDB')

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(f'CREATE ROLE "{temporary_role}" NOLOGIN')
            cur.execute(f'GRANT "{temporary_role}" TO "{owner}"')
        try:
            self.assertFalse(self.store.verify_security_boundary())
            self.assertFalse(self.store.verify_usage_read_boundary())
        finally:
            with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
                cur.execute(f'REVOKE "{temporary_role}" FROM "{owner}"')
                cur.execute(f'DROP ROLE "{temporary_role}"')

    def test_identity_owner_tenant_row_lock_acl_is_narrow_and_ready(self):
        owner = "jas_si_customer_identity_owner"
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    pg_catalog.has_column_privilege(%s, 'public.jas_si_tenants',
                        'tenant_id', 'SELECT'),
                    pg_catalog.has_column_privilege(%s, 'public.jas_si_tenants',
                        'status', 'SELECT'),
                    pg_catalog.has_column_privilege(%s, 'public.jas_si_tenants',
                        'provisioning_lock_version', 'UPDATE'),
                    pg_catalog.has_column_privilege(%s, 'public.jas_si_tenants',
                        'status', 'UPDATE'),
                    EXISTS (
                        SELECT 1 FROM pg_catalog.pg_policies
                         WHERE schemaname='public'
                           AND tablename='jas_si_tenants'
                           AND policyname='jas_si_tenants_customer_identity_owner_lock'
                           AND cmd='UPDATE'
                           AND roles @> ARRAY['jas_si_customer_identity_owner']::name[]
                    )
                """,
                (owner, owner, owner, owner),
            )
            self.assertEqual(cur.fetchone(), (True, True, True, False, True))

        # PostgreSQL checks UPDATE privilege and UPDATE RLS policy for SELECT
        # ... FOR SHARE. This reproduces the exact permission path used by
        # customer identity routines without touching customer rows.
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute("SET ROLE jas_si_customer_identity_owner")
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants "
                "WHERE false FOR SHARE"
            )
            self.assertEqual(cur.fetchall(), [])

    def test_runtime_cannot_read_identity_tables_or_tenants_directly(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            for table in ('public.jas_si_tenants','public.jas_si_customer_accounts',
                          'public.jas_si_customer_auth_tokens','public.jas_si_customer_sessions'):
                with self.subTest(table=table):
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                        cur.execute(f'SELECT * FROM {table} LIMIT 1')
                    conn.rollback()

    def test_identity_privilege_guard_rejects_table_and_column_grants(self):
        role = 'jas_si_customer_runtime'
        probes = (
            ('public.jas_si_customer_accounts', 'SELECT', None),
            ('public.jas_si_customer_accounts', 'INSERT', None),
            ('public.jas_si_customer_accounts', 'UPDATE', None),
            ('public.jas_si_customer_accounts', 'DELETE', None),
            ('public.jas_si_customer_accounts', 'TRUNCATE', None),
            ('public.jas_si_customer_accounts', 'REFERENCES', None),
            ('public.jas_si_customer_accounts', 'TRIGGER', None),
            ('public.jas_si_customer_auth_tokens', 'SELECT', None),
            ('public.jas_si_customer_auth_tokens', 'INSERT', None),
            ('public.jas_si_customer_auth_tokens', 'UPDATE', None),
            ('public.jas_si_customer_sessions', 'SELECT', None),
            ('public.jas_si_customer_sessions', 'INSERT', None),
            ('public.jas_si_customer_sessions', 'UPDATE', None),
            ('public.jas_si_customer_accounts', 'SELECT', 'organization_name'),
            ('public.jas_si_customer_accounts', 'INSERT', 'email'),
            ('public.jas_si_customer_accounts', 'UPDATE', 'status'),
            ('public.jas_si_customer_auth_tokens', 'SELECT', 'token_digest'),
            ('public.jas_si_customer_auth_tokens', 'UPDATE', 'consumed_at'),
            ('public.jas_si_customer_sessions', 'SELECT', 'token_digest'),
            ('public.jas_si_customer_sessions', 'UPDATE', 'revoked_at'),
            ('public.jas_si_customer_tenants', 'INSERT', 'tenant_id'),
        )
        for table, privilege, column in probes:
            if table == 'public.jas_si_customer_tenants':
                table = 'public.jas_si_tenants'
            with self.subTest(table=table, privilege=privilege, column=column):
                with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
                    if column:
                        cur.execute(f'GRANT {privilege} ({column}) ON TABLE {table} TO {role}')
                    else:
                        cur.execute(f'GRANT {privilege} ON TABLE {table} TO {role}')
                try:
                    self.assertFalse(self.store.verify_security_boundary())
                finally:
                    with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
                        if column:
                            cur.execute(f'REVOKE {privilege} ({column}) ON TABLE {table} FROM {role}')
                        else:
                            cur.execute(f'REVOKE {privilege} ON TABLE {table} FROM {role}')

    def test_runtime_role_is_limited_to_customer_identity_tables(self):
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                """SELECT
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_tenants', 'SELECT'),
                     has_column_privilege('jas_si_customer_runtime', 'jas_si_tenants', 'tenant_id', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_accounts', 'SELECT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_accounts', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_auth_tokens', 'SELECT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_sessions', 'SELECT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_api_keys', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_audit_events', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_usage_events', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_rate_limits', 'SELECT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_rate_limits', 'INSERT'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_rate_limits', 'UPDATE'),
                     has_table_privilege('jas_si_customer_runtime', 'jas_si_customer_rate_limits', 'DELETE'),
                     has_function_privilege('jas_si_customer_runtime',
                         'public.jas_si_customer_rate_limit_check(bytea,integer,integer)', 'EXECUTE')"""
            )
            privileges = cur.fetchone()
        self.assertEqual(
            privileges,
            (False, False, False, False, False, False, False, False, False,
             False, False, False, False, True),
        )

    def test_customer_usage_reads_are_session_bound_and_not_directly_selectable(self):
        from datetime import datetime, timezone

        def create_session(label):
            email = f"usage-{label}-{uuid.uuid4().hex}@example.test"
            verification = self.store.register(email, f"Usage {label}")
            self.store.verify_email(verification.token)
            login = self.store.issue_login_link(email)
            return self.store.consume_login_link(login.token)

        session_a = create_session("a")
        session_b = create_session("b")
        now = datetime.now(timezone.utc)
        event_a1, event_a2, event_b = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        key_a, key_b = uuid.uuid4(), uuid.uuid4()
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            for key_id, tenant_id in (
                (key_a, session_a.account.tenant_id),
                (key_b, session_b.account.tenant_id),
            ):
                cur.execute(
                    """INSERT INTO public.jas_si_api_keys
                       (key_id,tenant_id,key_name,key_prefix,secret_digest,scopes,created_by)
                       VALUES (%s,%s,'usage-read-test',%s,%s,
                               ARRAY['authorization:check'],'integration')""",
                    (key_id, tenant_id, f"jassi_usage_{uuid.uuid4().hex}", b"u" * 32),
                )
            for event_id, tenant_id, key_id, request_id, idem in (
                (event_a1, session_a.account.tenant_id, key_a, "a-1", "usage-a-1"),
                (event_a2, session_a.account.tenant_id, key_a, "a-2", "usage-a-2"),
                (event_b, session_b.account.tenant_id, key_b, "b-1", "usage-b-1"),
            ):
                cur.execute(
                    """INSERT INTO public.jas_si_usage_events
                       (event_id,tenant_id,api_key_id,request_id,idempotency_key,
                        operation,units,occurred_at)
                       VALUES (%s,%s,%s,%s,%s,'authorization.evaluate',1,%s)""",
                    (event_id, tenant_id, key_id, request_id, idem, now),
                )

        self.assertTrue(self.store.verify_usage_read_boundary())
        self.assertFalse(
            PostgresCustomerIdentityStore(self.admin_dsn, self.pepper).verify_usage_read_boundary()
        )
        summary_a = self.store.usage_summary(session_a.token, now.replace(day=1))
        summary_b = self.store.usage_summary(session_b.token, now.replace(day=1))
        self.assertEqual(summary_a["tenant_id"], str(session_a.account.tenant_id))
        self.assertEqual(summary_a["units"], 2)
        self.assertEqual(summary_b["tenant_id"], str(session_b.account.tenant_id))
        self.assertEqual(summary_b["units"], 1)

        first_page = self.store.usage_events(session_a.token, limit=1)
        self.assertEqual(len(first_page["items"]), 1)
        self.assertIsNotNone(first_page["next_cursor"])
        cursor = first_page["next_cursor"]
        second_page = self.store.usage_events(
            session_a.token, limit=1,
            before=datetime.fromisoformat(cursor["before"]),
            before_event_id=cursor["before_event_id"],
        )
        first_ids = {first_page["items"][0]["event_id"]}
        second_ids = {item["event_id"] for item in second_page["items"]}
        self.assertEqual(len(second_ids), 1)
        self.assertTrue(first_ids.isdisjoint(second_ids))
        self.assertEqual(
            {item["event_id"] for item in self.store.usage_events(session_b.token)["items"]},
            {str(event_b)},
        )

        with self.assertRaises(psycopg.errors.InsufficientPrivilege):
            with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
                cur.execute("SELECT event_id FROM public.jas_si_usage_events LIMIT 1")


    def test_suspended_tenant_cannot_authenticate_api_key(self):
        api_pepper = b"tenant-suspension-api-key-test-pepper-32-bytes"
        registry = PostgresApiKeyRegistry(self.admin_dsn, api_pepper)
        tenant_id = registry.create_tenant("suspension-" + uuid.uuid4().hex)
        issued = registry.issue_key(
            tenant_id, "suspension-check", ["authorization:check"], "integration-test"
        )
        self.assertIsNotNone(registry.authenticate(issued.token))

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        self.assertIsNone(
            registry.authenticate(issued.token),
            "API-key authentication must fail closed when its tenant is suspended",
        )


    def test_api_key_authentication_serializes_with_tenant_suspension(self):
        api_pepper = b"tenant-suspension-api-key-race-test-pepper-32"
        registry = PostgresApiKeyRegistry(self.admin_dsn, api_pepper)
        tenant_id = registry.create_tenant("suspension-race-" + uuid.uuid4().hex)
        issued = registry.issue_key(
            tenant_id, "suspension-race", ["authorization:check"], "integration-test"
        )
        result = {}
        started = threading.Event()

        def authenticate():
            started.set()
            try:
                result["value"] = registry.authenticate(issued.token)
            except BaseException as exc:
                result["error"] = exc
            finally:
                result["done"] = True

        worker = None
        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants WHERE tenant_id=%s FOR UPDATE",
                (tenant_id,),
            )
            worker = threading.Thread(target=authenticate, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2), "authentication worker did not start")

            deadline = time.monotonic() + 5
            blocked_on_tenant = False
            while time.monotonic() < deadline:
                with psycopg.connect(self.admin_dsn) as observer, observer.cursor() as check:
                    check.execute(
                        """
                        SELECT wait_event_type
                          FROM pg_catalog.pg_stat_activity
                         WHERE pid <> pg_catalog.pg_backend_pid()
                           AND state='active'
                           AND query LIKE '%jas_si_api_key_authenticate%'
                         ORDER BY query_start DESC
                         LIMIT 1
                        """
                    )
                    row = check.fetchone()
                if row and row[0] == "Lock":
                    blocked_on_tenant = True
                    break
                if result.get("done"):
                    break
                time.sleep(0.02)

            self.assertTrue(
                blocked_on_tenant,
                "API-key authentication did not wait for the tenant row lock",
            )
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "authentication did not finish after suspension committed")
        if "error" in result:
            raise result["error"]
        self.assertIsNone(
            result.get("value"),
            "authentication waiting behind suspension must re-check status and fail closed",
        )

    def test_customer_session_authentication_serializes_with_tenant_suspension(self):
        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        session = self.store.consume_login_link(login.token)
        tenant_id = session.account.tenant_id
        result = {}
        started = threading.Event()

        def authenticate():
            started.set()
            try:
                result["value"] = self.store.authenticate_session(session.token)
            except BaseException as exc:
                result["error"] = exc
            finally:
                result["done"] = True

        worker = None
        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants WHERE tenant_id=%s FOR UPDATE",
                (tenant_id,),
            )
            worker = threading.Thread(target=authenticate, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2), "session authentication worker did not start")

            deadline = time.monotonic() + 5
            blocked_on_tenant = False
            while time.monotonic() < deadline:
                with psycopg.connect(self.admin_dsn) as observer, observer.cursor() as check:
                    check.execute(
                        """
                        SELECT wait_event_type
                          FROM pg_catalog.pg_stat_activity
                         WHERE pid <> pg_catalog.pg_backend_pid()
                           AND state='active'
                           AND query LIKE '%customer_authenticate_session%'
                         ORDER BY query_start DESC
                         LIMIT 1
                        """
                    )
                    row = check.fetchone()
                if row and row[0] == "Lock":
                    blocked_on_tenant = True
                    break
                if result.get("done"):
                    break
                time.sleep(0.02)

            self.assertTrue(
                blocked_on_tenant,
                "session authentication did not wait for the tenant row lock",
            )
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "session authentication did not finish after suspension committed")
        if "error" in result:
            raise result["error"]
        self.assertIsNone(
            result.get("value"),
            "session authentication waiting behind suspension must re-check status and fail closed",
        )

    def test_customer_usage_reads_serialize_with_tenant_suspension(self):
        from datetime import datetime, timezone

        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        session = self.store.consume_login_link(login.token)
        tenant_id = session.account.tenant_id
        result = {}
        started = threading.Event()

        def read_usage():
            started.set()
            try:
                result["value"] = self.store.usage_summary(
                    session.token, datetime.now(timezone.utc)
                )
            except BaseException as exc:
                result["error"] = exc
            finally:
                result["done"] = True

        worker = None
        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants WHERE tenant_id=%s FOR UPDATE",
                (tenant_id,),
            )
            worker = threading.Thread(target=read_usage, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2), "usage-read worker did not start")

            deadline = time.monotonic() + 5
            blocked_on_tenant = False
            while time.monotonic() < deadline:
                with psycopg.connect(self.admin_dsn) as observer, observer.cursor() as check:
                    check.execute(
                        """
                        SELECT wait_event_type
                          FROM pg_catalog.pg_stat_activity
                         WHERE pid <> pg_catalog.pg_backend_pid()
                           AND state='active'
                           AND query LIKE '%customer_usage_summary%'
                         ORDER BY query_start DESC
                         LIMIT 1
                        """
                    )
                    row = check.fetchone()
                if row and row[0] == "Lock":
                    blocked_on_tenant = True
                    break
                if result.get("done"):
                    break
                time.sleep(0.02)

            self.assertTrue(
                blocked_on_tenant,
                "customer usage read did not wait for the tenant row lock",
            )
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "usage read did not finish after suspension committed")
        self.assertIsInstance(
            result.get("error"),
            CustomerIdentityError,
            "usage read waiting behind suspension must re-check status and fail closed",
        )

    def test_customer_login_link_issue_serializes_with_tenant_suspension(self):
        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_customer_accounts WHERE email_normalized=lower(%s)",
                (self.email,),
            )
            tenant_id = cur.fetchone()[0]

        result = {}
        started = threading.Event()

        def issue_link():
            started.set()
            try:
                result["value"] = self.store.issue_login_link(self.email)
            except BaseException as exc:
                result["error"] = exc
            finally:
                result["done"] = True

        worker = None
        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants WHERE tenant_id=%s FOR UPDATE",
                (tenant_id,),
            )
            worker = threading.Thread(target=issue_link, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2), "login-link issue worker did not start")

            deadline = time.monotonic() + 5
            blocked_on_tenant = False
            while time.monotonic() < deadline:
                with psycopg.connect(self.admin_dsn) as observer, observer.cursor() as check:
                    check.execute(
                        """
                        SELECT wait_event_type
                          FROM pg_catalog.pg_stat_activity
                         WHERE pid <> pg_catalog.pg_backend_pid()
                           AND state='active'
                           AND query LIKE '%customer_issue_link%'
                         ORDER BY query_start DESC
                         LIMIT 1
                        """
                    )
                    row = check.fetchone()
                if row and row[0] == "Lock":
                    blocked_on_tenant = True
                    break
                if result.get("done"):
                    break
                time.sleep(0.02)

            self.assertTrue(
                blocked_on_tenant,
                "login-link issue did not wait for the tenant row lock",
            )
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "login-link issue did not finish after suspension committed")
        if "error" in result:
            raise result["error"]
        self.assertIsNone(
            result.get("value"),
            "login-link issue waiting behind suspension must re-check status and fail closed",
        )

    def test_customer_login_link_consumption_serializes_with_tenant_suspension(self):
        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_customer_accounts WHERE email_normalized=lower(%s)",
                (self.email,),
            )
            tenant_id = cur.fetchone()[0]

        result = {}
        started = threading.Event()

        def consume_link():
            started.set()
            try:
                result["value"] = self.store.consume_login_link(login.token)
            except BaseException as exc:
                result["error"] = exc
            finally:
                result["done"] = True

        worker = None
        with psycopg.connect(self.admin_dsn) as locker, locker.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_tenants WHERE tenant_id=%s FOR UPDATE",
                (tenant_id,),
            )
            worker = threading.Thread(target=consume_link, daemon=True)
            worker.start()
            self.assertTrue(started.wait(timeout=2), "login-link consume worker did not start")

            deadline = time.monotonic() + 5
            blocked_on_tenant = False
            while time.monotonic() < deadline:
                with psycopg.connect(self.admin_dsn) as observer, observer.cursor() as check:
                    check.execute(
                        """
                        SELECT wait_event_type
                          FROM pg_catalog.pg_stat_activity
                         WHERE pid <> pg_catalog.pg_backend_pid()
                           AND state='active'
                           AND query LIKE '%customer_consume_link%'
                         ORDER BY query_start DESC
                         LIMIT 1
                        """
                    )
                    row = check.fetchone()
                if row and row[0] == "Lock":
                    blocked_on_tenant = True
                    break
                if result.get("done"):
                    break
                time.sleep(0.02)

            self.assertTrue(
                blocked_on_tenant,
                "login-link consume did not wait for the tenant row lock",
            )
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        worker.join(timeout=5)
        self.assertFalse(worker.is_alive(), "login-link consume did not finish after suspension committed")
        self.assertIsInstance(
            result.get("error"),
            CustomerIdentityError,
            "login-link consume waiting behind suspension must re-check status and fail closed",
        )

    def test_suspended_tenant_blocks_login_link_issue_and_consumption(self):
        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        self.assertIsNotNone(login)

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_customer_accounts WHERE email_normalized=lower(%s)",
                (self.email,),
            )
            tenant_id = cur.fetchone()[0]
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (tenant_id,),
            )

        self.assertIsNone(
            self.store.issue_login_link(self.email),
            "A suspended tenant must not receive a new login link",
        )
        with self.assertRaises(CustomerIdentityError):
            self.store.consume_login_link(login.token)

        pending_email = f"pending-{uuid.uuid4().hex}@example.test"
        pending = self.store.register(pending_email, self.organization)
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT tenant_id FROM public.jas_si_customer_accounts WHERE email_normalized=lower(%s)",
                (pending_email,),
            )
            pending_tenant_id = cur.fetchone()[0]
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (pending_tenant_id,),
            )

        with self.assertRaises(CustomerIdentityError):
            self.store.verify_email(pending.token)


    def test_suspended_tenant_cannot_authenticate_or_read_usage_but_can_revoke_session(self):
        from datetime import datetime, timezone

        verification = self.store.register(self.email, self.organization)
        self.store.verify_email(verification.token)
        login = self.store.issue_login_link(self.email)
        session = self.store.consume_login_link(login.token)
        self.assertIsNotNone(self.store.authenticate_session(session.token))

        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            cur.execute(
                "UPDATE public.jas_si_tenants SET status='suspended' WHERE tenant_id=%s",
                (session.account.tenant_id,),
            )

        self.assertIsNone(self.store.authenticate_session(session.token))
        with self.assertRaises(CustomerIdentityError):
            self.store.usage_summary(session.token, datetime.now(timezone.utc))
        with self.assertRaises(CustomerIdentityError):
            self.store.usage_events(session.token, limit=10)

        # Revocation remains available to clean up a session after suspension.
        self.assertTrue(self.store.revoke_session(session.token))
        self.assertIsNone(self.store.authenticate_session(session.token))



    def test_general_runtime_and_provisioner_have_no_effective_customer_table_privileges(self):
        protected = (
            "jas_si_customer_accounts",
            "jas_si_customer_auth_tokens",
            "jas_si_customer_sessions",
            "jas_si_customer_rate_limits",
        )
        table_privileges = (
            "SELECT", "INSERT", "UPDATE", "DELETE",
            "TRUNCATE", "REFERENCES", "TRIGGER",
        )
        column_privileges = ("SELECT", "INSERT", "UPDATE", "REFERENCES")
        with psycopg.connect(self.admin_dsn) as conn, conn.cursor() as cur:
            for role in ("jas_si_runtime", "jas_si_provisioner"):
                for table in protected:
                    for privilege in table_privileges:
                        cur.execute(
                            "SELECT pg_catalog.has_table_privilege(%s,%s,%s)",
                            (role, f"public.{table}", privilege),
                        )
                        self.assertFalse(
                            cur.fetchone()[0],
                            f"{role} must not have {privilege} on {table}",
                        )
                    for privilege in column_privileges:
                        cur.execute(
                            """
                            SELECT pg_catalog.has_any_column_privilege(%s,%s,%s)
                            """,
                            (role, f"public.{table}", privilege),
                        )
                        self.assertFalse(
                            cur.fetchone()[0],
                            f"{role} must not have column {privilege} on {table}",
                        )
                    cur.execute(f"SET LOCAL ROLE {role}")
                    cur.execute("SAVEPOINT direct_identity_read_probe")
                    with self.assertRaises(psycopg.errors.InsufficientPrivilege):
                        cur.execute(f"SELECT * FROM public.{table} LIMIT 1")
                    cur.execute("ROLLBACK TO SAVEPOINT direct_identity_read_probe")
                    cur.execute("RELEASE SAVEPOINT direct_identity_read_probe")
                    cur.execute("RESET ROLE")

            for role in ("jas_si_runtime", "jas_si_provisioner"):
                cur.execute(
                    """
                    SELECT p.proname
                      FROM pg_catalog.pg_proc p
                      JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
                     WHERE n.nspname='public'
                       AND p.proname LIKE 'customer_%%'
                       AND pg_catalog.has_function_privilege(%s,p.oid,'EXECUTE')
                     ORDER BY p.proname
                    """,
                    (role,),
                )
                executable = [row[0] for row in cur.fetchall()]
                self.assertEqual(
                    executable,
                    [],
                    f"{role} must not execute customer identity routines",
                )



if __name__ == "__main__":
    unittest.main()
