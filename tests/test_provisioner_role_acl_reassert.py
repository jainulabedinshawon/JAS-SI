from __future__ import annotations

import os
import unittest
from pathlib import Path

try:
    import psycopg
except ImportError:
    psycopg = None

ROOT = Path(__file__).resolve().parents[1]
DSN = os.getenv("JAS_SI_PROVISIONER_ACL_TEST_DATABASE_URL")


@unittest.skipUnless(DSN and psycopg, "Provisioner ACL test database is not configured")
class TestProvisionerRoleAclReassert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dsn = DSN
        migrations = [
            "001_create_audit_tables.sql",
            "002_create_tenant_api_keys.sql",
            "003_atomic_api_key_provisioning.sql",
            "004_audit_event_id_identity.sql",
            "005_provisioner_tenant_row_lock.sql",
            "006_api_key_registry_role_grants.sql",
            "20261110_customer_identity.sql",
            "007_customer_api_key_self_service.sql",
            "20261110_usage_metering.sql",
            "20261110_usage_idempotency_fingerprint.sql",
            "20261111_usage_append_only_role_grants.sql",
            "20261112_customer_identity_routines.sql",
            "20261113_customer_api_key_routines.sql",
            "20261115_api_key_auth_boundary.sql",
            "20261115z_api_key_auth_tenant_lock_reassert.sql",
            "20261116_api_key_bound_usage_routines.sql",
            "20261121_security_audit_writer_boundary.sql",
            "20261203_api_key_provisioner_rls_policies.sql",
            "20261204_api_key_provisioner_role_acl_reassert.sql",
            "20261201b_api_key_provisioner_tenant_column_acl_reassert.sql",
            # Final-state policy cleanup runs after the other provisioner migrations.
            "20261204a_api_key_provisioner_select_policy_cleanup.sql",
        ]
        with psycopg.connect(cls.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                DO $$ BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='jas_si_provisioner') THEN
                        CREATE ROLE jas_si_provisioner LOGIN INHERIT NOSUPERUSER NOBYPASSRLS
                            NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'test-only-password';
                    ELSE
                        ALTER ROLE jas_si_provisioner LOGIN INHERIT NOSUPERUSER NOBYPASSRLS
                            NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD 'test-only-password';
                    END IF;
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='jas_si_runtime') THEN
                        CREATE ROLE jas_si_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
                    END IF;
                END $$;
            """)
            for name in migrations:
                cur.execute((ROOT / "src/jas_si_agent/migrations" / name).read_text())

    def test_role_keeps_login_and_is_noinherit(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT rolcanlogin, rolinherit, rolsuper, rolbypassrls
                FROM pg_roles WHERE rolname='jas_si_provisioner'
            """)
            self.assertEqual(cur.fetchone(), (True, False, False, False))

    def test_api_key_table_has_insert_only_for_provisioner(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT
                  has_table_privilege('jas_si_provisioner','public.jas_si_api_keys','SELECT'),
                  has_any_column_privilege('jas_si_provisioner','public.jas_si_api_keys','SELECT'),
                  has_table_privilege('jas_si_provisioner','public.jas_si_api_keys','UPDATE'),
                  has_any_column_privilege('jas_si_provisioner','public.jas_si_api_keys','UPDATE'),
                  has_any_column_privilege('jas_si_provisioner','public.jas_si_api_keys','INSERT')
            """)
            self.assertEqual(cur.fetchone(), (False, False, False, False, True))

    def test_provisioning_runs_is_insert_only_for_provisioner(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT
                  has_table_privilege('jas_si_provisioner','public.jas_si_api_key_provisioning_runs','SELECT'),
                  has_any_column_privilege('jas_si_provisioner','public.jas_si_api_key_provisioning_runs','SELECT'),
                  has_table_privilege('jas_si_provisioner','public.jas_si_api_key_provisioning_runs','INSERT')
            """)
            self.assertEqual(cur.fetchone(), (False, False, True))

    def test_tenant_table_is_limited_to_row_lock_columns(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT
                  has_table_privilege('jas_si_provisioner','public.jas_si_tenants','SELECT'),
                  has_table_privilege('jas_si_provisioner','public.jas_si_tenants','INSERT'),
                  has_table_privilege('jas_si_provisioner','public.jas_si_tenants','UPDATE'),
                  has_table_privilege('jas_si_provisioner','public.jas_si_tenants','DELETE'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','tenant_id','SELECT'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','status','SELECT'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','tenant_name','SELECT'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','tenant_id','UPDATE'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','status','UPDATE'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','provisioning_lock_version','UPDATE'),
                  has_column_privilege('jas_si_provisioner','public.jas_si_tenants','tenant_name','UPDATE')
            """)
            self.assertEqual(cur.fetchone(), (False, False, False, False, True, True, False, False, False, True, False))

    def test_tenant_rls_has_no_provisioner_insert_or_all_policy(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT count(*) FROM pg_policies
                 WHERE schemaname='public' AND tablename='jas_si_tenants'
                   AND 'jas_si_provisioner'=ANY(roles) AND cmd IN ('INSERT','ALL')
            """)
            self.assertEqual(cur.fetchone(), (0,))

    def test_api_key_table_has_no_provisioner_or_public_select_or_all_policy(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT count(*)
                  FROM pg_catalog.pg_policies
                 WHERE schemaname='public'
                   AND tablename='jas_si_api_keys'
                   AND (
                       'jas_si_provisioner'=ANY(roles)
                       OR 'public'=ANY(roles)
                   )
                   AND cmd IN ('SELECT','ALL')
            """)
            self.assertEqual(cur.fetchone(), (0,))

    def test_api_key_table_rls_and_effective_select_privileges(self):
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                SELECT c.relrowsecurity,
                       has_table_privilege('jas_si_provisioner','public.jas_si_api_keys','SELECT'),
                       has_any_column_privilege('jas_si_provisioner','public.jas_si_api_keys','SELECT'),
                       r.rolinherit,
                       r.rolbypassrls
                  FROM pg_catalog.pg_class c
                  JOIN pg_catalog.pg_roles r ON r.rolname='jas_si_provisioner'
                 WHERE c.oid='public.jas_si_api_keys'::regclass
            """)
            self.assertEqual(cur.fetchone(), (True, False, False, False, False))

    def test_cleanup_removes_the_named_legacy_policy(self):
        migration = ROOT / "src/jas_si_agent/migrations/20261204a_api_key_provisioner_select_policy_cleanup.sql"
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE POLICY jas_si_provisioner_api_key_select
                    ON public.jas_si_api_keys FOR SELECT TO jas_si_provisioner
                    USING (true)
            """)
            cur.execute(migration.read_text())
            cur.execute("""
                SELECT count(*) FROM pg_catalog.pg_policies
                 WHERE schemaname='public'
                   AND tablename='jas_si_api_keys'
                   AND policyname='jas_si_provisioner_api_key_select'
            """)
            self.assertEqual(cur.fetchone(), (0,))

    def test_cleanup_fails_closed_for_public_and_provisioner_all_policies(self):
        migration = ROOT / "src/jas_si_agent/migrations/20261204a_api_key_provisioner_select_policy_cleanup.sql"
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE POLICY jas_si_test_public_api_key_all
                    ON public.jas_si_api_keys FOR ALL TO PUBLIC
                    USING (true) WITH CHECK (true)
            """)
            cur.execute("""
                CREATE POLICY jas_si_test_provisioner_api_key_all
                    ON public.jas_si_api_keys FOR ALL TO jas_si_provisioner
                    USING (true) WITH CHECK (true)
            """)
            cur.execute("SAVEPOINT before_all_policy_assertion")
            with self.assertRaises(psycopg.errors.RaiseException) as raised:
                cur.execute(migration.read_text())
            self.assertIn(
                "retains an API-key SELECT/ALL RLS policy",
                str(raised.exception),
            )
            cur.execute("ROLLBACK TO SAVEPOINT before_all_policy_assertion")
            cur.execute("DROP POLICY jas_si_test_public_api_key_all ON public.jas_si_api_keys")
            cur.execute("DROP POLICY jas_si_test_provisioner_api_key_all ON public.jas_si_api_keys")

    def test_cleanup_fails_closed_on_public_select_policy(self):
        migration = ROOT / "src/jas_si_agent/migrations/20261204a_api_key_provisioner_select_policy_cleanup.sql"
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            cur.execute("""
                CREATE POLICY jas_si_test_public_api_key_select
                    ON public.jas_si_api_keys FOR SELECT TO PUBLIC
                    USING (true)
            """)
            cur.execute("SAVEPOINT before_public_policy_assertion")
            with self.assertRaises(psycopg.errors.RaiseException) as raised:
                cur.execute(migration.read_text())
            self.assertIn(
                "retains an API-key SELECT/ALL RLS policy",
                str(raised.exception),
            )
            cur.execute("ROLLBACK TO SAVEPOINT before_public_policy_assertion")
            cur.execute("DROP POLICY jas_si_test_public_api_key_select ON public.jas_si_api_keys")

    def test_migration_is_idempotent(self):
        migration = ROOT / "src/jas_si_agent/migrations/20261201b_api_key_provisioner_tenant_column_acl_reassert.sql"
        with psycopg.connect(self.dsn) as conn, conn.cursor() as cur:
            sql = migration.read_text()
            cur.execute(sql)
            cur.execute(sql)
            cur.execute("SELECT rolinherit FROM pg_roles WHERE rolname='jas_si_provisioner'")
            self.assertEqual(cur.fetchone(), (False,))


if __name__ == "__main__":
    unittest.main()
