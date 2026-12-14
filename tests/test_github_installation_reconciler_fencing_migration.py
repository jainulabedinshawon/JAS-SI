from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (
    ROOT
    / "src"
    / "jas_si_agent"
    / "migrations"
    / "20261220_github_installation_reconciler_fencing.sql"
)


class GitHubInstallationReconcilerFencingMigrationTests(unittest.TestCase):
    def test_claim_issues_unique_token_lease_and_monotonic_fence(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        required = (
            "reconcile_claim_token uuid",
            "reconcile_lease_expires_at timestamptz",
            "reconcile_fence bigint not null default 0",
            "pg_catalog.gen_random_uuid()",
            "reconcile_fence=c.reconcile_fence+1",
            "for update of c skip locked",
            "p_lease_seconds not between 15 and 600",
        )
        for fragment in required:
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, sql)

    def test_apply_and_failure_both_require_live_claim_ownership(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        for fragment in (
            "v_claim.reconcile_claim_token is distinct from p_claim_token",
            "v_claim.reconcile_fence is distinct from p_reconcile_fence",
            "v_claim.reconcile_lease_expires_at<=v_now",
            "jas_si_github_installation_reconcile_fail",
            "reconcile_next_attempt_at=v_now+pg_catalog.make_interval(secs=>p_retry_seconds)",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, sql)

    def test_reconciler_is_a_non_login_capability_and_has_no_table_grants(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        self.assertIn("create role jas_si_github_reconciler", sql)
        self.assertIn("nologin noinherit", sql)
        self.assertIn("grant execute on function public.jas_si_github_installation_reconcile_apply", sql)
        self.assertNotIn(
            "grant select,insert,update,delete on public.jas_si_github_installation_claims to jas_si_github_reconciler",
            sql,
        )

    def test_repository_identity_is_persisted_and_rename_is_tenant_fenced(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        self.assertIn(
            "github_repository_id,is_private,updated_at",
            sql,
        )
        self.assertIn(
            "v_repo_id,(v_repo->>'private')::boolean,v_now",
            sql,
        )
        self.assertIn(
            "existing.github_repository_id=v_repo_id",
            sql,
        )
        self.assertIn(
            "existing.tenant_id<>v_claim.tenant_id",
            sql,
        )
        self.assertIn(
            "set status='revoked',verified_at=null,updated_at=v_now",
            sql,
        )


    def test_case_only_repository_rename_updates_existing_row_in_place(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        self.assertIn("set repository_full_name=v_repo_name,status='active'", sql)
        self.assertIn("existing.github_repository_id=v_repo_id", sql)
        self.assertIn("existing.installation_id=p_installation_id", sql)
        self.assertIn("existing.tenant_id=v_claim.tenant_id", sql)
        rename_block = sql[
            sql.index("-- repository id is immutable across github renames"):
            sql.index("-- repository id is the immutable github identity; persist it")
        ]
        self.assertNotIn(
            "set status='revoked',verified_at=null,updated_at=v_now",
            rename_block,
        )

    def test_repository_rename_compares_exact_names_for_case_only_changes(self):
        sql = MIGRATION.read_text(encoding="utf-8").lower()
        self.assertIn(
            "and existing.repository_full_name<>v_repo_name",
            sql,
        )
        self.assertIn(
            "where incoming.value->>'full_name'=r.repository_full_name",
            sql,
        )
        self.assertNotIn(
            "lower(existing.repository_full_name)<>lower(v_repo_name)",
            sql,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
