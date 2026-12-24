from __future__ import annotations

import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (
    ROOT
    / "src"
    / "jas_si_agent"
    / "migrations"
    / "20261224_agent_task_targeted_claims.sql"
)


class AgentTaskTargetedClaimsMigrationContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8").lower()

    def test_worker_claim_is_exact_task_scoped_and_bounded(self):
        sql = self.sql[
            self.sql.index("create or replace function public.jas_si_agent_task_claim_targeted"):
            self.sql.index("-- restore verifier retry ceiling")
        ]
        for fragment in (
            "p_task_id uuid",
            "q.task_id=p_task_id",
            "q.status='queued'",
            "q.task_type='github.read_repository'",
            "p_lease_seconds not between 15 and 300",
            "for update skip locked",
            "lease_fence=q.lease_fence+1",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, sql)

    def test_targeted_verifier_restores_retry_ceiling_backoff_and_evidence_exclusion(self):
        start = self.sql.index("create or replace function public.jas_si_agent_task_verification_claim_targeted")
        end = self.sql.index("create or replace function public.jas_si_agent_evidence_request_claim_targeted")
        sql = self.sql[start:end]
        for fragment in (
            "q.task_id=p_task_id",
            "q.verifier_attempt_count>=3",
            "verification_retry_exhausted",
            "q.verifier_attempt_count<3",
            "q.verifier_next_attempt_at<=v_now",
            "r.status in ('pending','claimed')",
            "for update of q skip locked",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, sql)

    def test_targeted_evidence_claim_is_task_and_review_decision_bound(self):
        start = self.sql.index("create or replace function public.jas_si_agent_evidence_request_claim_targeted")
        end = self.sql.index("-- function acl changes")
        sql = self.sql[start:end]
        for fragment in (
            "r.task_id=p_task_id",
            "r.attempt_count<3",
            "e.decision='request_more_evidence'",
            "q.verifier_claim_token=r.claim_token",
            "for update of r,q skip locked",
            "e.task_id=r.task_id",
            "e.tenant_id=r.tenant_id",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, sql)

    def test_worker_and_verifier_functions_have_separate_explicit_grants(self):
        for fragment in (
            "grant execute on function public.jas_si_agent_task_claim_targeted(uuid,uuid,integer) to jas_si_agent_worker",
            "grant execute on function public.jas_si_agent_task_verification_claim(integer,integer) to jas_si_agent_verifier",
            "grant execute on function public.jas_si_agent_task_verification_claim_targeted(uuid,integer) to jas_si_agent_verifier",
            "grant execute on function public.jas_si_agent_evidence_request_claim_targeted(uuid,integer) to jas_si_agent_verifier",
            "grant execute on function public.jas_si_agent_evidence_request_claim(integer,integer) to jas_si_agent_verifier",
            "revoke all on function public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text) from public",
            "revoke all on function public.jas_si_agent_task_verification_release(uuid,uuid,uuid) from public",
            "revoke all on function public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) from public",
            "revoke all on function public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text) from public",
            "revoke all on function public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz) from public",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.sql)

    def test_acl_assertions_cover_all_table_privileges_and_runner_functions(self):
        for fragment in (
            "'select','insert','update','delete','truncate','references','trigger'",
            "'jas_si_agent_evidence_records'",
            "'jas_si_agent_evidence_requests'",
            "'jas_si_agent_task_review_events'",
            "has_table_privilege(",
            "has_any_column_privilege(",
            "has_function_privilege('jas_si_agent_worker',v_proc,'execute')",
            "has_function_privilege('jas_si_agent_verifier',v_proc,'execute')",
            "acl.grantee=0 and acl.privilege_type='execute'",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.sql)


if __name__ == "__main__":
    unittest.main(verbosity=2)
