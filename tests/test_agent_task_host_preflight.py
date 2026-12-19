from __future__ import annotations

import sys
import types
import unittest
from unittest.mock import MagicMock, patch

from jas_si_agent.agent_task_host_preflight import (
    AgentHostPreflightError,
    verify_agent_host_database_access,
)


WORKER_FUNCTIONS = (
    "public.jas_si_agent_task_claim(uuid,integer)",
    "public.jas_si_agent_task_renew(uuid,uuid,bigint,integer)",
    "public.jas_si_agent_task_ack_cancel(uuid,uuid,bigint)",
    "public.jas_si_agent_task_report(uuid,uuid,bigint,jsonb)",
    "public.jas_si_agent_task_fail(uuid,uuid,bigint,text,integer)",
)
VERIFIER_FUNCTIONS = (
    "public.jas_si_agent_task_verification_claim(integer,integer)",
    "public.jas_si_agent_task_verification_record_inconclusive(uuid,uuid,uuid,text)",
    "public.jas_si_agent_task_verification_release(uuid,uuid,uuid)",
    "public.jas_si_agent_task_finalize_success(uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
    "public.jas_si_agent_evidence_request_claim(integer,integer)",
    "public.jas_si_agent_evidence_request_record_inconclusive(uuid,uuid,uuid,uuid,text)",
    "public.jas_si_agent_evidence_request_finalize_success(uuid,uuid,uuid,uuid,uuid,text,bytea,jsonb,timestamptz)",
)


class AgentTaskHostPreflightTests(unittest.TestCase):
    def setUp(self):
        self.cursor = MagicMock()
        self.connection = MagicMock()
        self.connection.__enter__.return_value = self.connection
        self.connection.cursor.return_value.__enter__.return_value = self.cursor
        self.psycopg = types.SimpleNamespace(connect=MagicMock(return_value=self.connection))
        self.patch = patch.dict(sys.modules, {"psycopg": self.psycopg})
        self.patch.start()
        self.addCleanup(self.patch.stop)

    @staticmethod
    def valid_row(login, role, routine_count):
        return (
            login, role, False, False, False, False, False,
            *([True] * routine_count),
            *([False] * 33),
        )

    def test_worker_preflight_checks_role_and_all_worker_routines(self):
        self.cursor.fetchone.return_value = self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        )
        verify_agent_host_database_access(
            "postgresql://not-logged",
            capability_role="jas_si_agent_worker",
            expected_login="jas_si_agent_worker_login",
            required_functions=WORKER_FUNCTIONS,
        )
        self.psycopg.connect.assert_called_once_with(
            "postgresql://not-logged", connect_timeout=5
        )
        query, params = self.cursor.execute.call_args.args
        self.assertIn("session_user", query)
        self.assertIn("current_user", query)
        self.assertIn("pg_auth_members", query)
        self.assertIn("membership.inherit_option IS DISTINCT FROM FALSE", query)
        self.assertIn("membership.set_option IS DISTINCT FROM TRUE", query)
        self.assertIn("membership.admin_option IS DISTINCT FROM FALSE", query)
        self.assertIn("membership.inherit_option IS DISTINCT FROM FALSE", query)
        self.assertIn("membership.set_option IS DISTINCT FROM TRUE", query)
        self.assertIn("membership.admin_option IS DISTINCT FROM FALSE", query)
        self.assertEqual(
            params,
            ("jas_si_agent_verifier",
             ["jas_si_agent_task_owner", "jas_si_github_reconciler",
              "jas_si_runtime", "jas_si_provisioner", "neondb_owner"],
             *WORKER_FUNCTIONS),
        )
        self.assertEqual(
            self.cursor.execute.call_args_list[0].args[0],
            "SET ROLE jas_si_agent_worker",
        )

    def test_verifier_preflight_checks_separate_role_and_all_lifecycle_routines(self):
        self.cursor.fetchone.return_value = self.valid_row(
            "jas_si_agent_verifier_login", "jas_si_agent_verifier", 7
        )
        verify_agent_host_database_access(
            "postgresql://not-logged",
            capability_role="jas_si_agent_verifier",
            expected_login="jas_si_agent_verifier_login",
            required_functions=VERIFIER_FUNCTIONS,
        )
        self.assertEqual(
            self.cursor.execute.call_args.args[1][0],
            "jas_si_agent_worker",
        )

    def test_accepts_validated_per_instance_worker_login(self):
        self.cursor.fetchone.return_value = self.valid_row(
            "jas_si_agent_worker_login_instance_02", "jas_si_agent_worker", 5
        )
        verify_agent_host_database_access(
            "postgresql://not-logged",
            capability_role="jas_si_agent_worker",
            expected_login="jas_si_agent_worker_login_instance_02",
            required_functions=WORKER_FUNCTIONS,
        )

    def test_accepts_validated_per_instance_verifier_login(self):
        self.cursor.fetchone.return_value = self.valid_row(
            "jas_si_agent_verifier_login_instance_02", "jas_si_agent_verifier", 7
        )
        verify_agent_host_database_access(
            "postgresql://not-logged",
            capability_role="jas_si_agent_verifier",
            expected_login="jas_si_agent_verifier_login_instance_02",
            required_functions=VERIFIER_FUNCTIONS,
        )

    def test_rejects_unbounded_or_wrong_prefix_instance_login(self):
        for role, login, functions in (
            ("jas_si_agent_worker", "jas_si_agent_verifier_login_instance_02", WORKER_FUNCTIONS),
            ("jas_si_agent_worker", "jas_si_agent_worker_login_" + "x" * 33, WORKER_FUNCTIONS),
            ("jas_si_agent_verifier", "jas_si_agent_verifier_login_BAD", VERIFIER_FUNCTIONS),
        ):
            with self.subTest(login=login), self.assertRaises(AgentHostPreflightError):
                verify_agent_host_database_access(
                    "postgresql://not-logged",
                    capability_role=role,
                    expected_login=login,
                    required_functions=functions,
                )

    def test_rejects_membership_in_opposite_capability_role(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[2] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_unsafe_capability_role_attributes(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[6] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_unsafe_login_role_attributes(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[3] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_non_set_only_or_admin_capability_membership(self):
        # The SQL preflight folds login attributes and every grantor row's
        # capability membership options into the unsafe-login predicate.
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[3] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_unexpected_role_membership(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[5] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_membership_in_privileged_owner_or_reconciler_roles(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[4] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_verifier_direct_task_insert_privilege(self):
        row = list(self.valid_row(
            "jas_si_agent_verifier_login", "jas_si_agent_verifier", 7
        ))
        row[7 + 7 + 1] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_verifier",
                expected_login="jas_si_agent_verifier_login",
                required_functions=VERIFIER_FUNCTIONS,
            )

    def test_rejects_verifier_direct_evidence_request_insert_privilege(self):
        row = list(self.valid_row(
            "jas_si_agent_verifier_login", "jas_si_agent_verifier", 7
        ))
        # The third table group is evidence_requests; INSERT follows SELECT.
        row[7 + 7 + 22 + 1] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_verifier",
                expected_login="jas_si_agent_verifier_login",
                required_functions=VERIFIER_FUNCTIONS,
            )

    def test_rejects_verifier_evidence_column_update(self):
        row = list(self.valid_row(
            "jas_si_agent_verifier_login", "jas_si_agent_verifier", 7
        ))
        row[7 + 7 + 11 + 9] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_verifier",
                expected_login="jas_si_agent_verifier_login",
                required_functions=VERIFIER_FUNCTIONS,
            )

    def test_rejects_missing_inconclusive_lifecycle_function_grant(self):
        row = list(self.valid_row(
            "jas_si_agent_verifier_login", "jas_si_agent_verifier", 7
        ))
        # Routine grant columns follow seven identity/role safety fields:
        # task claim=7, inconclusive=8, release=9, finalize=10; evidence-request routines=11–13.
        row[8] = False
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_verifier",
                expected_login="jas_si_agent_verifier_login",
                required_functions=VERIFIER_FUNCTIONS,
            )

    def test_rejects_missing_role_membership(self):
        self.cursor.execute.side_effect = RuntimeError(
            "permission denied: cannot SET ROLE"
        )
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_missing_function_privilege(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[7] = False
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_direct_worker_table_insert(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        host_identity_result_columns = 7
        direct_table_insert_check_offset = 1
        row[host_identity_result_columns + len(WORKER_FUNCTIONS) + direct_table_insert_check_offset] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_worker_truncate_privilege(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[7 + 5 + 4] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_rejects_worker_column_level_select(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[7 + 5 + 7] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )

    def test_redacts_database_driver_errors(self):
        self.psycopg.connect.side_effect = RuntimeError(
            "password=do-not-leak"
        )
        with self.assertRaisesRegex(
            AgentHostPreflightError, "preflight failed"
        ) as caught:
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )
        self.assertNotIn("do-not-leak", str(caught.exception))
        self.assertEqual(caught.exception.reason_code, "connection_error")

    def test_reports_role_switch_failure_without_driver_details(self):
        self.cursor.execute.side_effect = RuntimeError(
            "permission denied: password=must-not-leak"
        )
        with self.assertRaises(AgentHostPreflightError) as caught:
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )
        self.assertEqual(caught.exception.reason_code, "role_switch_error")
        self.assertNotIn("must-not-leak", str(caught.exception))

    def test_reports_identity_mismatch_as_fixed_reason_code(self):
        self.cursor.fetchone.return_value = self.valid_row(
            "unexpected_login", "jas_si_agent_worker", 5
        )
        with self.assertRaises(AgentHostPreflightError) as caught:
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )
        self.assertEqual(caught.exception.reason_code, "identity_mismatch")

    def test_reports_routine_acl_failure_as_fixed_reason_code(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[7] = False
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError) as caught:
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )
        self.assertEqual(caught.exception.reason_code, "routine_acl")

    def test_reports_direct_table_privilege_as_fixed_reason_code(self):
        row = list(self.valid_row(
            "jas_si_agent_worker_login", "jas_si_agent_worker", 5
        ))
        row[7 + 5 + 1] = True
        self.cursor.fetchone.return_value = tuple(row)
        with self.assertRaises(AgentHostPreflightError) as caught:
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=WORKER_FUNCTIONS,
            )
        self.assertEqual(caught.exception.reason_code, "direct_table_privilege")

    def test_rejects_unknown_role_and_untrusted_routine_signature(self):
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_admin",
                expected_login="jas_si_admin_login",
                required_functions=WORKER_FUNCTIONS,
            )
        with self.assertRaises(AgentHostPreflightError):
            verify_agent_host_database_access(
                "postgresql://not-logged",
                capability_role="jas_si_agent_worker",
                expected_login="jas_si_agent_worker_login",
                required_functions=("public.anything(); DROP TABLE x; --",),
            )


if __name__ == "__main__":
    unittest.main()
