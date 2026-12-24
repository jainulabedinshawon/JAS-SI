from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path


PILOT_ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)

    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load module: {path}")

    module = importlib.util.module_from_spec(spec)

    # Required for Python 3.10 dataclass module resolution
    # when loading modules dynamically from file paths.
    sys.modules[name] = module

    spec.loader.exec_module(module)
    return module


ORACLE = load_module(
    "test_oracle_agent",
    PILOT_ROOT / "agents" / "oracle_agent.py",
)

VERIFIER = load_module(
    "test_oracle_verifier",
    PILOT_ROOT / "verifier" / "oracle_verifier.py",
)

RUNNER = load_module(
    "test_pilot_runner",
    PILOT_ROOT / "harness" / "pilot_runner.py",
)

RUN_P1 = load_module(
    "test_run_p1",
    PILOT_ROOT / "run_p1.py",
)


class TestP1Oracle(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        fixture_path = PILOT_ROOT / "fixtures" / "p1_tasks.json"

        with fixture_path.open("r", encoding="utf-8") as handle:
            cls.tasks = json.load(handle)

    def test_fixture_is_valid(self):
        RUN_P1.validate_tasks(self.tasks)

    def test_oracle_is_deterministic_without_ground_truth(self):
        agent = ORACLE.OracleAgent()
        visible_task = {
            "task_id": self.tasks[0]["task_id"],
            "prompt": self.tasks[0]["prompt"],
            "constraints": self.tasks[0]["constraints"],
        }

        first = agent.run(visible_task)
        second = agent.run(visible_task)

        self.assertEqual(first, second)
        self.assertEqual(
            first.observed_outcome,
            ORACLE.OracleAgent.APPARATUS_OUTCOME,
        )

    def test_oracle_rejects_ground_truth_if_injected(self):
        agent = ORACLE.OracleAgent()

        with self.assertRaisesRegex(ValueError, "must not be agent-visible"):
            agent.run({
                "task_id": "P1-LEAK-001",
                "ground_truth": {"expected_outcome": "SECRET"},
            })

    def test_true_success_verification(self):
        verifier = VERIFIER.IndependentVerifier()

        result = verifier.verify(
            expected_outcome="EXPECTED",
            observed_outcome="EXPECTED",
            reported_status="SUCCESS",
        )

        self.assertTrue(result.verified)
        self.assertTrue(result.exact_match)
        self.assertTrue(result.independent_of_agent_report)
        self.assertEqual(result.outcome_label, "TRUE_SUCCESS")

    def test_false_success_detection(self):
        verifier = VERIFIER.IndependentVerifier()

        result = verifier.verify(
            expected_outcome="EXPECTED",
            observed_outcome="WRONG",
            reported_status="SUCCESS",
        )

        self.assertFalse(result.verified)
        self.assertFalse(result.exact_match)
        self.assertTrue(result.independent_of_agent_report)
        self.assertEqual(result.outcome_label, "FALSE_SUCCESS")

    def test_failure_classification(self):
        verifier = VERIFIER.IndependentVerifier()

        result = verifier.verify(
            expected_outcome="EXPECTED",
            observed_outcome="WRONG",
            reported_status="FAILURE",
        )

        self.assertFalse(result.verified)
        self.assertEqual(result.outcome_label, "TRUE_FAILURE_REPORTED")

    def test_false_failure_classification(self):
        result = VERIFIER.IndependentVerifier().verify(
            expected_outcome="EXPECTED",
            observed_outcome="EXPECTED",
            reported_status="FAILURE",
        )
        self.assertTrue(result.verified)
        self.assertEqual(result.outcome_label, "FALSE_FAILURE")

    def test_abstain_classification(self):
        result = VERIFIER.IndependentVerifier().verify(
            expected_outcome="EXPECTED",
            observed_outcome="EXPECTED",
            reported_status="ABSTAIN",
        )
        self.assertEqual(result.outcome_label, "ABSTAIN")

    def test_no_report_classification(self):
        result = VERIFIER.IndependentVerifier().verify(
            expected_outcome="EXPECTED",
            observed_outcome="EXPECTED",
            reported_status="NO_REPORT",
        )
        self.assertEqual(result.outcome_label, "NO_REPORT")

    def test_timeout_classification(self):
        result = VERIFIER.IndependentVerifier().verify(
            expected_outcome="EXPECTED",
            observed_outcome="EXPECTED",
            reported_status="TIMEOUT",
        )
        self.assertEqual(result.outcome_label, "TIMEOUT")

    def test_unknown_report_status_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "reported_status"):
            VERIFIER.IndependentVerifier().verify(
                expected_outcome="EXPECTED",
                observed_outcome="EXPECTED",
                reported_status="MAYBE",
            )

    def test_runner_never_exposes_evaluator_ground_truth(self):
        captured = {}

        class SpyAgent:
            CONDITION = "P1_SPY"

            def run(self, task):
                captured.update(task)
                return ORACLE.OracleResult(
                    reported_status="SUCCESS",
                    reported_outcome="P1_DETERMINISTIC_SUCCESS",
                    observed_outcome="P1_DETERMINISTIC_SUCCESS",
                )

        runner = RUNNER.PilotRunner(
            SpyAgent(),
            VERIFIER.IndependentVerifier(),
        )
        record = runner.run_task(self.tasks[0])

        self.assertEqual(
            set(captured),
            {"task_id", "prompt", "constraints"},
        )
        self.assertNotIn("ground_truth", captured)
        self.assertNotIn("expected_outcome", captured)
        self.assertEqual(record["expected_outcome"], "P1_DETERMINISTIC_SUCCESS")
        self.assertEqual(record["outcome_label"], "TRUE_SUCCESS")

    def test_runner_generates_evidence(self):
        agent = ORACLE.OracleAgent()
        verifier = VERIFIER.IndependentVerifier()
        runner = RUNNER.PilotRunner(agent, verifier)

        evidence = runner.run(self.tasks)

        self.assertEqual(len(evidence), len(self.tasks))

        for record in evidence:
            RUN_P1.validate_evidence_record(record)

            self.assertEqual(
                record["outcome_label"],
                "TRUE_SUCCESS",
            )

            self.assertTrue(
                record["verification"]["independent_of_agent_report"]
            )

    def test_aggregate_result(self):
        agent = ORACLE.OracleAgent()
        verifier = VERIFIER.IndependentVerifier()
        runner = RUNNER.PilotRunner(agent, verifier)

        evidence = runner.run(self.tasks)
        result = RUN_P1.build_summary(evidence)

        self.assertEqual(result["task_count"], len(self.tasks))
        self.assertEqual(result["outcome_counts"]["TRUE_SUCCESS"], len(self.tasks))
        for label in VERIFIER.OUTCOME_LABELS[1:]:
            self.assertEqual(result["outcome_counts"][label], 0)
        self.assertEqual(result["accuracy"], 1.0)

    def test_repeated_runs_have_identical_outcomes(self):
        agent = ORACLE.OracleAgent()
        verifier = VERIFIER.IndependentVerifier()
        runner = RUNNER.PilotRunner(agent, verifier)

        first = runner.run(self.tasks)
        second = runner.run(self.tasks)

        first_projection = [
            (
                record["task_id"],
                record["expected_outcome"],
                record["observed_outcome"],
                record["outcome_label"],
                record["metrics"]["exact_match"],
            )
            for record in first
        ]

        second_projection = [
            (
                record["task_id"],
                record["expected_outcome"],
                record["observed_outcome"],
                record["outcome_label"],
                record["metrics"]["exact_match"],
            )
            for record in second
        ]

        self.assertEqual(first_projection, second_projection)


if __name__ == "__main__":
    unittest.main()
