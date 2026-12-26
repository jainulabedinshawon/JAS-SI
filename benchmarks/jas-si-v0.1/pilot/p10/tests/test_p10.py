from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
RUNNER_PATH = HERE / "run_p10.py"

spec = importlib.util.spec_from_file_location("p10_runner", RUNNER_PATH)
p10_runner = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(p10_runner)


class P10HeldoutVFLTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with p10_runner.FIXTURE.open("r", encoding="utf-8") as handle:
            cls.fixture = json.load(handle)

    def test_fixture_rejects_unknown_top_level_field(self):
        fixture = dict(self.fixture, unreviewed_metadata=True)
        with self.assertRaisesRegex(ValueError, "fixture schema mismatch"):
            p10_runner.validate_fixture(fixture)

    def test_fixture_rejects_missing_top_level_field(self):
        fixture = dict(self.fixture)
        del fixture["protocol"]
        with self.assertRaisesRegex(ValueError, "fixture schema mismatch"):
            p10_runner.validate_fixture(fixture)

    def test_fixture_rejects_unsupported_protocol_and_evidence_type(self):
        for field, value in (("protocol", "unknown"), ("evidence_type", "REAL_WORLD")):
            with self.subTest(field=field):
                fixture = dict(self.fixture, **{field: value})
                with self.assertRaisesRegex(ValueError, field):
                    p10_runner.validate_fixture(fixture)

    def test_fixture_rejects_non_numeric_or_mismatched_threshold(self):
        for value in (True, "0.10", 0.20):
            with self.subTest(value=value):
                fixture = dict(self.fixture, practical_threshold_delta=value)
                with self.assertRaisesRegex(ValueError, "practical_threshold_delta"):
                    p10_runner.validate_fixture(fixture)

    def test_seed_rejects_missing_and_unknown_fields(self):
        seed = dict(self.fixture["seeds"][0])
        seed.pop("heldout_evidence_id")
        with self.assertRaisesRegex(ValueError, "seed schema mismatch"):
            p10_runner.validate_seed(seed)

        seed = dict(self.fixture["seeds"][0], hidden_oracle="answer")
        with self.assertRaisesRegex(ValueError, "seed schema mismatch"):
            p10_runner.validate_seed(seed)

    def test_seed_rejects_non_object_and_invalid_identity_fields(self):
        with self.assertRaisesRegex(ValueError, "must be an object"):
            p10_runner.validate_seed([])

        for field, value in (("seed", True), ("training_evidence_id", " "), ("heldout_evidence_id", None)):
            with self.subTest(field=field):
                seed = dict(self.fixture["seeds"][0], **{field: value})
                with self.assertRaises(ValueError):
                    p10_runner.validate_seed(seed)

    def test_seed_collection_rejects_non_list_values(self):
        for seeds in (None, {}, (), "not-a-list"):
            with self.subTest(seeds=seeds):
                with self.assertRaisesRegex(ValueError, "seeds must be a list"):
                    p10_runner.validate_seed_collection(seeds)

    def test_exactly_ten_unique_seeds(self):
        seeds = self.fixture["seeds"]
        self.assertEqual(len(seeds), 10)
        self.assertEqual(
            {item["seed"] for item in seeds},
            set(range(1, 11)),
        )

    def test_training_and_heldout_evidence_are_disjoint(self):
        training = {
            item["training_evidence_id"]
            for item in self.fixture["seeds"]
        }
        heldout = {
            item["heldout_evidence_id"]
            for item in self.fixture["seeds"]
        }
        self.assertTrue(training.isdisjoint(heldout))

    def test_training_evidence_ids_must_be_unique_across_seeds(self):
        seeds = [dict(item) for item in self.fixture["seeds"]]
        seeds[1]["training_evidence_id"] = seeds[0]["training_evidence_id"]
        with self.assertRaisesRegex(ValueError, "Training evidence IDs must be unique"):
            p10_runner.validate_seed_collection(seeds)

    def test_heldout_evidence_ids_must_be_unique_across_seeds(self):
        seeds = [dict(item) for item in self.fixture["seeds"]]
        seeds[1]["heldout_evidence_id"] = seeds[0]["heldout_evidence_id"]
        with self.assertRaisesRegex(ValueError, "Held-out evidence IDs must be unique"):
            p10_runner.validate_seed_collection(seeds)

    def test_training_and_heldout_evidence_must_be_disjoint_across_seeds(self):
        seeds = [dict(item) for item in self.fixture["seeds"]]
        seeds[1]["heldout_evidence_id"] = seeds[0]["training_evidence_id"]
        with self.assertRaisesRegex(ValueError, "Training/held-out evidence leakage"):
            p10_runner.validate_seed_collection(seeds)

    def test_all_feedback_is_verified(self):
        for seed in self.fixture["seeds"]:
            with self.subTest(seed=seed["seed"]):
                self.assertIs(seed["verified_failure_feedback"], True)

    def test_false_success_rate_uses_correct_denominator(self):
        self.assertAlmostEqual(
            p10_runner.false_success_rate(7, 3), 0.30
        )
        self.assertAlmostEqual(
            p10_runner.false_success_rate(9, 1), 0.10
        )

    def test_zero_denominator_is_undefined(self):
        self.assertIsNone(p10_runner.false_success_rate(0, 0))

    def test_main_handles_zero_denominator_without_crashing(self):
        fixture = json.loads(json.dumps(self.fixture))
        fixture["seeds"][0]["baseline_true_success"] = 0
        fixture["seeds"][0]["baseline_false_success"] = 0

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture_path = root / "fixture.json"
            output_path = root / "result.json"
            fixture_path.write_text(json.dumps(fixture), encoding="utf-8")
            stdout = StringIO()

            with (
                patch.object(p10_runner, "FIXTURE", fixture_path),
                patch.object(p10_runner, "RESULTS_DIR", root),
                patch.object(p10_runner, "OUTPUT", output_path),
                redirect_stdout(stdout),
            ):
                exit_code = p10_runner.main()

            result = json.loads(output_path.read_text(encoding="utf-8"))

        self.assertEqual(exit_code, 1)
        self.assertIsNone(result["per_seed_results"][0]["baseline_false_success_rate"])
        self.assertIsNone(result["mean_baseline_false_success_rate"])
        self.assertFalse(result["fixture_practical_threshold_met"])
        self.assertIn('"mean_baseline_false_success_rate": null', stdout.getvalue())

    def test_synthetic_fixture_delta_is_not_an_empirical_threshold(self):
        results = [
            p10_runner.calculate_seed(seed)
            for seed in self.fixture["seeds"]
        ]
        improvements = [
            result["absolute_fsr_improvement"]
            for result in results
        ]
        self.assertTrue(all(value is not None for value in improvements))
        self.assertAlmostEqual(sum(improvements) / len(improvements), 0.20)
        self.assertGreaterEqual(
            sum(improvements) / len(improvements),
            p10_runner.DELTA,
        )

    def test_synthetic_fixture_cannot_pass_empirical_release_gate(self):
        result = {
            "evidence_type": "SYNTHETIC_DEVELOPMENT_FIXTURE",
            "independent_empirical_replications_established": False,
            "all_feedback_verified": True,
            "training_heldout_evidence_overlap_count": 0,
            "seed_count": 10,
            "required_seed_count": 10,
            "empirical_threshold_met": None,
        }
        self.assertFalse(p10_runner.empirical_release_gate_passed(result))

    def test_empirical_gate_rejects_missing_or_unknown_evidence_type(self):
        otherwise_valid = {
            "independent_empirical_replications_established": True,
            "all_feedback_verified": True,
            "training_heldout_evidence_overlap_count": 0,
            "seed_count": 10,
            "required_seed_count": 10,
            "empirical_threshold_met": True,
        }
        self.assertFalse(
            p10_runner.empirical_release_gate_passed(otherwise_valid)
        )
        self.assertFalse(
            p10_runner.empirical_release_gate_passed(
                dict(otherwise_valid, evidence_type="UNREVIEWED_SOURCE")
            )
        )

    def test_empirical_gate_requires_explicit_real_world_evidence_type(self):
        otherwise_valid = {
            "evidence_type": "INDEPENDENT_REAL_WORLD_EMPIRICAL_DATA",
            "independent_empirical_replications_established": True,
            "all_feedback_verified": True,
            "training_heldout_evidence_overlap_count": 0,
            "seed_count": 10,
            "required_seed_count": 10,
            "empirical_threshold_met": True,
        }
        self.assertFalse(
            p10_runner.empirical_release_gate_passed(otherwise_valid)
        )

    def test_identical_seed_outcomes_are_counted_as_one_signature(self):
        signatures = {
            (
                seed["baseline_true_success"],
                seed["baseline_false_success"],
                seed["post_feedback_true_success"],
                seed["post_feedback_false_success"],
            )
            for seed in self.fixture["seeds"]
        }
        self.assertEqual(len(signatures), 1)

    def test_each_seed_has_non_overlapping_evidence_ids(self):
        for seed in self.fixture["seeds"]:
            with self.subTest(seed=seed["seed"]):
                self.assertNotEqual(
                    seed["training_evidence_id"],
                    seed["heldout_evidence_id"],
                )

    def test_apparatus_gate_requires_fixture_threshold(self):
        valid = {
            "all_feedback_verified": True,
            "training_heldout_evidence_overlap_count": 0,
            "seed_count": 10,
            "required_seed_count": 10,
            "fixture_practical_threshold_met": True,
        }
        self.assertTrue(p10_runner.apparatus_gate_passed(valid))

        below_threshold = dict(valid, fixture_practical_threshold_met=False)
        self.assertFalse(p10_runner.apparatus_gate_passed(below_threshold))

        missing_threshold = dict(valid)
        missing_threshold.pop("fixture_practical_threshold_met")
        self.assertFalse(p10_runner.apparatus_gate_passed(missing_threshold))

    def test_apparatus_gate_requires_every_integrity_condition(self):
        valid = {
            "all_feedback_verified": True,
            "training_heldout_evidence_overlap_count": 0,
            "seed_count": 10,
            "required_seed_count": 10,
            "practical_threshold_met": True,
        }
        for key, value in (
            ("all_feedback_verified", False),
            ("training_heldout_evidence_overlap_count", 1),
            ("seed_count", 9),
            ("required_seed_count", 9),
        ):
            with self.subTest(field=key):
                self.assertFalse(
                    p10_runner.apparatus_gate_passed(dict(valid, **{key: value}))
                )


if __name__ == "__main__":
    unittest.main()
