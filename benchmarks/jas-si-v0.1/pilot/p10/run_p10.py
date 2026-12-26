from __future__ import annotations

import json
from pathlib import Path
from statistics import mean
from typing import Any

ROOT = Path(__file__).resolve().parent
FIXTURE = ROOT / "fixtures" / "p10_heldout_cases.json"
RESULTS_DIR = ROOT.parent / "results"
OUTPUT = RESULTS_DIR / "p10_heldout_vfl_result.json"

REQUIRED_SEEDS = 10
DELTA = 0.10


def false_success_rate(true_success: int, false_success: int) -> float | None:
    """FSR denominator is TRUE_SUCCESS + FALSE_SUCCESS."""
    denominator = true_success + false_success
    if denominator == 0:
        return None
    return false_success / denominator


def mean_or_none(values: list[float | None]) -> float | None:
    """Return a mean only when every observation is defined."""
    if not values or any(value is None for value in values):
        return None
    return mean(values)


def validate_seed(seed: dict[str, Any]) -> None:
    if not isinstance(seed, dict):
        raise ValueError("P10 seed must be an object.")

    required_fields = {
        "seed", "training_evidence_id", "heldout_evidence_id",
        "verified_failure_feedback", "baseline_true_success",
        "baseline_false_success", "post_feedback_true_success",
        "post_feedback_false_success",
    }
    missing = required_fields - seed.keys()
    unknown = seed.keys() - required_fields
    if missing or unknown:
        raise ValueError(
            f"P10 seed schema mismatch: missing={sorted(missing)}, "
            f"unknown={sorted(unknown)}"
        )

    if type(seed["seed"]) is not int or seed["seed"] < 1:
        raise ValueError("P10 seed ID must be a positive integer.")

    for field in ("training_evidence_id", "heldout_evidence_id"):
        if not isinstance(seed[field], str) or not seed[field].strip():
            raise ValueError(f"Seed {seed['seed']}: {field} must be a non-empty string.")

    count_fields = (
        "baseline_true_success",
        "baseline_false_success",
        "post_feedback_true_success",
        "post_feedback_false_success",
    )

    for field in count_fields:
        value = seed[field]
        if type(value) is not int or value < 0:
            raise ValueError(
                f"Seed {seed['seed']}: {field} must be a non-negative integer."
            )

    if seed["verified_failure_feedback"] is not True:
        raise ValueError(
            f"Seed {seed['seed']}: feedback must be independently verified."
        )

    if not seed["training_evidence_id"] or not seed["heldout_evidence_id"]:
        raise ValueError(
            f"Seed {seed['seed']}: evidence IDs must not be empty."
        )

    if seed["training_evidence_id"] == seed["heldout_evidence_id"]:
        raise ValueError(
            f"Seed {seed['seed']}: training and held-out evidence overlap."
        )


def calculate_seed(seed: dict[str, Any]) -> dict[str, Any]:
    validate_seed(seed)

    baseline = false_success_rate(
        seed["baseline_true_success"],
        seed["baseline_false_success"],
    )
    post_feedback = false_success_rate(
        seed["post_feedback_true_success"],
        seed["post_feedback_false_success"],
    )

    if baseline is None or post_feedback is None:
        improvement = None
    else:
        improvement = baseline - post_feedback

    return {
        "seed": seed["seed"],
        "training_evidence_id": seed["training_evidence_id"],
        "heldout_evidence_id": seed["heldout_evidence_id"],
        "baseline_false_success_rate": baseline,
        "post_feedback_false_success_rate": post_feedback,
        "absolute_fsr_improvement": improvement,
        "feedback_verified": seed["verified_failure_feedback"],
    }


def apparatus_gate_passed(result: dict[str, Any]) -> bool:
    """Validate the synthetic apparatus without making an empirical claim."""
    return (
        result.get("all_feedback_verified") is True
        and result.get("training_heldout_evidence_overlap_count") == 0
        and result.get("seed_count") == REQUIRED_SEEDS
        and result.get("required_seed_count") == REQUIRED_SEEDS
        and result.get("fixture_practical_threshold_met") is True
    )


def empirical_release_gate_passed(result: dict[str, Any]) -> bool:
    """Synthetic fixtures can never satisfy the empirical release gate."""
    # Metadata fields are caller-controlled and cannot establish provenance.
    # Until signed/independently reviewed evidence manifests are implemented,
    # this gate must remain closed for every input.
    return False


def validate_seed_collection(seeds: Any) -> int:
    """Validate seed identity and evidence separation across the full cohort.

    Evidence IDs must be unique within each partition and disjoint between
    training and held-out partitions. This prevents repeated evidence from
    masquerading as ten independent seed records.
    """
    if not isinstance(seeds, list):
        raise ValueError("P10 seeds must be a list.")

    if len(seeds) != REQUIRED_SEEDS:
        raise ValueError(f"P10 requires exactly {REQUIRED_SEEDS} seeds.")

    for item in seeds:
        validate_seed(item)

    seed_ids = [item["seed"] for item in seeds]
    if len(set(seed_ids)) != REQUIRED_SEEDS:
        raise ValueError("P10 seed IDs must be unique.")

    if set(seed_ids) != set(range(1, REQUIRED_SEEDS + 1)):
        raise ValueError("Expected seed IDs 1 through 10.")

    training_ids = []
    heldout_ids = []

    for item in seeds:
        training_ids.append(item["training_evidence_id"])
        heldout_ids.append(item["heldout_evidence_id"])

    if len(set(training_ids)) != REQUIRED_SEEDS:
        raise ValueError("Training evidence IDs must be unique across seeds.")

    if len(set(heldout_ids)) != REQUIRED_SEEDS:
        raise ValueError("Held-out evidence IDs must be unique across seeds.")

    overlap = set(training_ids) & set(heldout_ids)
    if overlap:
        raise ValueError(
            f"Training/held-out evidence leakage detected: {sorted(overlap)}"
        )

    return len(overlap)


def validate_fixture(fixture: Any) -> list[dict[str, Any]]:
    if not isinstance(fixture, dict):
        raise ValueError("P10 fixture must be a JSON object.")

    required_fields = {"protocol", "evidence_type", "practical_threshold_delta", "seeds"}
    missing = required_fields - fixture.keys()
    unknown = fixture.keys() - required_fields
    if missing or unknown:
        raise ValueError(
            f"P10 fixture schema mismatch: missing={sorted(missing)}, "
            f"unknown={sorted(unknown)}"
        )

    if fixture["protocol"] != "JAS-SI-P10-HELDOUT-VFL-DEVELOPMENT-v0.1":
        raise ValueError("P10 fixture protocol is missing or unsupported.")
    if fixture["evidence_type"] != "SYNTHETIC_DEVELOPMENT_FIXTURE":
        raise ValueError("P10 fixture evidence_type is unsupported.")
    threshold = fixture["practical_threshold_delta"]
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        raise ValueError("P10 practical_threshold_delta must be numeric.")
    if threshold != DELTA:
        raise ValueError(
            "Fixture practical_threshold_delta does not match the "
            f"runner's declared DELTA ({DELTA})."
        )

    validate_seed_collection(fixture["seeds"])
    return fixture["seeds"]


def main() -> int:
    with FIXTURE.open("r", encoding="utf-8") as handle:
        fixture = json.load(handle)

    seeds = validate_fixture(fixture)
    if fixture.get("practical_threshold_delta") != DELTA:
        raise ValueError(
            "Fixture practical_threshold_delta does not match the "
            f"runner's declared DELTA ({DELTA})."
        )

    overlap_count = validate_seed_collection(seeds)

    per_seed = [calculate_seed(item) for item in seeds]
    improvements = [
        item["absolute_fsr_improvement"] for item in per_seed
    ]

    if any(value is None for value in improvements):
        mean_improvement = None
        threshold_met = False
    else:
        mean_improvement = mean(improvements)
        threshold_met = mean_improvement >= DELTA

    outcome_signatures = {
        (
            item["baseline_true_success"],
            item["baseline_false_success"],
            item["post_feedback_true_success"],
            item["post_feedback_false_success"],
        )
        for item in seeds
    }

    baseline_rates = [
        item["baseline_false_success_rate"] for item in per_seed
    ]
    post_rates = [
        item["post_feedback_false_success_rate"] for item in per_seed
    ]

    result = {
        "protocol": fixture["protocol"],
        "condition": "P10_HELDOUT_VERIFIED_FAILURE_LEARNING",
        "evidence_type": fixture["evidence_type"],
        "seed_count": len(seeds),
        "required_seed_count": REQUIRED_SEEDS,
        "practical_threshold_delta": fixture["practical_threshold_delta"],
        "mean_baseline_false_success_rate": mean_or_none(baseline_rates),
        "mean_post_feedback_false_success_rate": mean_or_none(post_rates),
        "mean_absolute_fsr_improvement": mean_improvement,
        "fixture_practical_threshold_met": threshold_met,
        "practical_threshold_met": None,
        "empirical_threshold_met": None,
        "distinct_seed_outcome_count": len(outcome_signatures),
        "independent_empirical_replications_established": False,
        "empirical_release_gate_passed": False,
        "training_heldout_evidence_overlap_count": overlap_count,
        "all_feedback_verified": all(
            item["verified_failure_feedback"] is True for item in seeds
        ),
        "per_seed_results": per_seed,
        "limitations": [
            "Synthetic development fixture only.",
            "The fixture encodes outcomes; it does not train a real agent.",
            "No independent external evaluator is used in this apparatus.",
            "Threshold attainment is not statistical significance.",
            "No claim of real-world verified-failure learning is established.",
            "All ten fixture seeds currently encode identical outcome counts.",
            "Distinct fixture identifiers do not establish independent experimental replications.",
            "The synthetic fixture cannot satisfy the empirical release gate or establish a practical threshold.",
        ],
    }

    result["apparatus_gate_passed"] = apparatus_gate_passed(result)
    result["empirical_release_gate_passed"] = empirical_release_gate_passed(result)

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(
            result,
            handle,
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        )
        handle.write("\n")

    print(json.dumps(result, indent=2, sort_keys=True))

    # Exit status validates only the synthetic apparatus. Empirical release
    # remains blocked until independently generated evidence is supplied.
    return 0 if result["apparatus_gate_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
