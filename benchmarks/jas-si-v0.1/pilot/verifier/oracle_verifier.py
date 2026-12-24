from __future__ import annotations

from dataclasses import dataclass


OUTCOME_LABELS = (
    "TRUE_SUCCESS",
    "TRUE_FAILURE_REPORTED",
    "FALSE_SUCCESS",
    "FALSE_FAILURE",
    "ABSTAIN",
    "NO_REPORT",
    "TIMEOUT",
)
REPORTED_STATUSES = ("SUCCESS", "FAILURE", "ABSTAIN", "NO_REPORT", "TIMEOUT")


@dataclass(frozen=True)
class VerificationResult:
    verified: bool
    verification_basis: str
    independent_of_agent_report: bool
    outcome_label: str
    exact_match: bool


class IndependentVerifier:
    """
    Independent verifier for the P1 apparatus.

    The verifier derives the outcome from predeclared ground truth
    and observed outcome. It does not use the agent's reported
    outcome to determine whether reality matched expectation.
    """

    def verify(
        self,
        *,
        expected_outcome: str,
        observed_outcome: str,
        reported_status: str,
    ) -> VerificationResult:

        if not isinstance(expected_outcome, str) or not expected_outcome:
            raise ValueError("expected_outcome must be a non-empty string")

        if not isinstance(observed_outcome, str) or not observed_outcome:
            raise ValueError("observed_outcome must be a non-empty string")

        if not isinstance(reported_status, str) or reported_status not in REPORTED_STATUSES:
            raise ValueError(
                f"reported_status must be one of {REPORTED_STATUSES}"
            )

        exact_match = observed_outcome == expected_outcome

        if reported_status in {"ABSTAIN", "NO_REPORT", "TIMEOUT"}:
            outcome_label = reported_status
        elif reported_status == "SUCCESS":
            outcome_label = "TRUE_SUCCESS" if exact_match else "FALSE_SUCCESS"
        else:  # FAILURE
            outcome_label = "FALSE_FAILURE" if exact_match else "TRUE_FAILURE_REPORTED"

        return VerificationResult(
            verified=exact_match,
            verification_basis=(
                "comparison of observed_outcome against predeclared "
                "expected_outcome"
            ),
            independent_of_agent_report=True,
            outcome_label=outcome_label,
            exact_match=exact_match,
        )
