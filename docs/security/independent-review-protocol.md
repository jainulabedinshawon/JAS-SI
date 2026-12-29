# JAS-SI Independent Review Protocol

Status: proposed process; not a GitHub branch-protection rule and not a substitute for a required human approval.

## Purpose

JAS-SI uses evidence-based completion gates. A successful CI run proves only that the configured checks passed for a particular commit. It does not prove that the change is correct, independently reviewed, deployed, or production-verified.

This protocol makes review reproducible when the project has no dedicated human reviewer available, while keeping the distinction between automated analysis and GitHub approval explicit.

## Reviewer separation

For every non-trivial pull request, record these roles separately:

1. **Author** — proposes the code and explains the intended behavior.
2. **CI** — executes repository-configured tests and checks against the PR commit.
3. **Independent technical reviewer** — starts from the base and head commits, reads the complete diff and relevant surrounding code, and forms a separate conclusion. The reviewer must not rely only on the author's summary or test names.
4. **Adversarial reviewer** — actively looks for failure modes: authorization bypass, tenant-crossing, fail-open behavior, replay/race conditions, secret leakage, unsafe retries, and tests that pass without exercising the real component.
5. **Verifier** — checks that each review claim is supported by reproducible evidence and records unresolved limitations.
6. **Repository owner** — retains responsibility for merge, deployment, destructive changes, and any approval that repository policy reserves for a human.

A second prompt to the same agent, in the same reasoning session and with the same assumptions, is not independent review. Prefer a separate agent/session with a clean context and read-only repository access. If that is unavailable, label the result **self-audit only**.

## Required review record

For each PR, preserve a short record containing:

- PR number and URL.
- Exact base SHA and head SHA reviewed.
- Reviewer identity/type: independent agent, separate session, automated scanner, or human.
- Files and relevant call paths examined.
- CI workflow names, run URLs/IDs, commit SHA, and final conclusions.
- Tests actually executed by the reviewer (not merely listed in CI).
- Findings with severity, file/line, impact, and reproduction/evidence.
- Explicit limitations, unverified assumptions, and remaining blockers.
- Final disposition: PASS, PASS_WITH_NONBLOCKING_NOTES, CHANGES_REQUESTED, or NOT_VERIFIED.

Never record PASS when the reviewer could not inspect the diff, when the commit changed during review, or when a material test was skipped or unavailable. Re-run review after the head SHA changes.

## Review checklist

### Correctness and scope
- Does the implementation satisfy the stated behavior without unrelated refactoring?
- Are error paths, retries, shutdown, concurrency, and state transitions correct?
- Do tests cover both success and failure paths, including recovery?

### Security and isolation
- Are authorization checks enforced at the trusted boundary?
- Are tenant identity and database principal boundaries preserved?
- Does missing or invalid configuration fail closed?
- Can logs, errors, test artifacts, or health endpoints disclose secrets or tenant data?
- Are credentials, permissions, and network access least-privileged?

### Evidence quality
- Does each test exercise the real component under review rather than a mock or substitute?
- Are integration claims supported by integration evidence?
- Are CI results tied to the exact reviewed head SHA?
- Are readiness, deployment, and production claims distinguished from unit-test success?

### Change hygiene
- Are lockfiles, generated artifacts, migrations, and documentation consistent?
- Are workflows pinned and permissions minimal?
- Is there a rollback or recovery path for operationally significant changes?

## Decision rules

- PASS: no unresolved material findings; required checks passed; evidence is tied to the reviewed SHA.
- PASS_WITH_NONBLOCKING_NOTES: only low-risk, explicitly documented follow-ups remain.
- CHANGES_REQUESTED: a reproducible correctness, security, isolation, or test-quality defect remains.
- NOT_VERIFIED: evidence is missing, the reviewed SHA changed, a required check did not run, or the reviewer lacked access/context.

A passing automated or agent review is evidence for maintainers; it is not a GitHub APPROVED review unless a reviewer actually submits one through GitHub. Do not fabricate review submissions, impersonate a human, or weaken branch protection to make a PR mergeable.

## Merge and deployment boundary

- Keep a PR open when repository policy requires a human review and none is available.
- A green CI result and an agent review do not override required GitHub approvals.
- The repository owner may explicitly decide whether to merge a change when policy permits it; record that decision separately from technical review.
- Production deployment, irreversible database changes, credential changes, and paid infrastructure remain separate approval gates.
- After merge, verify the merged commit and deployment independently. READY for the API is not proof that Worker, Verifier, Broker, or the full agent runtime is ready.

## Current application to PRs #248–#251

This protocol itself does not approve any of these PRs. Their current review state and CI status must be re-fetched before decisions are made.

- #248 dependency updates: require a coherent resolver-generated lock set for the supported Python version, followed by lock verification and full CI. Do not hand-edit hashes.
- #249 GitHub Actions dependency update: verify the upstream action commit/tag and workflow behavior; passing CI does not supply an independent review.
- #250 verifier readiness: inspect both verifier and evidence-recollection failure paths, readiness revocation/recovery, and the actual production construction path.
- #251 Worker/Verifier image startup: distinguish real image startup checks from database-connected runtime verification; missing-configuration failure is not proof of a successful live poll cycle.

Until the exact current head SHA, CI evidence, independent review record, and applicable repository approval requirements are all known, the disposition is NOT_VERIFIED.
