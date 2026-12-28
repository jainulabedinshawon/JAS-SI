<div align="center">

# 📦 JAS-SI Release Management

**Core releases · SDK versioning · Distribution safeguards**

![Core](https://img.shields.io/badge/CORE-v0.1.0-3949AB?style=for-the-badge)
![Distribution](https://img.shields.io/badge/DISTRIBUTION-PROPRIETARY-6D4C41?style=for-the-badge)
![Benchmark](https://img.shields.io/badge/BENCHMARK-NOT%20FROZEN-F9A825?style=for-the-badge)

</div>

---

This document governs JAS-SI Core releases. It is separate from the PHP SDK changelog.


## 🏷️ Current published release

- Product: JAS-SI Core
- Version/tag: `v0.1.0`
- GitHub release: https://github.com/jainulabedinshawon/JAS-SI/releases/tag/v0.1.0
- The published release currently has no uploaded binary/package assets. GitHub provides source archives for the tag; those archives are not a separately validated wheel distribution.
- The release notes describe a Core package validation workflow. They explicitly limit the claims: Core does not execute external actions, caller-submitted observations are not independent evidence collection, and per-process rate limiting is not distributed rate limiting.

## 🧭 Verified operational status — 2026-12-28

| Area | Current status |
|---|---|
| Runtime / issuance DB branch identity | **VERIFIED — expected Staging branch** |
| API-key pepper/digest parity | **NOT VERIFIED** |
| Usage metering and task persistence | **BLOCKED — failure investigation open** |
| Worker and independent verifier | **NOT VERIFIED** |
| End-to-end Staging task lifecycle | **NOT VERIFIED** |
| Production readiness | **NOT CLAIMED** |

The Preview-only customer diagnostics endpoint returned `database_branch_match=true` and `expected_staging_branch_match=true`. This verifies that the configured runtime and customer key-issuance database connections resolve to the expected Neon Staging branch.

This result does **not** verify API-key pepper/digest parity, usage metering, task persistence, worker availability, independent verification, or a complete task lifecycle. The first real Staging task lifecycle remains **NOT VERIFIED**. Task submission remains blocked while the previously observed usage-metering failure is investigated. This snapshot does not assert Production readiness.

## 🧩 Product/version naming

- `JAS-SI Core` is the Python Core package and its GitHub release stream.
- `JAS-SI PHP SDK` is a separate SDK workstream. Its `CHANGELOG.md` is not the Core release history. The PHP SDK must not be represented as released until its own package, API compatibility, tests, and release artifact are verified.
- A repository tag or GitHub release for Core does not imply a PHP SDK release or a production-ready autonomous agent runtime.

## ✅ Required release gate

Before publishing a new Core release:
1. Confirm the tag points to the intended, reviewed commit.
2. Run exact-head CI and package build/install validation.
3. Verify wheel metadata and inclusion of the proprietary `LICENSE`.
4. Regenerate and verify dependency locks.
5. Produce a release-specific SBOM and verified third-party license/notice inventory.
6. Attach the wheel only after installation testing; attach SBOM, notices, and SHA-256 checksums.
7. Write release notes that distinguish implemented, tested, integrated, and independently verified behavior.
8. State known limitations and deployment/runtime status; do not equate CI or deployment readiness with production verification.
9. Check that no secrets, customer data, or private configuration are included in artifacts.

## 🔒 Distribution restrictions

The repository is marked proprietary and includes `Private :: Do Not Upload` package metadata. Do not publish the package to PyPI or another public package index without a separate explicit distribution decision and review. The existence of a GitHub source archive does not grant reuse rights beyond the repository's applicable terms.

## ⚖️ Customer-facing legal documents

A GitHub repository license is not a SaaS Terms of Service, Privacy Policy, or Acceptable Use Policy. Those documents must be drafted against the actual deployed data flows, subprocessors, retention/deletion practices, security controls, pricing, support commitments, and governing law, then reviewed for the applicable jurisdictions before customer-facing publication. This repository currently does not treat those documents as complete.
