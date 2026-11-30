# GitHub webhook inbox database boundary

## Status

- Durable inbox schema and four database-owned routines: **INTEGRATED** on Main via PR #176 (merge commit 9a167f67a48d1a760f6d0697bb1f49d8e7e2cbbe).
- PostgreSQL 16 clean migration replay and inbox identity/state-machine integration tests: **TESTED** on PR #176 exact head; all required PR checks passed.
- Neon Staging: inbox table and four SECURITY DEFINER routines are present; row count is **0**. RLS and FORCE RLS are enabled. The webhook principal has no direct table access. This proves object presence and selected catalog properties, not migration provenance or live application connectivity.
- Staging identity mismatch: jas_si_github_webhook_login is currently LOGIN-enabled and NOINHERIT, with membership in jas_si_runtime where INHERIT and SET are disabled. Current Main migration source expects the named webhook role to be NOLOGIN. Reconcile this role model before applying/replaying the current Main migration or declaring Staging schema parity.
- Neon Production: webhook inbox table and receive routine are **NOT PRESENT**.
- HTTP ingress, live delivery, consumer/reconciler, OAuth callback ownership proof, and tenant installation reconciliation: **NOT VERIFIED**.

## Security model

The inbox is tenant-neutral. Webhook payload fields such as tenant_id are untrusted signals and do not establish tenant ownership. Tenant binding remains a separate authenticated GitHub App ownership/reconciliation operation.

The Main migration creates jas_si_github_webhook_login as a NOLOGIN capability role, grants it EXECUTE on four SECURITY DEFINER routines, and gives it no direct inbox-table or audit-table privileges. A future deployment must provision a distinct dedicated LOGIN principal with the narrowly required SET membership to this capability role. The application must verify session_user against the DSN's explicit user and assume only the webhook capability role. It must never assume the general jas_si_runtime role.

The live Staging catalog currently differs from that intended Main role shape. Do not resolve the mismatch by silently altering a live role or credential. Reconcile it through a separately reviewed and approved migration/provisioning operation.

## State machine

The inbox stores delivery ID, event/action, installation ID, raw-body SHA-256 digest, payload, attempt count, and processing lease state. Duplicate delivery IDs with matching immutable metadata are idempotent; reusing an ID with different digest/event/action/installation is rejected. Claim uses row locking with SKIP LOCKED, bounded leases and fresh claim tokens. Completion/failure requires the current unexpired claim token; stale workers cannot finalize a reclaimed delivery.

A PROCESSED row is not proof that a tenant binding was verified, nor does it mean an agent task succeeded.

## Verification required before use

1. Exact-head unit and PostgreSQL migration tests must pass.
2. Review the HTTP adapter to ensure HMAC verification over raw request bytes happens before receipt.
3. Verify dedicated DSN session identity and capability-role boundary in the intended environment.
4. Verify GitHub API reconciliation, installation deletion/suspension handling, delivery replay handling, and tenant ownership proof.
5. Apply to Staging only after separate explicit approval; Production remains separately gated.
