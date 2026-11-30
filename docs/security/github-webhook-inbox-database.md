# GitHub webhook inbox database boundary

## Status

- Durable inbox schema and database routines: **INTEGRATED** on `main` via PR #176 (merge commit `9a167f67a48d1a760f6d0697bb1f49d8e7e2cbbe`).
- Dedicated database login boundary: **IMPLEMENTED**; `jas_si_github_webhook_login` is created as `NOLOGIN`, with no direct inbox/audit table privileges.
- PostgreSQL 16 clean migration replay and inbox identity/state-machine integration tests: **TESTED** on PR #176 exact head (`e1793fa42ce06e342c9d794c596563fdc859b887`); all required PR checks passed.
- Staging and Production database application: **NOT VERIFIED / NOT APPLIED**.
- HTTP webhook ingress, HMAC-to-database wiring, inbox consumer/reconciler, live delivery, and tenant installation reconciliation: **NOT VERIFIED / NOT INCLUDED IN THIS DATABASE MILESTONE**.
- No staging or production database migration has been applied by this change.

## Security model

The inbox is tenant-neutral. Webhook payload fields such as `tenant_id` are untrusted signals and do not establish tenant ownership. Tenant binding remains a separate authenticated GitHub App ownership/reconciliation operation.

Only `jas_si_github_webhook_login` receives EXECUTE on the four inbox SECURITY DEFINER routines. It is created `NOLOGIN`, `NOINHERIT`, non-superuser, non-BYPASSRLS, and is a member of `jas_si_runtime` with both INHERIT and SET disabled. The database routines use the membership check to admit that dedicated session identity; the general runtime role itself has no EXECUTE grant. The dedicated login has no direct inbox-table or audit-table privileges.

A future deployment must provision a dedicated credential through the approved secret workflow and configure the HTTP ingress adapter to verify `SELECT session_user` before invoking inbox routines. This migration deliberately creates no password or LOGIN capability.

## State machine

The inbox stores delivery ID, event/action, installation ID, raw-body SHA-256 digest, payload, attempt count, and processing lease state. Duplicate delivery IDs with matching immutable metadata are idempotent; reusing an ID with different digest/event/action/installation is rejected. Claim uses row locking with `SKIP LOCKED`, bounded leases and fresh claim tokens. Completion/failure requires the current unexpired claim token; stale workers cannot finalize a reclaimed delivery.

This table records receipt and processing state only. A PROCESSED row is not proof that a tenant binding was verified, nor does it mean an agent task succeeded.

## Verification required before use

1. Exact-head PostgreSQL 16 migration replay and integration tests must pass.
2. Review the actual webhook ingress adapter and ensure HMAC verification over raw request bytes happens before receipt.
3. Verify dedicated DSN session identity and fail-closed behavior.
4. Verify GitHub API reconciliation, installation deletion/suspension handling, delivery replay handling, and tenant ownership proof.
5. Apply to Staging only after separate explicit approval; Production remains separately gated.
