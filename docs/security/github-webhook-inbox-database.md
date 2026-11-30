# GitHub webhook inbox database boundary

## Verified status (2026-12-01)

- Durable inbox schema and four database-owned routines: **INTEGRATED** on Main via PR #176 (merge commit `9a167f67a48d1a760f6d0697bb1f49d8e7e2cbbe`).
- HTTP ingress and PostgreSQL adapter: **INTEGRATED** on Main via PR #183 (merge commit `e048ed9a426cf6303248e28c6728bb6dff40c9e0`).
- PostgreSQL 16 clean migration replay, inbox state-machine tests, and adapter identity tests: **TESTED** in CI. PR #183 exact-head required checks passed.
- Neon Staging: inbox table and receive routine are present. Current catalog confirms `jas_si_github_webhook_login` is LOGIN-enabled, NOINHERIT, non-superuser, non-BYPASSRLS, and a member of `jas_si_runtime` with INHERIT/SET disabled. The database contains the expected objects, but migration provenance and app connectivity are not established.
- Neon Production: webhook inbox table and receive routine are **NOT PRESENT**.
- GitHub webhook secret and dedicated database DSN: **NOT VERIFIED / NOT CONFIGURED evidence unavailable**.
- Real delivery, live database-backed ingress, consumer/reconciler, OAuth callback ownership proof, and tenant installation reconciliation: **NOT VERIFIED**.

## Security model

The inbox is tenant-neutral. Webhook payload fields such as `tenant_id` are untrusted signals and do not establish tenant ownership. Tenant binding remains a separate authenticated GitHub App ownership/reconciliation operation.

The Main migration creates `jas_si_github_webhook_login` as a NOLOGIN capability role, grants it EXECUTE on four SECURITY DEFINER routines, and gives it no direct inbox-table or audit-table privileges. A future deployment may use a distinct dedicated LOGIN principal with narrowly scoped SET membership to this capability role. The application verifies `session_user` against the DSN's explicit user and assumes only the webhook capability role; it never assumes the general `jas_si_runtime` role.

Staging currently has the capability role itself LOGIN-enabled. This existing state is usable by the adapter's direct-capability-role path, but differs from the current Main migration's NOLOGIN assertion. Do not resolve this mismatch by silently altering a live role or credential. Reconcile it through a separately reviewed and explicitly approved migration/provisioning operation.

## State machine

The inbox stores delivery ID, event/action, installation ID, raw-body SHA-256 digest, payload, attempt count, and processing lease state. Duplicate delivery IDs with matching immutable metadata are idempotent; reusing an ID with different digest/event/action/installation is rejected. Claim uses row locking with SKIP LOCKED, bounded leases and fresh claim tokens. Completion/failure requires the current unexpired claim token; stale workers cannot finalize a reclaimed delivery.

A PROCESSED row is not proof that a tenant binding was verified, nor does it mean an agent task succeeded.

## Verification required before live use

1. Provision and verify the intended dedicated webhook DB identity without broadening runtime or agent-host privileges.
2. Reconcile the Staging role-shape difference with an approved, tested migration/provisioning plan.
3. Configure the webhook secret and dedicated DSN through the approved secret-management workflow.
4. Send a real GitHub test delivery and independently verify the inbox row, digest, delivery idempotency, and no tenant activation from payload fields.
5. Implement and verify GitHub API reconciliation, installation deletion/suspension handling, OAuth callback ownership proof, and tenant-bound installation activation.
6. Apply any migration to Staging only after separate explicit approval; Production remains separately gated.
