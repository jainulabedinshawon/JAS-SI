# API-key provisioner tenant RLS boundary

## Problem

The dedicated `jas_si_provisioner` role is constrained by row-level security. Key issuance must bind every transaction to the requested tenant before it reads/locks tenant state or appends API-key and idempotency rows. Previously, the tenant setting was applied only when an optional caller-provided `tenant_scope` was present. A normal issuance call could therefore reach the database without the transaction-local tenant context and fail under RLS.

## Implementation

- Every issuance transaction sets `jas_si.tenant_id` from the validated `tenant_id` argument using transaction-local `set_config(..., true)`.
- A supplied `tenant_scope` is still checked against `tenant_id`; a mismatch is rejected before database writes.
- Migration `20261203_api_key_provisioner_rls_policies.sql` gives the provisioner narrowly scoped RLS policies for tenant SELECT/row-lock, API-key INSERT, and provisioning-run INSERT.
- The provisioner is explicitly hardened to `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT`; the migration removes stale bootstrap attributes before enabling its tenant-scoped policies.
- The provisioner loses SELECT on the idempotency-run table; it does not need to enumerate prior runs. Existing append-only and audit writer boundaries remain separate.
- PostgreSQL integration tests assert no tenant rows are visible without context, only the selected tenant is visible with context, and the role retains INSERT but not SELECT on provisioning-run rows.
- Clean migration replay requires the migration and applies it in the canonical agent-runtime chain.

## Status

- Implementation: **IMPLEMENTED** in this change.
- Automated verification: **PENDING exact-head CI** (initial run exposed an RLS-bypass role-attribute issue; migration and regression assertion now explicitly harden/check the provisioner role).
- Neon Staging / Production migration application: **NOT APPLIED**.
- Live tenant isolation: **NOT VERIFIED** outside isolated PostgreSQL CI.

No live database roles, credentials, or data are modified by this change.
