# API-key provisioner tenant RLS boundary

## Problem

The dedicated `jas_si_provisioner` role is constrained by row-level security. Key issuance must bind every transaction to the requested tenant before it reads/locks tenant state or appends API-key and idempotency rows. Previously, the tenant setting was applied only when an optional caller-provided `tenant_scope` was present. A normal issuance call could therefore reach the database without the transaction-local tenant context and fail under RLS.

## Implementation

- Every issuance transaction sets `jas_si.tenant_id` from the validated `tenant_id` argument using transaction-local `set_config(..., true)`.
- A supplied `tenant_scope` is still checked against `tenant_id`; a mismatch is rejected before database writes.
- Migration `20261203_api_key_provisioner_rls_policies.sql` first removes the legacy allow-all `jas_si_tenants_provisioner` and `jas_si_api_keys_provisioner` policies created by migration 007. PostgreSQL OR-combines permissive policies, so retaining either legacy policy would bypass the new tenant-scoped predicates. It then creates narrowly scoped policies for tenant SELECT/row-lock, API-key INSERT, and provisioning-run INSERT.
- The provisioner login must be created by the privileged bootstrap as `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT`. A tenant migration cannot safely alter cluster-level role attributes under the restricted migration owner; the integration fixture asserts the required attributes and fails closed if they drift.
- The provisioner loses SELECT on the idempotency-run table; it does not need to enumerate prior runs. Existing append-only and audit writer boundaries remain separate.
- PostgreSQL integration tests assert no tenant rows are visible without context, only the selected tenant is visible with context, and the role retains INSERT but not SELECT on provisioning-run rows.
- Clean migration replay requires the migration and applies it in the canonical agent-runtime chain.

## Status

- Implementation: **IMPLEMENTED** in this change.
- Automated verification: **PENDING exact-head CI**. The prior run confirmed the expected non-owner, non-bypass provisioner session but exposed two visible tenant rows; migration 007's permissive `FOR ALL USING (true)` policies were the cause. This migration now drops both legacy policies, and the regression test asserts their absence before checking tenant visibility..
- Neon Staging / Production migration application: **NOT APPLIED**.
- Live tenant isolation: **NOT VERIFIED** outside isolated PostgreSQL CI.

No live database roles, credentials, or data are modified by this change.
