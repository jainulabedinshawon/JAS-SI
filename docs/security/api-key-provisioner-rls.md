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


## Forward repair — PR #186

Migration `20261204_api_key_provisioner_role_acl_reassert.sql` is a forward repair for privilege drift observed after PR #185. It preserves the dedicated provisioner's LOGIN capability, enforces NOINHERIT, removes table-level and column-level SELECT/UPDATE from `jas_si_api_keys`, and removes SELECT from `jas_si_api_key_provisioning_runs`. Required INSERT privileges remain intact.

The migration does not grant new privileges, change ownership, alter credentials, or touch customer rows. It is intended to run under the privileged migration owner with authority to alter the provisioner role and revoke ACL entries.

A dedicated PostgreSQL integration test creates a deliberately drifted LOGIN+INHERIT role, applies the relevant migration chain, and asserts:
- LOGIN remains enabled; NOINHERIT, NOSUPERUSER, and NOBYPASSRLS are enforced.
- API-key SELECT/UPDATE (including column-level grants) are absent; column-scoped INSERT remains.
- Provisioning-run SELECT (including column-level grants) is absent; INSERT remains.
- The repair migration is idempotent.

### Deployment state

- Code: **IMPLEMENTED on PR #186; not merged**.
- Automated verification: **TESTED on exact head `61195df08631b8aa0bf7cbba0365aad418d70b48`** — dedicated PostgreSQL 16 role/ACL/idempotency test passed; canonical clean migration replay and its existing role/inbox assertions passed. Other PR checks were still running at the time of this update.
- Neon Staging: **NOT APPLIED**.
- Neon Production: **NOT MODIFIED**.
- Live tenant isolation and application issuance flow: **NOT VERIFIED after repair**.

This forward-repair status does not supersede or claim completion of the tenant-RLS implementation above.


## Staging application and independent catalog verification

- Applied the merged forward repair migration on Neon Staging branch `jas-si-staging` (`br-wandering-bonus-b32u1xg2`) only, using the Staging `neondb_owner` migration connection.
- Independent post-application catalog query confirmed: `jas_si_provisioner` remains LOGIN-enabled and is now NOINHERIT.
- API-key table: table/column SELECT and UPDATE are absent; INSERT remains.
- Provisioning-run table: table/column SELECT is absent; INSERT remains.
- At the time of the Staging verification, Production branch `br-silent-moon-b3mwkv8u` was queried read-only and still had the pre-repair state (LOGIN+INHERIT; observed SELECT/UPDATE grants remained). The subsequent Production-only repair and its independent verification are recorded in the section below.
- This is **STAGING VERIFIED** for the provisioner role and ACL catalog boundary only. It does not establish end-to-end API-key issuance, tenant isolation under live application traffic, Agent Runtime readiness, or Production verification.


## Production application and independent catalog verification

- Applied the exact Main migration `20261204_api_key_provisioner_role_acl_reassert.sql` from Main commit `d7f2111228b8039f6b76daa9362a8ef7bab364a7` to Neon Production branch `br-silent-moon-b3mwkv8u` only, after capturing a pre-change role, table ACL, column ACL, ownership, and membership snapshot.
- Pre-change snapshot: `jas_si_provisioner` was LOGIN+INHERIT; API-key table had table-level SELECT/UPDATE and provisioning-run table had SELECT. Both target tables were owned by `neondb_owner`; the provisioner retained INSERT.
- Applied the migration statements as a single transaction using the Production `neondb_owner` connection. The migration's own assertions completed without exception.
- Independent post-application catalog query confirmed: `jas_si_provisioner` remains LOGIN-enabled, is NOINHERIT, and remains non-superuser, non-CREATEROLE, non-CREATEDB, and non-BYPASSRLS.
- API-key table: table/column SELECT and UPDATE are absent; required table/column INSERT remains.
- Provisioning-run table: table/column SELECT is absent; required INSERT remains.
- Table ownership and other role column grants (API-key auth/usage/customer-key owner roles) were preserved in the post-change ACL snapshot.
- Staging was rechecked after the Production operation and remains in its previously verified state.
- This is **PRODUCTION VERIFIED** for the specific `jas_si_provisioner` role and two table ACL boundaries only. It does not establish end-to-end API-key issuance, tenant isolation under live application traffic, Agent Runtime readiness, or overall Production platform readiness.


## Forward repair — provisioner tenant column ACL

Live catalog investigation found that Production's provisioner retained table-wide INSERT/SELECT/UPDATE on `jas_si_tenants` and column-level grants across tenant business fields. The tenant RLS policy scopes rows but does not limit writable columns. Staging also retains the legacy permissive `FOR ALL` policy, so it is not treated as a clean control for this boundary.

Migration `20261201b_api_key_provisioner_tenant_column_acl_reassert.sql` is a forward-only, fail-closed repair. It requires the tenant-scoped provisioner SELECT and UPDATE policies from `20261203_api_key_provisioner_rls_policies.sql`, removes the provisioner's table and column ACLs, and restores only:
- SELECT on `tenant_id` and `status`.
- UPDATE on `provisioning_lock_version`, the inert row-lock column.
- No tenant INSERT, no tenant business-field UPDATE, and no table-wide privilege.

The migration does not change rows, table ownership, customer data, or credentials. It preserves the separate API-key INSERT and provisioning-run INSERT paths. The canonical clean replay now includes this migration immediately after the provisioner role/ACL reassertion.

- Code: **IMPLEMENTED on branch `fix/provisioner-tenant-column-acl-boundary-v1`; not merged**.
- Automated verification: **PENDING exact-head CI**.
- Neon Staging / Production: **NOT APPLIED**.
- Production tenant column ACL remains **NOT VERIFIED FIXED** until separately authorized application and independent catalog verification.

## Latest live verification — 2026-12-01

This section supersedes earlier pending/not-applied statements above for the migrations and environments listed here. Historical deployment notes are retained as an audit trail.

### Neon Production

On Production branch `br-silent-moon-b3mwkv8u`, the following Main migrations were applied in the explicitly approved order:

1. `20261203_api_key_provisioner_rls_policies.sql` — blob SHA `17cfb4bd5449b4d9846b93b019674214f0fdd59a`.
2. `20261201b_api_key_provisioner_tenant_column_acl_reassert.sql` — blob SHA `92071ca05f2f1a3deb5305791cbc408012aafb32`.
3. `20261130a_general_runtime_default_acl_boundary.sql` — blob SHA `1f4b81cdb5fe1a7f4d87fe3c06924b1b22587eab`.

Each migration's statements and in-migration assertions completed successfully. Independent post-application catalog reads confirmed:

- RLS is enabled on `jas_si_tenants`, `jas_si_api_keys`, and `jas_si_api_key_provisioning_runs`.
- The provisioner has no table-wide privileges on `jas_si_tenants`; its only column SELECT grants are `tenant_id` and `status`, and its only column UPDATE grant is `provisioning_lock_version`.
- The provisioner's tenant SELECT and UPDATE policies are tenant-context scoped; no provisioner INSERT or ALL tenant policy remains.
- API-key and provisioning-run INSERT privileges remain; their SELECT privileges are absent.
- `neondb_owner` future public-table defaults for `jas_si_runtime` and `jas_si_provisioner` are SELECT-only; no future sequence privileges remain.

This is **PRODUCTION VERIFIED** for these specific RLS, ACL, and future default-privilege boundaries. It does not establish end-to-end Production API-key issuance or Agent Runtime readiness.

### Neon Staging

The same three migrations were applied to Staging branch `br-wandering-bonus-b32u1xg2`, in the same order, after read-only inspection found the legacy permissive policies and broad provisioner grants still present.

Independent catalog verification confirmed the same RLS, tenant column ACL, API-key/provisioning-run INSERT-only access, and SELECT-only/no-sequence future defaults.

A rollback-only live-role integration probe connected as `jas_si_provisioner` and verified:
- Transaction-local `jas_si.tenant_id` context exposes the selected active tenant and a different tenant predicate returns zero rows.
- The application issuance access pattern `SELECT status ... FOR UPDATE` succeeds.
- Tenant-scoped API-key INSERT and provisioning-run INSERT succeed.
- The test transaction was explicitly rolled back. Independent follow-up reads confirmed zero test key rows, zero test run rows, and the tenant lock version remained unchanged.

This is **STAGING VERIFIED** for the tested provisioner database access boundary and rollback-only issuance primitives. It is not a full application/API end-to-end issuance test.

### CI and release status

The latest observed Main commit remains `5bf45a21ce9faff095745d92644c1c1cc23e92b2`. Its observed commit status contains a successful Vercel check; the GitHub Actions workflow-run lookup returned no runs for that SHA. Therefore, do not describe the latest Main exact-head GitHub Actions migration replay as newly passed on the basis of this live verification.

The canonical migration replay workflow includes these three migrations in dependency order and exercises two clean PostgreSQL replay passes. A fresh exact-head Actions run remains unverified.

### Scope

No other Production object, data, credential, branch protection, or deployment was changed during this verification. These findings do not change the separate status of the Agent Worker/Verifier runtime, GitHub Broker deployment, customer API integration, or overall JAS-SI Production readiness.
## Forward repair — obsolete Provisioner API-key SELECT policy (2026-12-02)

A subsequent read-only Neon Staging catalog audit found that `jas_si_provisioner_api_key_select` still exists with `USING (true)`, even though the provisioner currently has neither table-level nor column-level SELECT privilege on `jas_si_api_keys`. The policy is therefore not currently an effective SELECT grant, but it is an unnecessary permissive policy that could become relevant if privileges drift.

The forward-only migration `20261204a_api_key_provisioner_select_policy_cleanup.sql` drops this policy and fails closed if any SELECT/ALL policy remains on `jas_si_api_keys` for either `jas_si_provisioner` or `PUBLIC`. The regression suite also proves that a deliberately added PUBLIC SELECT policy causes the migration assertion to fail. It does not grant privileges or change rows. The migration is included in the canonical clean replay sequence, and the PostgreSQL integration fixture asserts policy absence and idempotent reapplication.

- Code and regression coverage: **IMPLEMENTED** on PR #203; PR is Ready for Review and unmerged.
- Automated verification: **TESTED** — the PostgreSQL 16 Provisioner ACL regression, PUBLIC-policy fail-closed regression, canonical clean migration replay, Docker verification, and API-key registry integration are covered by the repository workflows. Exact-head workflow outcomes and required-check status are dynamic GitHub evidence; verify them against the current PR head before any promotion. This document intentionally does not pin a commit SHA or workflow-run count, which would become stale on the next documentation or code commit. CI success is not Staging or Production verification.
- PR governance: **OPEN / READY FOR REVIEW (not Draft) / NOT MERGED**. The active Main ruleset requires seven status checks, linear history, and resolved review threads; required approving review count is zero. The recorded maintainer review is COMMENTED (not an approval). No unresolved review threads were present at this audit.
- Neon Staging: **NOT APPLIED**. The latest read-only catalog query still finds `jas_si_provisioner_api_key_select` with `USING (true)`; direct Provisioner table/column SELECT privileges remain absent.
- Neon Production: no migration applied as part of this repair.
- Live application behavior after this forward repair: **NOT VERIFIED**.

Do not mark this policy cleanup Staging Verified until the migration is applied to the Staging branch under an explicitly approved operation and an independent catalog query confirms that no Provisioner SELECT/ALL policy remains. Production remains separately gated.


### Technical review hardening (2026-12-03)

The repository-owner review findings were incorporated before merge consideration:

- The cleanup is ordered last in the explicit clean-replay sequence and the Provisioner ACL fixture, so it asserts the final policy state after later historical-order migrations.
- The migration now fails closed unless RLS is enabled, the Provisioner remains NOINHERIT/NOBYPASSRLS, and effective table/column SELECT privileges (including inherited and PUBLIC grants) are absent.
- Regression tests assert the named legacy policy is actually removed, cover PUBLIC SELECT and ALL policies, verify the specific PostgreSQL exception, and check the combined Provisioner/PUBLIC end state.
- The status text above correctly records Ready for Review, not Draft. CI and database application remain separately gated.
