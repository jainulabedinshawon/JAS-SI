# Customer Human Review Database Boundary v1

## Status

- Implementation: proposed in the Main-compatible Human Review integration candidate; exact-head CI pending.
- Staging integration: NOT VERIFIED for migrations `20261202` and `20261203`.
- Production verification: NOT PERFORMED.

## Trust boundary

The customer-facing HTTP handlers must authenticate the customer session, enforce CSRF for decisions, and derive `tenant_id` and `reviewer_account_id` from the authenticated customer account. These values must never be accepted from request JSON.

The task database review routines additionally require the exact database login identity `jas_si_runtime`. They must not authorize a caller merely because its login is a member of the general runtime role. In particular, the GitHub webhook database login must not inherit human-review authority through role membership.

The routines remain SECURITY DEFINER with a pinned `search_path=pg_catalog`, explicit EXECUTE grants, tenant-scoped task predicates, and append-only review-event storage.

## Important limitation

The database role check is a service-identity boundary, not independent proof of a human session. The database cannot independently authenticate the browser's customer session from the supplied account and tenant identifiers. The API session/CSRF boundary remains trusted for that mapping. A party holding the exact `jas_si_runtime` database credential can call database routines directly; this is a credential-compromise boundary and must be controlled through secret isolation, least privilege, and runtime access controls.

## ACL hardening update

The Human Review decision migration now clears independent column-level privileges from
`PUBLIC`, `jas_si_runtime`, `jas_si_provisioner`, and `jas_si_agent_task_owner`
before restoring only the intended task-owner table grants. It validates effective
runtime/provisioner table and column privileges, rejects residual column ACL entries
for those principals, and rejects residual PUBLIC table/column ACL entries.

The readiness check also fails closed if the connected runtime identity has any
column-level SELECT, INSERT, UPDATE, or REFERENCES access to the review-event table,
or if PUBLIC retains a column ACL.

The PostgreSQL migration-chain workflow seeds unsafe column-level grants for PUBLIC,
runtime, provisioner, and task-owner identities after its first migration pass. Its
second pass must remove them and prove that no forbidden column ACL remains. This is
a regression fixture in the workflow; it is not evidence of a successful run until
the exact-head workflow completes.

## Required validation

1. Exact-head migration replay twice on PostgreSQL 16, including the seeded
   column-ACL regression between passes.
2. Positive review decision, idempotent replay, conflicting replay, cross-tenant
   denial, queue/history isolation, and append-only audit checks.
3. Negative database test proving a login that is merely a member of `jas_si_runtime`
   (including the GitHub webhook identity class) cannot invoke review routines.
4. Read-only Neon Staging catalog verification after the migration is intentionally integrated.
5. No claim of Production Verified until production runtime evidence exists.
