# Customer Human Review Database Boundary v1

## Status

- Status: STAGING VERIFIED (database schema and role/privilege boundary only); exact-head CI TESTED. This does not establish end-to-end customer portal or Production readiness.
- Staging integration: migrations `20261202`, `20261203`, and `20261204` were applied to Neon `jas-si-staging` on 2026-11-29 and the resulting catalog was inspected.
- Staging evidence: review-event table owner is `jas_si_agent_review_audit_owner`; RLS and FORCE RLS are enabled; the validated `(task_id, tenant_id)` foreign key is present; both append-only triggers are `ENABLE ALWAYS`; task-owner has SELECT/INSERT only; runtime and provisioner have no direct table privileges; runtime can execute the three SECURITY DEFINER routines and a read-only queue call returned successfully; the GitHub webhook login, despite runtime role membership, cannot execute the review queue routine.
- Production verification: NOT PERFORMED. No Production database or deployment changes were made.

## Trust boundary

The customer-facing HTTP handlers must authenticate the customer session, enforce CSRF for decisions, and derive `tenant_id` and `reviewer_account_id` from the authenticated customer account. These values must never be accepted from request JSON.

The task database review routines additionally require the exact database login identity `jas_si_runtime`. They must not authorize a caller merely because its login is a member of the general runtime role. In particular, the GitHub webhook database login must not inherit human-review authority through role membership.

The routines remain SECURITY DEFINER with a pinned `search_path=pg_catalog`, explicit EXECUTE grants, tenant-scoped task predicates, and review-event storage protected by database triggers while those guards remain enabled.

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
a regression fixture in the workflow. Exact-head CI evidence is required for every
subsequent migration or readiness-boundary change.

## Decision error classification

Human Review decision conflicts use the dedicated SQLSTATE `J0001`; serialization
races use `40001` and map to HTTP 409. Invalid parameters use `22023` and map
to HTTP 422. The append-only trigger's `55000` is not treated as a client
conflict: it raises an integrity-specific store error, returns HTTP 503, and
emits a `human_review_audit_integrity_failure` security event. Unit and API
regressions cover these mappings.

## Tenant and reviewer identity binding

The customer identity migration defines `account_id` as the customer-account
primary key and enforces `tenant_id UNIQUE`, so the current schema permits one
customer account per tenant. The Human Review request model forbids caller-supplied
`tenant_id` and `reviewer_account_id`; both are derived from the authenticated
customer session. API regression coverage checks both the derived identity and
rejection of identity injection.

The task database now has a validated composite foreign key from
`jas_si_agent_task_review_events(task_id, tenant_id)` to
`jas_si_agent_tasks(task_id, tenant_id)`. A PostgreSQL integration fixture
attempts to pair a valid task with a different tenant and requires SQLSTATE
`23503`. This closes the cross-tenant task/event mismatch at the database
boundary.

There is intentionally no direct foreign key from `reviewer_account_id` to
the customer-account table: the customer identity/session store is a separate
service/database boundary in deployed configuration. The API's authenticated
session-to-account mapping remains the authority for reviewer identity. If that
boundary is later collapsed into one database, a composite account/tenant FK
can be considered; it must not be simulated with an unverified mirror table.

## Append-only boundary and privilege limitation

The task-owner routine role receives only SELECT and INSERT on the review-event
table, with matching SELECT/INSERT RLS policies. It receives no UPDATE, DELETE,
TRUNCATE, REFERENCES, or TRIGGER table privilege. The UPDATE/DELETE and TRUNCATE
guards are configured as ENABLE ALWAYS so they also run in replica mode.

This is a runtime least-privilege and ordinary-mutation guard, not protection
against a privileged table owner or database administrator. A role able to alter
the table can disable or drop triggers and can change RLS policies. Therefore
JAS-SI does not claim that an owner cannot mutate the audit table, nor that this
table alone is a tamper-proof cryptographic audit anchor. Privileged-owner
governance and independent audit evidence remain separate controls.

The readiness check validates the exact `jas_si_runtime` login (not merely
`current_user` after role switching), routine ownership/SECURITY DEFINER/
search_path/PUBLIC EXECUTE state, forced RLS, workload-role ACLs, and
ENABLE ALWAYS trigger state. The API rechecks this boundary after a bounded
30-second cache TTL and fails closed when revalidation fails.

## Historical task-constraint migration

The Human Review migration must run after the historical GitHub capability
migrations `20261215` and `20261216`, even though its filename sorts earlier.
The disposable PostgreSQL 16 replay fixture explicitly applies that historical
order, snapshots the task-constraint catalog, then applies migrations
`20261202`, `20261203`, and `20261204`. It verifies that only the two
intended task constraints change and that the final catalog is valid, then
replays the complete migration chain a second time.

The replacement task status and completion CHECK constraints are added as
`NOT VALID` and then explicitly validated. This avoids forcing the full table
scan during the initial ADD CONSTRAINT operation; validation still scans the
existing rows under PostgreSQL's lower-impact validation lock. The old
constraints are replaced because the Human Review states extend the permitted
status and completion-state combinations.

## Required validation

1. Exact-head migration replay twice on PostgreSQL 16, including the seeded
   column-ACL regression between passes.
2. Positive review decision, idempotent replay, conflicting replay, cross-tenant
   denial, queue/history isolation, and append-only audit checks.
3. Negative database test proving a login that is merely a member of `jas_si_runtime`
   (including the GitHub webhook identity class) cannot invoke review routines.
4. Read-only Neon Staging catalog verification after the migration is intentionally integrated.
5. No claim of Production Verified until production runtime evidence exists.
