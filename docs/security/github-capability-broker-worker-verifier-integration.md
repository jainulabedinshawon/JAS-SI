# GitHub Capability Broker — Worker and Verifier Integration

**Main integration:** MERGED in PR #164 at `9fadc5a03058a49f9985c2374a97e3dbb8005326`.
**Code / exact-head CI:** IMPLEMENTED + TESTED on PR #164 (8/8 checks; 1,198 Python 3.10 unit tests and 1,198 Security Verification tests). These are PR-head results, not a claim that all seven required checks ran on the current Main commit.
**Current Main audit baseline (2026-11-29):** `e9eb1a1a799d47368e5f05bab5cf58a390c359e8`.
**Main push CI:** Python 3.12 Compatibility run `46259891780` SUCCESS on the audit-baseline SHA. The Main combined commit status currently reports Vercel SUCCESS only; seven required status contexts are configured by the active Main ruleset, and this audit does not claim all seven passed on this commit.
**Vercel Production:** deployment `dpl_3ZfozZr1xox6S61ZKDiaNadAef2R` READY on the audit-baseline SHA. Direct `/health` returns HTTP 200 (`api_enabled=true`); `/ready` returns HTTP 200 with `agent_runtime=not_verified`.
**Staging runtime:** NOT DEPLOYED / NOT VERIFIED.
**Production runtime:** NOT DEPLOYED / NOT VERIFIED.

## Security boundary

- Worker and Verifier connect to the isolated Broker only over HTTPS mutual TLS.
- The Broker alone owns GitHub App signing material and issues short-lived, repository-scoped read tokens.
- Worker requests carry the persisted task ID and current lease fence. Verifier requests carry the persisted task ID and current verifier claim token. The two proof types are mutually exclusive.
- The Broker resolves authority again from the task database for every commit/file read. Caller-supplied tenant, installation, repository allowlist, or workload identity is never authority.
- Worker and Verifier independently recompute the canonical Git blob SHA-1 and SHA-256 from returned file bytes. The Verifier performs a fresh Broker read after the worker report has been persisted.
- semantic_truth_verified remains false: matching immutable GitHub bytes proves source-integrity evidence, not the semantic truth of an arbitrary task outcome.
- Missing/invalid Broker configuration, unknown mode values, missing verifier claim, failed TLS, and failed task authorization fail closed.
- The default supervisor mode remains public-repository-only. Private-repository Broker access requires explicit JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED=true.

## Runtime configuration contract

Worker and Verifier hosts:

- JAS_SI_AGENT_WORKER_DSN / JAS_SI_AGENT_VERIFIER_DSN: separate dedicated LOGIN DSNs; never use a database owner or Broker DSN.
- JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED: true only after the isolated Broker is deployed and its workload identity pin is verified; absent/false retains public-only mode.
- JAS_SI_GITHUB_CAPABILITY_BROKER_URL: HTTPS origin only.
- JAS_SI_GITHUB_CAPABILITY_CLIENT_CERT_PATH: mounted workload client certificate.
- JAS_SI_GITHUB_CAPABILITY_CLIENT_KEY_PATH: mounted workload private key.
- JAS_SI_GITHUB_CAPABILITY_CA_BUNDLE_PATH: trusted Broker server CA bundle.

Broker host:

- JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED=true and exact preview environment are required by the isolated Broker app.
- JAS_SI_GITHUB_CAPABILITY_BROKER_DATABASE_URL: dedicated jas_si_agent_broker_login DSN with sslmode=verify-full.
- JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES: server-controlled JSON mapping of SHA-256 leaf-certificate fingerprints to unique Worker/Verifier principal IDs and roles.
- JAS_SI_CAPABILITY_TLS_SERVER_CERT, JAS_SI_CAPABILITY_TLS_SERVER_KEY, and JAS_SI_CAPABILITY_TLS_CLIENT_CA: mounted TLS server identity and client CA.
- The listener must run the dedicated Anycorn ASGI TLS-extension runtime with mandatory client-certificate verification. Do not mount the Broker routes on the public customer API or add a plaintext listener.
- GitHub App ID/signing key remain Broker-only; never inject them into Worker or Verifier.

## Focused tenant-lock repair update (2026-11-30)

The focused PR #171 repair was merged to Main at `90d3a903ddf547f3f4803475d7f7b59b163906fa`. The post-merge Main check suite completed with 18/18 checks successful.

- **Neon Staging:** the exact migration `20261130b_customer_identity_tenant_lock_acl_reassert.sql` from Main was applied to branch `br-wandering-bonus-b32u1xg2` only. The migration preconditions passed: the dedicated owner role and tenant table/column existed and RLS was enabled.
- **Independent post-apply catalog verification:** RLS remains enabled; SELECT on `tenant_id` and `status` is present; UPDATE on `provisioning_lock_version` is present; UPDATE on `status` is absent; table-wide UPDATE is absent; and the `jas_si_tenants_customer_identity_owner_lock` UPDATE policy exists.
- **Role-level row-lock probe:** `SET ROLE jas_si_customer_identity_owner` followed by `SELECT tenant_id FROM public.jas_si_tenants WHERE false FOR SHARE` and `RESET ROLE` completed without a permission error. The query returned zero rows because it intentionally used `WHERE false`; this verifies permission to execute the row-lock query, not tenant-row behavior under a populated dataset.
- **Neon Production:** no SQL or migration was executed against Production. Production branch `br-silent-moon-b3mwkv8u` was not modified.
- **Vercel Production:** deployment `dpl_mjmrQXKDss4By3Tg5XYq6dBzACvD` is READY on the same Main SHA. This does not establish Agent Runtime readiness.
- **Runtime:** Broker/Worker/Verifier deployment and real task lifecycle remain NOT VERIFIED.

The 2026-11-29 read-only audit below is retained as a historical baseline; its pre-repair Staging drift findings are superseded by this focused 2026-11-30 post-migration evidence. The earlier statement that the migration had not been applied describes the state at that historical audit time only.

## Current live infrastructure evidence (audit baseline: 2026-11-29)

Read-only checks against Main audit baseline `e9eb1a1a799d47368e5f05bab5cf58a390c359e8` found:

- **Neon Staging:** branch `br-wandering-bonus-b32u1xg2` is Ready. The public schema contains 19 tables, including the Agent task/evidence/review tables and GitHub installation, repository-binding, installation-claim, and webhook-inbox tables. Current row counts are zero for tasks, evidence, review events, installations, repository bindings, installation claims, and webhook inbox. Customer identity owner tenant-lock boundary has drift: the expected `jas_si_tenants_customer_identity_owner_lock` UPDATE policy and `UPDATE (provisioning_lock_version)` column grant are absent, while SELECT on `tenant_id` and `status` remains. A read-only `SET ROLE jas_si_customer_identity_owner` probe using `SELECT ... WHERE false FOR SHARE` fails with `permission denied for table jas_si_tenants`. Main already contains the original policy/grant in `20261112_customer_identity_routines.sql`; this is not a missing original migration. A focused idempotent repair is proposed in Draft PR #171 as `20261130b_customer_identity_tenant_lock_acl_reassert.sql`, with clean replay drift-seeding and integration coverage. It has not been applied to Staging.
- **Neon Staging roles:** `jas_si_agent_broker_login`, `jas_si_agent_worker_login`, and `jas_si_agent_verifier_login` exist and have LOGIN=true, INHERIT=false, SUPERUSER=false, and BYPASSRLS=false. This audit did not re-check their role memberships or effective grants.
- **Neon Production:** branch `br-silent-moon-b3mwkv8u` was inspected read-only for the tenant lock boundary. The identity-owner `jas_si_tenants_customer_identity_owner_lock` UPDATE policy and `UPDATE (provisioning_lock_version)` column grant are present; the same owner-role `FOR SHARE` probe succeeds. Production Agent schema/roles were not re-audited in this pass and remain NOT VERIFIED from this evidence. No Production migration was applied.
- **GitHub:** Main ruleset `25719709` is active for `refs/heads/main`. It requires PR-based changes, thread resolution, linear history, and seven named status contexts; approving review count is zero under the configured solo-maintainer policy. Current Main's combined commit status reports Vercel SUCCESS only. The Python 3.12 Compatibility push workflow run `46259891780` passed on the audit-baseline SHA. No claim is made that all seven required status contexts passed on that Main commit.
- **Open PR stack:** PRs #109–#113 remain Draft and stacked. PR #113 depends on #112, which depends on #111, #110, and #109; they are not independently mergeable/deployable as a group. PR #102 and other older stacks remain separate dependencies. Review the live PR graph before any merge.
- **Vercel:** Production deployment `dpl_3ZfozZr1xox6S61ZKDiaNadAef2R` is READY on the exact audit-baseline Main SHA. Direct `/health` and `/ready` probes both returned HTTP 200. The health response reports API `ok` and `api_enabled=true`; readiness reports `agent_runtime=not_verified`. This is API health, not Agent Runtime readiness.
- **Render:** workspace service inventory is empty. No Broker, Worker, or Verifier process is deployed; no paid compute was created.
- **Cloudflare:** account inventory has zero Zones, zero Worker scripts, and zero Hyperdrive configurations. No Cloudflare Broker runtime is deployed. The account has no configured Zone for zone-level inbound mTLS.
- **Current runtime conclusion:** Broker code and local/CI tests exist, but no Staging or Production Broker/Worker/Verifier runtime lifecycle has been independently verified. Keep the Broker feature disabled in all live workloads.

No secrets were decrypted, and no shared database writes/migrations, role/grant changes, credential changes, Vercel environment changes, deployment triggers, Render services, paid compute, or customer actions were performed during this audit.

## Deployment and activation gates

Do not set the Broker flag to true in any live workload until all of the following are independently verified:

1. The isolated Broker ASGI listener is deployed on a private network with mandatory mTLS and the trusted Anycorn certificate extension.
2. Broker database DSN authenticates as exactly jas_si_agent_broker_login; the capability resolver remains inaccessible to Worker, Verifier, and PUBLIC.
3. The server-side certificate fingerprint registry contains unique, current, role-correct Worker and Verifier certificate identities.
4. Worker and Verifier use distinct database logins and distinct client certificates; neither receives Broker signing material.
5. Staging tests prove task/tenant/repository/commit/path binding, current lease-fence and claim-token enforcement, expiry/revocation, replay resistance, and independent verifier re-read.
6. A real Staging task lifecycle produces persisted Worker report, fresh Verifier evidence, and database-finalized outcome with independent audit evidence.
7. Runtime /health and /ready show liveness and recent successful database-backed polling separately.

Production migrations, database role creation/credential provisioning, production environment changes, and paid service activation remain separately approval-gated. No such operations are authorized by this document.

## Implementation boundaries

This integration handles immutable GitHub commit and file-integrity evidence only. It does not claim semantic task correctness, autonomous model/tool execution, general-purpose repository writes, customer onboarding readiness, payment readiness, or production Agent Runtime completion.
