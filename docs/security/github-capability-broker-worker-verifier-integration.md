# GitHub Capability Broker — Worker and Verifier Integration

**Main integration:** MERGED in PR #164 at `9fadc5a03058a49f9985c2374a97e3dbb8005326`.
**Code / exact-head CI:** IMPLEMENTED + TESTED on PR #164 (8/8 checks; 1,198 Python 3.10 unit tests and 1,198 Security Verification tests). These are PR-head results, not a claim that all seven required checks ran on the current Main commit.
**Current Main (2026-11-29):** `a0e397b4292ee272e9aa71d096e29ccbaf13d9de`.
**Main push CI:** 3/3 push-triggered workflows SUCCESS on this exact SHA: Agent Authorization Tests (`46268770947`), Post-Merge Security Verification (`46268770941`), and Python 3.12 Compatibility (`46268770916`). These are the observed push workflows; do not infer that all seven required ruleset status contexts ran.
**Vercel Production:** deployment `dpl_GnJNCjNB91m73amQqXC43vfc6KSa` READY on the exact Main SHA. `/health` returns HTTP 200 (`api_enabled=true`); `/ready` returns HTTP 200 with `agent_runtime=not_verified`.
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

## Current live infrastructure evidence (Main `a0e397b4292ee272e9aa71d096e29ccbaf13d9de`, 2026-11-29)

Read-only checks during this refresh found:

- **Neon Staging:** branch `br-wandering-bonus-b32u1xg2` is Ready and contains 19 public base tables, including Agent task/evidence/review and GitHub installation/onboarding/webhook tables. Earlier audit found zero task, evidence, review-event, installation, repository-binding, installation-claim, and webhook-inbox rows; row counts were not re-queried in this refresh.
- **Neon Staging roles, resolver and grants (targeted read-only catalog audit, 2026-11-29):** `jas_si_agent_broker_login`, `jas_si_agent_worker_login`, and `jas_si_agent_verifier_login` exist with LOGIN=true, INHERIT=false, SUPERUSER=false, and BYPASSRLS=false. The Broker login is a SET-only member of `jas_si_agent_capability_broker` (ADMIN=false, INHERIT=false, SET=true); the managed `neondb_owner` membership is ADMIN-only, with INHERIT=false and SET=false, granted by the managed superuser role. The task-scoped resolver `jas_si_github_task_capability_resolve(uuid,name,text,bigint,uuid)` EXISTS, is owned by `jas_si_agent_task_owner`, is SECURITY DEFINER with `search_path=pg_catalog`, and its live function definition includes strict Worker/Verifier proof separation, active tenant/installation/repository checks, lease-fence or verifier-claim expiry checks, 40-character commit SHA validation, and bounded path validation (1–10 string paths, 1–512 characters, rejecting absolute paths, traversal, control characters and backslashes). Broker capability has EXECUTE=true on this resolver; Worker and Verifier have EXECUTE=false. The legacy unscoped installation resolver has EXECUTE=false for Broker, Worker and Verifier. The three current Agent tables (`jas_si_agent_tasks`, `jas_si_agent_evidence_records`, `jas_si_agent_task_review_events`) have ENABLE+FORCE RLS and five policies in total; the three workload LOGIN roles have no direct table grants. The task-owner role has no table-wide SELECT on `jas_si_tenants`, but has the required `tenant_id` and `status` column SELECT only. This confirms the current Staging resolver and ACL boundary at catalog level; it does not prove Broker runtime connectivity or a real task lifecycle. The current Main migration (`20261215_github_task_capability_broker.sql`, blob `de29f1c4a8d6cc40557ab2a22ec07def232f9022`) and test (`test_github_task_capability_broker_migration.py`, blob `ae5bb2d7d5c84e6bbc666e15f0be7f310419145c`) were executed by the existing PostgreSQL 16.16 GitHub Actions workflow on exact Main SHA `a0e397b4292ee272e9aa71d096e29ccbaf13d9de`: workflow-dispatch run `46278442523`, job `PostgreSQL 16 broker authorization and replay`, completed SUCCESS. All four tests passed, including clean-schema replay of the Broker migration twice, replay of the tenant-scope corrective migration twice, Broker-only EXECUTE ACL, denial for Worker/Verifier, SET-only Broker role membership, Neon-style `neondb_owner` ADMIN-only membership, and adversarial tenant/installation/repository/lease/claim/commit/path checks. This proves the tested migration behavior on disposable PostgreSQL 16.16 at that exact Main SHA; it does not prove a migration was applied to shared Neon Staging or Production, nor prove a live Broker runtime lifecycle. Do not apply another migration, create a duplicate resolver, or grant additional authority; do not activate Broker until runtime identity, transport and independent end-to-end gates pass.
- **Neon Production:** read-only catalog checks found no `jas_si_agent_*` base tables and no `jas_si_agent_*` roles. Staging/Production parity is absent; no production migration was applied.
- **GitHub:** Main is `a0e397b4292ee272e9aa71d096e29ccbaf13d9de`. The three observed push workflows on this exact SHA all completed successfully: Agent Authorization Tests, Post-Merge Security Verification, and Python 3.12 Compatibility. Active Main ruleset `25719709` requires PR-based changes, thread resolution, linear history, and seven named status contexts. The observed three push workflows are not evidence that all seven ruleset contexts ran. Current open PR inventory rechecked later on 2026-11-29: #168, #113, #112, #111, #110, #109, #108, #102, #100, #99, #98, #97, #96, #95, #90, and #80 (16 open PRs returned). #168 is the only listed PR based directly on Main; it is Draft, has no submitted reviews or review threads, and must not be merged under current gates. #109–#113 and other historical branches remain stacked; #97 is non-Draft but targets a feature branch rather than Main. Treat each PR's own base/head and dependency order as authoritative; do not merge a stack out of order.
- **Vercel:** Production deployment `dpl_GnJNCjNB91m73amQqXC43vfc6KSa` is READY on the exact Main SHA. Direct `/health` and `/ready` probes both returned HTTP 200. Health reports API `ok` and `api_enabled=true`; readiness reports `agent_runtime=not_verified`. This is API health, not Agent Runtime readiness.
- **Render:** workspace service inventory is empty. No Broker, Worker, or Verifier process is deployed; no paid compute was created.
- **Cloudflare:** live account API confirms zero Zones and an active `workers.dev` subdomain (`jainulabedinshan`). One dashboard-created Hello World Worker, `jas-si-staging-check`, is deployed and is not a JAS-SI Broker. A later read-only check confirmed its script settings have **no bindings**, `workers.dev` is enabled, and previews are disabled. The account currently has zero Cloudflare Tunnels and zero Workers VPC connectivity services. The Access applications API still returns HTTP 403 `access.api.error.not_enabled`; Zero Trust Access is not enabled. No zone exists for zone-level inbound mTLS, and no Cloudflare Broker runtime is deployed. Earlier account inventory showed zero Hyperdrive configurations; Hyperdrive was not re-queried in this refresh.
- **Current runtime conclusion:** Broker code and local/CI tests exist, but no Staging or Production Broker/Worker/Verifier runtime lifecycle has been independently verified. Keep the Broker feature disabled in all live workloads.

No secrets were decrypted, and no shared database writes/migrations, role/grant changes, credential changes, Vercel environment changes, deployment triggers, Render services, paid compute, or customer actions were performed during this audit. The current deployment's exact Main SHA and API health were independently checked; Agent Runtime remains NOT VERIFIED.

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
