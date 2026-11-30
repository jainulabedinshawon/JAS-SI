# GitHub Capability Broker — Worker and Verifier Integration

**Main integration:** MERGED in PR #164 at `9fadc5a03058a49f9985c2374a97e3dbb8005326`.
**Code / exact-head CI:** IMPLEMENTED + TESTED on PR #164 (8/8 checks; 1,198 Python 3.10 unit tests and 1,198 Security Verification tests). These are PR-head results, not a claim that all seven required checks ran on the current Main commit.
**Current Main (2026-11-30):** `36567a248abb6981c98ba15ba0494fd0d508638f`.
**Main exact-commit CI:** 16/16 GitHub Check Runs completed SUCCESS on this exact Main SHA; no failed or pending Check Runs were observed. This is exact-commit CI evidence, not proof of a production Agent Runtime lifecycle.
**Vercel Production:** deployment `dpl_FC5k5bfpYSh4uiTg3MDc6coinHNR` READY on the exact Main SHA; GitHub Vercel deployment status SUCCESS. Current `/health` and `/ready` HTTP probes could not be independently completed in this audit; their current responses are NOT VERIFIED. No runtime log records were returned for the deployment in the last 50 minutes.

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

## Current live infrastructure evidence (Main `36567a248abb6981c98ba15ba0494fd0d508638f`, 2026-11-30)

Read-only checks against the current Main and connected infrastructure found:

- **GitHub:** Main is `36567a248abb6981c98ba15ba0494fd0d508638f` (PR #169 merge commit). The prior audit recorded 16/16 Check Runs successful on this Main SHA; the current connector inspection did not expose the Check Run inventory for independent re-counting in this pass (the combined commit status exposed the Vercel SUCCESS status). PR #168 remains OPEN and DRAFT, based on this Main SHA, with current head `616f99e25ed45e3db973eb07f83e8f7c3d0d430d`; seven GitHub Actions workflow runs associated with this exact commit were returned and all seven completed SUCCESS. The review and review-thread inventories are both empty. Keep the PR Draft until explicitly promoted for review; do not merge while Draft.
- **Vercel:** Production deployment `dpl_FC5k5bfpYSh4uiTg3MDc6coinHNR` is READY on exact Main SHA `36567a248abb6981c98ba15ba0494fd0d508638f`; the GitHub Vercel deployment status is SUCCESS and the production alias is `https://jas-si.vercel.app`. The current HTTP `/health` and `/ready` probes could not be completed through the available inspection path; current endpoint responses are NOT VERIFIED. No runtime log records were returned for this deployment in the latest 50-minute window. Neither result establishes Agent Runtime readiness.
- **Neon Staging:** branch `br-wandering-bonus-b32u1xg2` is Ready, but `protected=false`. It contains 19 public base tables, including `jas_si_agent_tasks`, `jas_si_agent_evidence_records`, and `jas_si_agent_task_review_events`, plus GitHub installation/onboarding/webhook tables. All three Agent tables have FORCE RLS. The task-owner role has no table-wide SELECT on `jas_si_tenants` but retains SELECT on `tenant_id` and `status`. The Broker, Worker, and Verifier LOGIN roles exist and are members of their corresponding NOLOGIN capability roles; all `jas_si_agent_*` roles observed are non-superuser and NOBYPASSRLS. Worker and Verifier LOGIN roles have no direct SELECT on the Agent tables. These are catalog-level observations, not proof of a live Broker/Worker/Verifier lifecycle or correct runtime DSN configuration. Customer identity tables (`jas_si_customer_accounts`, `jas_si_customer_auth_tokens`, `jas_si_customer_sessions`) have RLS disabled, but direct access is limited to the NOLOGIN identity owner; customer login inherits no direct table access and can `SET ROLE` to the customer runtime role, which has only the approved function EXECUTE grants. The tenant policy inventory contains the identity-owner INSERT policy but is missing `jas_si_tenants_customer_identity_owner_lock` (UPDATE). A read-only `SET LOCAL ROLE jas_si_customer_identity_owner` probe with `SELECT ... FROM jas_si_tenants WHERE false FOR SHARE` fails with `permission denied for table jas_si_tenants` in Staging. This is a confirmed Staging functional/security-boundary parity gap for the `FOR SHARE OF tenant` paths used by customer login-link and usage routines; the corresponding probe succeeds in Production. No database changes were made.
- **Neon Production:** branch `br-silent-moon-b3mwkv8u` is Ready but `protected=false`. It has 11 public base tables, zero `jas_si_agent_*` base tables, and no `jas_si_agent_*` roles. Production and Staging are not schema-parity aligned for Agent execution. No production migration was applied. The tenant policy inventory includes `jas_si_tenants_customer_identity_owner_lock` (UPDATE), and the same read-only owner-role `FOR SHARE` probe succeeds there. Production still lacks the Agent execution schema/roles noted above.
- **Neon migration boundary:** Main contains `20261216_agent_task_owner_tenant_select_scope.sql`, which narrows the task-owner tenant lookup to `tenant_id` and `status`. The current Staging catalog reflects that intended narrow privilege boundary. No migration-tracking table was found by the targeted catalog search, so exact applied-migration history is NOT VERIFIED from a migration ledger.
- **Render:** the current workspace service inventory is empty. No Broker, Worker, or Verifier service is deployed; no paid compute was created.
- **Runtime conclusion:** Broker code, migration guards, CI and Staging database structures exist, but no real Staging or Production Broker/Worker/Verifier task lifecycle has been independently verified. Keep Broker activation disabled in live workloads. Production Agent schema/roles remain absent.

Both Neon branches are currently unprotected. This audit did not change branch protection, database privileges, schema, migrations, credentials, Vercel environment variables, Render services, paid resources, or customer data.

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
