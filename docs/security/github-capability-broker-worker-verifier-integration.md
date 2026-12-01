# GitHub Capability Broker — Worker and Verifier Integration

**Current Main (2026-12-01):** `ff1fabe73b5a94371d4a85cb72744219df63567a` (PR #197 merge).
**Broker-backed Worker/Verifier integration:** IMPLEMENTED and merged through PR #164 (`9fadc5a03058a49f9985c2374a97e3dbb8005326`); Worker/Verifier supervisors, token-free mTLS client, task-bound evidence adapters, and separate container images are present in Main.
**PR #197 exact-head validation:** all seven PR workflow runs completed SUCCESS on `94857517b0452b44e178837e99732d5d9f864b35`. The merge commit's combined GitHub status reports the Vercel context SUCCESS; it does not report seven post-merge contexts.
**Vercel Production:** deployment `dpl_J3dTR1BTbL3bMe2AeLkiR1UuExYF` is READY on the exact Main SHA above. This confirms deployment only; API health and `agent_runtime` are not inferred from READY.
**Render:** live workspace service inventory is empty. No Broker, Worker, or Verifier service is deployed.
**Staging runtime:** NOT DEPLOYED / NOT VERIFIED.
**Production runtime:** NOT DEPLOYED / NOT VERIFIED.

## Security boundary
- Worker and Verifier connect to the isolated Broker only over HTTPS mutual TLS.
- The Broker alone owns GitHub App signing material and issues short-lived, repository-scoped read tokens.
- Worker requests carry the persisted task ID and current lease fence. Verifier requests carry the persisted task ID and current verifier claim token. The two proof types are mutually exclusive.
- The Broker resolves authority again from the task database for every commit/file read. Caller-supplied tenant, installation, repository allowlist, or workload identity is never authority.
- Worker and Verifier independently recompute canonical Git blob SHA-1 and SHA-256 from returned file bytes. The Verifier performs a fresh Broker read after the Worker report has been persisted.
- `semantic_truth_verified` remains false: matching immutable GitHub bytes proves source-integrity evidence, not semantic truth of an arbitrary task outcome.
- Missing/invalid Broker configuration, unknown mode values, missing verifier claim, failed TLS, and failed task authorization fail closed.
- The default supervisor mode remains public-repository-only. Private-repository Broker access requires explicit `JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED=true` after all runtime gates below are satisfied.

## Runtime configuration contract

Worker and Verifier hosts:

- `JAS_SI_AGENT_WORKER_DSN` / `JAS_SI_AGENT_VERIFIER_DSN`: separate dedicated LOGIN DSNs; never use a database owner or Broker DSN.
- `JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED`: true only after the isolated Broker is deployed and its workload identity pin is verified; absent/false retains public-only mode.
- `JAS_SI_GITHUB_CAPABILITY_BROKER_URL`: HTTPS origin only.
- `JAS_SI_GITHUB_CAPABILITY_CLIENT_CERT_PATH`: mounted workload client certificate.
- `JAS_SI_GITHUB_CAPABILITY_CLIENT_KEY_PATH`: mounted workload private key.
- `JAS_SI_GITHUB_CAPABILITY_CA_BUNDLE_PATH`: trusted Broker server CA bundle.
- `JAS_SI_AGENT_HEALTH_BIND_HOST`: optional Worker/Verifier health listener bind host; set to `127.0.0.1` for a same-device/private loopback host. The default remains `0.0.0.0` for existing deployment compatibility.

Broker host:

- `JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED=true` and the exact preview environment are required by the isolated Broker app.
- `JAS_SI_GITHUB_CAPABILITY_BROKER_DATABASE_URL`: dedicated `jas_si_agent_broker_login` DSN with `sslmode=verify-full`.
- `JAS_SI_GITHUB_CAPABILITY_WORKLOAD_IDENTITIES`: server-controlled mapping of SHA-256 leaf-certificate fingerprints to unique Worker/Verifier principal IDs and roles.
- `JAS_SI_CAPABILITY_TLS_SERVER_CERT`, `JAS_SI_CAPABILITY_TLS_SERVER_KEY`, and `JAS_SI_CAPABILITY_TLS_CLIENT_CA`: mounted TLS server identity and client CA.
- The listener must run the dedicated Anycorn ASGI TLS-extension runtime with mandatory client-certificate verification. Do not mount Broker routes on the public customer API or add a plaintext listener.
- GitHub App ID/signing key remain Broker-only; never inject them into Worker or Verifier.

## Historical live infrastructure snapshot (2026-11-30; superseded by the 2026-12-01 rechecks below)

### GitHub

- Main is `e36f911b85e077cea414ffa41eb99269852e7769`; all 11 Check Runs returned for this exact commit are completed with conclusion SUCCESS.
- Active ruleset `25719709` applies to `refs/heads/main`. It requires pull requests, linear history, resolved review threads, and seven named status contexts. Required approving review count is zero under the configured solo-maintainer policy.
- PR #164 selectively integrated Broker-backed Worker/Verifier adapters directly onto Main. Historical stacked PR #113 remains Draft and diverged; do not merge or rebase that stack wholesale. Its Broker adapter scope is already integrated by #164.

### Neon

Read-only catalog and privilege probes were run against both branches in project `odd-violet-93299575`. No SQL writes or migrations were performed in this audit.

- **Staging** (`br-wandering-bonus-b32u1xg2`): branch state READY. Agent task, evidence, and review-event tables exist. Broker, Worker, and Verifier LOGIN roles exist with LOGIN=true, INHERIT=false, SUPERUSER=false, BYPASSRLS=false; each is a member only of its corresponding capability role in the observed membership result.
- **Staging tenant-lock ACL:** `jas_si_tenants` has RLS enabled. The customer identity owner has SELECT on `tenant_id` and `status`, UPDATE on `provisioning_lock_version`, and no UPDATE on `status` or the whole table. The `jas_si_tenants_customer_identity_owner_lock` UPDATE policy exists. The earlier Staging drift finding is superseded by the separately approved PR #171 migration and current read-only catalog result.
- **Production** (`br-silent-moon-b3mwkv8u`): branch state READY. The same tenant-lock ACL and policy probes currently return the same narrow privilege boundary. Agent task/evidence/review-event tables and Broker/Worker/Verifier LOGIN roles are absent. No Production migration was performed.
- Both Neon branches currently report `protected=false`. This audit did not change branch protection, credentials, roles, grants, schema, or data.

### Vercel and runtime

- Production deployment `dpl_HU5m2QAgoq8jqB7btDHZPbibLsM4` is READY on the exact Main SHA.
- The production `/ready` endpoint returns HTTP 200 for the API and explicitly reports `agent_runtime=not_verified`.
- Render workspace service inventory is empty. No Broker, Worker, or Verifier process is deployed; no paid compute was created.
- No authenticated Staging or Production task lifecycle, mTLS workload registration, or independent runtime polling evidence was observed in this audit.

## Deployment and activation gates

Do not set the Broker flag to true in any live workload until all of the following are independently verified:

1. The isolated Broker ASGI listener is deployed on a private network with mandatory mTLS and the trusted Anycorn certificate extension.
2. Broker database DSN authenticates as exactly `jas_si_agent_broker_login`; the capability resolver remains inaccessible to Worker, Verifier, and PUBLIC.
3. The server-side certificate fingerprint registry contains unique, current, role-correct Worker and Verifier certificate identities.
4. Worker and Verifier use distinct database logins and distinct client certificates; neither receives Broker signing material.
5. Staging tests prove task/tenant/repository/commit/path binding, current lease-fence and claim-token enforcement, expiry/revocation, replay resistance, and independent verifier re-read.
6. A real Staging task lifecycle produces a persisted Worker report, fresh Verifier evidence, and database-finalized outcome with independent audit evidence.
7. Runtime `/health` and `/ready` show liveness and recent successful database-backed polling separately.

Production migrations, database role creation/credential provisioning, production environment changes, and paid service activation remain separately approval-gated. No such operations are authorized by this document.

## Implementation boundaries

This integration handles immutable GitHub commit and file-integrity evidence only. It does not claim semantic task correctness, autonomous model/tool execution, general-purpose repository writes, customer onboarding readiness, payment readiness, or production Agent Runtime completion.


## Worker and Verifier container packaging (2026-12-01)

**Implementation:** PR #194 merged as `ba2dcbba98f39ea35448edb93676cf65cdc60923`.

- `Dockerfile.worker` packages `jas_si_agent.agent_task_worker_supervisor`.
- `Dockerfile.verifier` packages `jas_si_agent.agent_task_verifier_supervisor`.
- Both images use Python 3.10, the repository's hash-verified `requirements.lock.txt`, and non-root UID/GID `10001:10001`.
- Docker Container Verification builds both images and asserts the configured non-root identity and exact supervisor entrypoints.
- Each supervisor serves local `/health` and `/ready` endpoints on port 8000. `/health` is liveness only; `/ready` remains unavailable until a successful database-backed polling cycle has occurred recently.
- Database DSNs, worker identity, Broker endpoint, client certificates, private keys, and CA bundles remain runtime-injected; no secret material is baked into either image.
- Worker and Verifier remain separate services with separate database logins and separate mTLS workload identities.

**Validation:** the exact PR head `8d0b1c928c5bca6dab8303b3ffd6451eb1f5ec21` completed all seven returned PR workflow runs successfully: Agent Authorization, Dependency Lock Verification, Core Package Validation, Security Event Persistence, Post-Merge Security Verification, Docker Container Verification, and Vercel Python 3.12 Compatibility.

**Deployment status:** images are packaged and CI-verified, but no Render services exist in the connected workspace. Neither image is deployed; Staging and Production Agent Runtime remain NOT VERIFIED. The packaging does not enable Broker mode, create credentials/certificates, change Neon, or activate paid compute.


## Live runtime readiness recheck (2026-12-01)

**Repository Main:** `492c0baad346214123a926ff439f7a7de334d5c9`.

### Neon Staging — read-only catalog verification

Branch: `br-wandering-bonus-b32u1xg2` in project `odd-violet-93299575`.

- The Broker, Worker, and Verifier login roles have `rolcanlogin=true`, `rolinherit=false`, `rolsuper=false`, and `rolbypassrls=false`.
- `jas_si_agent_broker_login` can `SET ROLE jas_si_agent_capability_broker` and cannot `SET ROLE` to the Worker or Verifier capability roles. Its `rolpassword` is NULL; password authentication is therefore NOT VERIFIED.
- `jas_si_agent_worker_login` can `SET ROLE jas_si_agent_worker` only among the three inspected capability roles; its password is configured.
- `jas_si_agent_verifier_login` can `SET ROLE jas_si_agent_verifier` only among the three inspected capability roles; its password is configured.
- The Neon role-list API reports Broker authentication method `no_login`, consistent with the absent password; PostgreSQL catalog `rolcanlogin=true` confirms the role itself is permitted to log in when a valid authentication method is configured.
- Current row counts are zero in `jas_si_github_app_installations`, `jas_si_github_app_installation_repositories`, `jas_si_github_installation_claims`, and `jas_si_github_webhook_inbox`. No GitHub installation has been claimed and no webhook inbox traffic has been recorded in this Staging branch.
- No SQL writes, role changes, password resets, or migrations were performed.

### Render — deployment and cost gate

- Connected workspace inventory currently returns zero services.
- The existing environment group is not attached to a running service; no Broker, Worker, or Verifier deployment exists.
- Render's current instance-type matrix provides no Free plan for Private Services or Background Workers. A private Broker plus separate Worker and Verifier therefore cannot be launched on a zero-cost Render configuration. See the [Render instance-type matrix](https://render.com/docs/compute-plans).
- No paid resources were created or approved. No secrets were copied into source control or exposed in this audit.

### Current status

- Worker and Verifier container images: IMPLEMENTED and exact-head CI verified by PR #194.
- Runtime packaging documentation: merged by PR #195.
- Staging login-role separation and narrow `SET ROLE` boundaries: VERIFIED by read-only catalog queries.
- Broker DB authentication: NOT VERIFIED (no password configured).
- GitHub App installation/claim and webhook processing: NOT VERIFIED (all four inspected tables contain zero rows).
- Render services, cloud mTLS, and real Worker → Verifier task lifecycle: NOT DEPLOYED / NOT VERIFIED.
- Production: unchanged by this recheck.

The Broker must remain disabled until secure Staging credential delivery, private mTLS deployment, populated workload identity pins, and a real independently verified task lifecycle are demonstrated.


## Cloudflare runtime alternative assessment (2026-12-01)

Cloudflare was checked as a potential lower-cost alternative to Render for the isolated Agent Runtime.

### Live account inventory (read-only)

- The connected Cloudflare account currently has one Worker script named `jas-si-staging-check`, created 2026-11-29.
- Its script settings show no bindings, no attached secrets, and a single dashboard-template deployment. It is not a JAS-SI Broker, Worker, or Verifier runtime.
- The account currently has zero Cloudflare Tunnels.
- No Cloudflare resource was created, changed, or deployed during this assessment.

### Product and security fit

- Cloudflare Containers can run the existing Python container images and scale instances to zero, but the current published pricing has no Containers usage on Workers Free. Containers are included in Workers Paid, starting at USD $5/month, with included monthly memory/CPU/disk allowances and metered usage thereafter. See [Cloudflare Containers pricing](https://developers.cloudflare.com/containers/platform/pricing/) and [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/).
- Workers VPC is currently documented as free during its open beta, and supports private TCP services including PostgreSQL. Its November 2026 release supports custom CA verification and mTLS client certificates for TCP VPC services. See [Workers VPC pricing](https://developers.cloudflare.com/workers-vpc/platform/pricing/), [VPC Services](https://developers.cloudflare.com/workers-vpc/configuration/vpc-services/), and [mTLS announcement](https://developers.cloudflare.com/changelog/post/2026-11-18-custom-ca-mtls/).
- Workers VPC does not provide the missing always-on Broker host by itself. A Cloudflare Tunnel requires a reachable origin connector; the live account has no Tunnel and no existing Broker host. Deploying the current Python Broker container through Cloudflare Containers would require the Workers Paid plan and incur usage charges.
- Rewriting Broker/Worker/Verifier as edge Workers would be a separate architecture and implementation project, not a drop-in deployment of the existing Python supervisors. It is not justified without a measured compatibility and security design.

### Decision

Cloudflare is **not a zero-cost drop-in runtime** for the current architecture. Do not create a Tunnel, Container, paid Workers plan, or any other billable resource without specific approval. Keep the existing Python Broker/Worker/Verifier architecture and its authorization, independent-verification, and workload-isolation boundaries unchanged.

The least-cost supported path remains unresolved. Runtime status stays NOT DEPLOYED / NOT STAGING VERIFIED / NOT PRODUCTION VERIFIED.


## Post-PR #197 live handoff (2026-12-01)

- Main is `ff1fabe73b5a94371d4a85cb72744219df63567a`; PR #197 is merged at this exact commit.
- PR #197 head `94857517b0452b44e178837e99732d5d9f864b35` had seven successful exact-head workflow runs: Agent Authorization, Security Event Persistence, Core Package Validation, Vercel Python 3.12 Compatibility, Dependency Lock Verification, Docker Container Verification, and Post-Merge Security Verification.
- The merged commit's combined status currently exposes the Vercel context as SUCCESS. Do not reinterpret the seven PR checks as seven post-merge checks.
- Vercel Production deployment `dpl_J3dTR1BTbL3bMe2AeLkiR1UuExYF` is READY and built from `ff1fabe73b5a94371d4a85cb72744219df63567a`.
- Render still has zero services. Neon Staging Broker login remains without a configured password; no password reset, SQL write, migration, or credential change was performed.
- Broker, Worker, Verifier cloud deployment, mTLS workload registration, and a real independently verified task lifecycle remain NOT VERIFIED.
- No Production database or runtime change was performed.
