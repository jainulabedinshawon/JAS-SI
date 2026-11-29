# GitHub Capability Broker — Worker and Verifier Integration

**Main integration:** MERGED in PR #164 at 9fadc5a03058a49f9985c2374a97e3dbb8005326.  
**Code / exact-head CI:** IMPLEMENTED + TESTED (PR 8/8 checks; 1,198 Python 3.10 unit tests and 1,198 Security Verification tests).  
**Post-merge Main CI:** 7/7 required checks successful.  
**Vercel Production deployment:** READY on the merge commit.  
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

## Current live infrastructure evidence (2026-11-29)

Read-only checks of Neon project odd-violet-93299575 found:

- Staging branch br-wandering-bonus-b32u1xg2: 19 application tables; Agent task, evidence, and review-event tables exist with zero rows.
- Staging has dedicated Broker, Worker, and Verifier LOGIN roles. Each is NOINHERIT and non-privileged; each has SET-only membership in its corresponding NOLOGIN capability role (ADMIN=false, INHERIT=false, SET=true).
- Staging task table has the database-principal guard trigger.
- Production branch br-silent-moon-b3mwkv8u: 11 application tables; no Agent task/evidence/review tables and no Agent Broker/Worker/Verifier roles.
- No application migration ledger table was found in either branch. Catalog state is direct object evidence, not proof of a complete ordered migration history.
- Project network settings currently have an empty IP allowlist, protected-branches-only=false, and block-public-connections=false. Both Staging and Production branch records report protected=false; both read-write endpoints report passwordless_access=true and are idle/suspended. Treat these as outstanding infrastructure hardening items, not as permission to change shared access controls during this code integration.

Vercel Production currently deploys Main commit 9fadc5a03058a49f9985c2374a97e3dbb8005326; deployment dpl_m4N8EgXfdNAzt9GeRnnuYTkd1NHC is READY and has the jas-si.vercel.app alias. The non-decrypted environment inventory showed the customer and webhook DSNs are Preview-only on a separate historical branch; no Broker TLS client/server configuration was identified. No secrets were decrypted or changed. Direct application HTTP health probes were not available through the verification path, so API health and Agent Runtime readiness remain NOT VERIFIED.

Render currently has no services. No Broker, Worker, or Verifier process is deployed. No paid compute was created.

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
