# JAS-SI Broker deployment topology decision (Staging gate)

Date: 2026-11-23
Scope: architecture decision and read-only infrastructure reconciliation; no service provisioning.

## Verified live platform state

- Render workspace service inventory currently returns zero services.
- The current PR-113 `render.yaml` defines four services: one private Broker service (`type: pserv`) plus Agent Worker, Agent Verifier, and GitHub Installation Reconciler background workers. This Blueprint topology is present in the branch, but it is not deployed; the live Render service inventory remains empty.
- Neon Staging and Production branches are Ready but report `protected=false`. The Broker's dedicated LOGIN role is not yet provisioned; the existing capability role is a NOLOGIN boundary.
- The current Broker application is isolated from the public API, but the repository Dockerfile default still launches `jas_si_agent.api:app`. A service-specific start command is therefore mandatory.
- CI passes for PR #110's previous HEAD, but CI does not constitute a deployed Broker listener or mTLS proof.

## Deployment topology decision

The Broker must be a **Render private service** (Blueprint service type `pserv`), not a background worker: a worker cannot receive private-network requests. It must not be a public Render web service or the Vercel API process.

Render's public web-service load balancer terminates inbound TLS before forwarding HTTP. That topology cannot satisfy JAS-SI's present trust contract, which requires the actual TLS peer certificate in the ASGI TLS extension. The private service must terminate workload mTLS itself, using a server implementation proven to expose that extension (Anycorn is only a candidate, not yet an adopted dependency).

The Worker and Verifier may call the Broker over Render's same-region private network, but private-network reachability is not authentication. The Broker must still require a client certificate and bind it to the pinned workload registry; database authorization must bind the certificate principal to the task's current lease/claim.

## Required pre-deployment work (fail closed)

1. Select and review the TLS ASGI server; pin a complete hash-locked dependency set and inspect release/source provenance.
2. Keep the dedicated Broker startup command and private-service Blueprint entry (`type: pserv`) aligned with the runtime; verify the deployed service has no public ingress.
3. Implement secure certificate/key/CA provisioning and rotation without logging or committing material. Render Blueprint YAML does **not** declare secret-file contents. Render secret files are created in the Dashboard and can be shared through environment groups; at runtime they are mounted at `/etc/secrets/<filename>`. The existing file-path environment variables are only path declarations and do not create the files. Before deployment, create and link role-isolated groups as described below, then verify every expected file exists in its intended service. Verify TLS 1.2+, CERT_REQUIRED, trust-chain and expiry/revocation behavior.
4. Run a real-socket test against the **actual Broker ASGI app** behind the selected server: valid pinned workload accepted; no cert rejected at handshake; untrusted, expired, revoked, wrong-role, and spoofed-header cases rejected.
5. Provision the Staging-only Broker LOGIN role through a reviewed operation; verify session_user, NOINHERIT and narrow SET ROLE grants, and sslmode=verify-full.
6. Start Staging services only after cost/plan is confirmed; then prove private DNS, readiness, task-scoped DB authorization, persisted audit evidence, and independent verifier results.
7. Keep Production disabled and read-only until all Staging gates and rollback evidence pass.

## Current Blueprint-to-runtime reconciliation

The Blueprint is a proposed deployment definition only. Live Render currently has no services, so the Broker, Worker, Verifier, and reconciler are **NOT DEPLOYED**. The referenced certificate paths are not provisioned by the current Blueprint. This is not fixed by adding a `secretFiles` YAML key: Render's supported workflow is Dashboard-managed secret files, optionally stored in environment groups and linked to specific services. The prior Blueprint planning attempt also returned `need_payment_info`; do not retry or approve paid provisioning without explicit cost approval.

The Worker and Verifier supervisors can select the mTLS Broker adapters when `JAS_SI_GITHUB_CAPABILITY_BROKER_ENABLED=true`, but that code path is not a runtime proof. The public-repository-only fallback deliberately returns no credentials for private repositories. Keep API task submission fail-closed until a real task traverses the deployed Worker and independently deployed Verifier.

## Required Render secret-file groups (manual Dashboard setup; no values in Git)

Render's current Environment Variables and Secrets documentation confirms that secret files are uploaded in the Dashboard, are mounted at `/etc/secrets/<filename>`, and can be distributed by environment groups. Keep groups separated by trust role; do not link a group containing the GitHub App private key to either Worker or Verifier.

Create these Staging-only groups and add only the listed files:

| Environment group | Link only to | Secret-file names |
|---|---|---|
| `jas-si-staging-broker-secrets` | `jas-si-staging-github-capability-broker` | `broker-server-cert.pem`, `broker-server-key.pem`, `workload-client-ca.pem`, `github-capability-app-private-key.pem` |
| `jas-si-staging-worker-mtls` | `jas-si-staging-agent-worker` | `worker-client-cert.pem`, `worker-client-key.pem`, `broker-server-ca.pem` |
| `jas-si-staging-verifier-mtls` | `jas-si-staging-agent-verifier` | `verifier-client-cert.pem`, `verifier-client-key.pem`, `broker-server-ca.pem` |

The Broker's GitHub App private-key file must be the only App signing key exposed to the Broker. The Reconciler's existing App credentials remain isolated to the Reconciler; do not attach the existing `jas-si-staging-agent-shared` group to Worker or Verifier because it currently contains `JAS_SI_GITHUB_APP_PRIVATE_KEY_B64`. Do not assume that this environment variable satisfies the Broker's file-path setting: the Broker expects a readable private-key file at `JAS_SI_GITHUB_CAPABILITY_APP_PRIVATE_KEY_PATH`.

The Worker and Verifier receive only their own client certificate/key plus the Broker CA. They must never receive the Broker server private key, workload client CA, GitHub App private key, or installation tokens. The Broker receives its server cert/key, trusted workload client CA, and App private key; it must not receive Worker or Verifier private keys.

Upload and link files through Render Dashboard > Environment Groups / each service's Environment page. Use the exact filenames above so they match the absolute paths in `render.yaml`. Keep total secret-file size within Render's documented per-group/service limit. After the applicable deployment, independently verify file presence and TLS handshakes without printing file contents or private-key material.

This manual setup is a **deployment prerequisite**, not permission to create paid services. No group should be linked to a service until the planned resource identity is confirmed. The existing workspace group and its values must not be modified as part of this setup.

## Completion semantics

This decision is **DESIGN VERIFIED**, not IMPLEMENTED, DEPLOYED, STAGING VERIFIED, or COMPLETE. No Render service, Neon role, deployment, credential, or paid resource was created or changed by this review.

Evidence references:
- Render private service vs worker distinction: https://render.com/docs/private-services
- Render Blueprint service type `pserv`: https://render.com/docs/blueprint-spec
- Render public web TLS termination: https://render.com/docs/web-services
- ASGI TLS extension contract: https://asgi.readthedocs.io/en/latest/specs/tls.html
- ASGI server support listing (Anycorn supports TLS extension; beta): https://asgi.readthedocs.io/en/latest/implementations.html
