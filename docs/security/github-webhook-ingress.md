# GitHub App webhook HTTP ingress

## Verified status (2026-12-01)

- Raw-body HMAC helper and lifecycle event parser: **INTEGRATED** on Main.
- Durable PostgreSQL inbox schema and four SECURITY DEFINER routines: **INTEGRATED** on Main via PR #176.
- HTTP route and isolated PostgreSQL adapter: **INTEGRATED** on Main via PR #183 (merge commit `e048ed9a426cf6303248e28c6728bb6dff40c9e0`).
- Exact-head PR #183 CI: **TESTED**; all 7 Main ruleset-required check contexts passed, all 29 GitHub check-runs completed successfully, including PostgreSQL adapter integration and post-merge security verification.
- Vercel Production deployment for this Main commit: **READY** (deployment `dpl_BqbUAftstn3tbVXn9KGLX3Kz97AA`). This is deployment evidence only, not webhook endpoint or Agent Runtime health verification.
- GitHub webhook secret, dedicated DB DSN, real GitHub delivery, and live database connectivity: **NOT VERIFIED**. With missing configuration the endpoint returns HTTP 503 and fails closed.
- Inbox consumer/reconciler, OAuth callback integration, installation ownership binding, and tenant activation: **NOT VERIFIED**.

## Runtime configuration

- `JAS_SI_GITHUB_WEBHOOK_SECRET`: exact GitHub App webhook secret, 32–4096 UTF-8 bytes.
- `JAS_SI_GITHUB_WEBHOOK_DATABASE_URL`: DSN naming a dedicated LOGIN principal. Do not use `jas_si_runtime`, the provisioner, Worker, Verifier, task owner, database owner, or a superuser.

The adapter verifies that PostgreSQL `session_user` matches the DSN's explicit user. It uses only the `jas_si_github_webhook_login` capability role and never switches to the general `jas_si_runtime` role. For a separate LOGIN principal, membership must permit SET ROLE to the NOLOGIN webhook capability role. The database routines separately require the session principal to be a member of `jas_si_runtime` and expose only the specific routine EXECUTE grants.

## Request handling

1. Bound the streamed request body to 192 KiB.
2. Verify `X-Hub-Signature-256` against the exact raw request bytes using HMAC-SHA256 and constant-time comparison.
3. Validate `X-GitHub-Delivery`, `X-GitHub-Event`, action, and positive Installation ID.
4. Persist the raw-body SHA-256 digest and event payload through the database-owned receipt routine.
5. Return HTTP 202 only after durable receipt. Matching duplicate delivery IDs are idempotently acknowledged; a delivery ID reused with different content is rejected by the database routine.

## Security boundary

Webhook payload fields are untrusted signals, including account, sender, repository list, and tenant-like fields. The ingress does not create a tenant binding, mark an Installation active, issue tokens, or infer repository allowlists. OAuth callback ownership proof and authoritative GitHub API reconciliation are required before activation.

The receiver only persists deliveries for a later consumer. If authentication or persistence fails, it does not acknowledge success. No request body, secret, DSN, or database exception detail is logged or returned.

## Live infrastructure observations (read-only, 2026-12-01)

- Neon Staging (`jas-si-staging`) contains the webhook inbox table and receive routine. The role `jas_si_github_webhook_login` is currently LOGIN-enabled and NOINHERIT, and is a member of `jas_si_runtime` with INHERIT and SET disabled. This existing single-principal shape is different from the Main migration's intended NOLOGIN capability-role plus separate LOGIN principal. The adapter supports the current dedicated role directly, but migration replay parity and a separate-login provisioning path remain to be validated.
- Neon Production does not contain the webhook inbox table or receive routine.
- Render service inventory is empty.
- No real GitHub delivery, live DB-backed ingress request, consumer, OAuth ownership callback, or tenant reconciliation is verified.

Do not apply or alter a Staging/Production migration, role, credential, or environment setting without separate explicit approval and evidence. Staging and Production activation remain separately gated.
