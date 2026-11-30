# GitHub App webhook HTTP ingress

## Status

- Raw-body HMAC helper and event parser: **INTEGRATED** on Main.
- Durable PostgreSQL inbox routines: **INTEGRATED** on Main.
- HTTP route and DB adapter in this change: **IMPLEMENTED**; awaiting exact-head CI.
- GitHub webhook secret and dedicated DB DSN: **NOT CONFIGURED / NOT VERIFIED**.
- Live GitHub delivery, consumer/reconciler, OAuth callback ownership proof, and tenant activation: **NOT VERIFIED**.
- The route fails closed with HTTP 503 when either runtime setting is absent. No installation is activated by receipt.

## Runtime configuration

- JAS_SI_GITHUB_WEBHOOK_SECRET: exact GitHub App webhook secret, 32–4096 UTF-8 bytes.
- JAS_SI_GITHUB_WEBHOOK_DATABASE_URL: DSN naming a dedicated LOGIN principal. Do not use jas_si_runtime, the provisioner, Worker, Verifier, task owner, database owner, or a superuser.

The adapter checks that PostgreSQL session_user matches the DSN's explicit user. It uses only the jas_si_github_webhook_login capability role; it never switches to jas_si_runtime. In the two-role deployment model, the dedicated LOGIN principal must be allowed to SET ROLE to the NOLOGIN webhook capability role. The database routines separately require the session principal to be a member of jas_si_runtime and expose only the specific routine EXECUTE grants.

## Request handling

1. Bound the streamed request body to 192 KiB, consistent with the inbox's bounded JSON payload.
2. Verify X-Hub-Signature-256 against the exact raw request bytes using HMAC-SHA256 and constant-time comparison.
3. Validate X-GitHub-Delivery, X-GitHub-Event, action, and positive Installation ID.
4. Persist the raw-body SHA-256 digest and event payload through the database-owned receipt routine.
5. Return HTTP 202 only after durable receipt. Matching duplicate delivery IDs are idempotently acknowledged; a delivery ID reused with different content is rejected by the database routine.

## Security boundary

Webhook payload fields are untrusted signals, including account, sender, repository list, and tenant-like fields. The ingress does not create a tenant binding, mark an Installation active, issue tokens, or infer repository allowlists. OAuth callback ownership proof and authoritative GitHub API reconciliation are required before activation.

The receiver only persists deliveries for a later consumer. If authentication or persistence fails, it does not acknowledge success. No request body, secret, DSN, or database exception detail is logged or returned.

## Live infrastructure observations (read-only, 2026-12-01)

- Neon Staging contains the webhook inbox table and all four SECURITY DEFINER routines; inbox row count is zero.
- The Staging inbox has RLS and FORCE RLS enabled. The webhook role has no direct inbox-table privileges; the general runtime role also has no direct inbox-table privileges.
- Staging currently reports jas_si_github_webhook_login as LOGIN-enabled and NOINHERIT, with membership in jas_si_runtime where INHERIT and SET are disabled. The Main migration source now expects that named role to be NOLOGIN. This is a schema/identity contract mismatch and must be reconciled before claiming Staging conforms to the current Main migration.
- Neon Production does not contain the webhook inbox table or receive routine.
- No GitHub delivery, consumer, OAuth ownership callback, or tenant reconciliation is verified.

Do not apply or alter a Staging/Production migration, role, credential, or environment setting as part of this code change. Staging and Production activation require separate approval and evidence.
