# API-key provisioner role and ACL reassertion

## Scope

Migration `20261204_api_key_provisioner_role_acl_reassert.sql` is a forward repair for drift observed after PR #185. It preserves the dedicated provisioner's LOGIN capability, enforces NOINHERIT, removes table-level and column-level SELECT/UPDATE from `jas_si_api_keys`, and removes SELECT from `jas_si_api_key_provisioning_runs`. Required INSERT privileges remain intact.

The migration does not grant new privileges, change ownership, alter credentials, or touch customer rows. It is intended to run under the privileged migration owner with authority to alter the provisioner role and revoke ACL entries.

## Verification

The dedicated PostgreSQL integration test creates a deliberately drifted LOGIN+INHERIT role, applies the relevant migration chain, and asserts:
- LOGIN remains enabled; NOINHERIT, NOSUPERUSER, and NOBYPASSRLS are enforced.
- API-key SELECT/UPDATE (including column-level grants) are absent; INSERT remains.
- Provisioning-run SELECT (including column-level grants) is absent; INSERT remains.
- The repair migration is idempotent.

## Deployment state

- Code: **IMPLEMENTED on a feature branch; not merged**.
- Automated test: **ADDED; not yet run in CI**.
- Neon Staging: **NOT APPLIED**.
- Neon Production: **NOT MODIFIED**.
- Live tenant isolation and application issuance flow: **NOT VERIFIED after repair**.

This document does not claim a deployed or production-ready runtime.
