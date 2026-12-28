<div align="center">

# 🔍 JAS-SI Staging Agent Batch Diagnostics

**Bounded one-shot diagnostics · Staging-only safety · Evidence before claims**

![Scope](https://img.shields.io/badge/SCOPE-STAGING%20ONLY-3949AB?style=for-the-badge)
![Execution](https://img.shields.io/badge/EXECUTION-ONE%20SHOT-00897B?style=for-the-badge)
![Runtime](https://img.shields.io/badge/PERSISTENT%20RUNTIME-NOT%20PROVIDED-D97706?style=for-the-badge)

</div>

> **Operational status — 2026-12-28:** The Preview diagnostics endpoint verified the runtime and customer key-issuance database branch identities against the expected Neon Staging branch. This does not verify the batch workflow, Worker/Verifier runtime, task metering, task persistence, or a completed task lifecycle. The workflow must not be treated as currently approved for dispatch; follow the current explicit task-specific authorization and operational gates.

---

The manually dispatched `JAS-SI Staging Agent Batch` workflow is a bounded,
one-shot diagnostic execution path. It is not a persistent Agent Runtime host.

## Safety boundary

- Dispatch only from `main` with `confirm_staging=yes`.
- The workflow targets the Neon Staging branch
  `br-wandering-bonus-b32u1xg2`; both dedicated database connections must
  prove that branch identity before task processing starts.
- Worker and Verifier use separate login credentials and capability roles.
- GitHub Capability Broker remains disabled in this runner.
- Private GitHub App signing credentials are forbidden in the runner.
- The provider supports public repositories only.
- At most one Worker `run_once` and one Verifier `run_once` are invoked.
- Production is outside this workflow's scope.
- PostgreSQL connections must retain `sslmode=verify-full`. The workflow
  explicitly sets libpq's `PGSSLROOTCERT` to the CA bundle supplied by the
  hash-locked `certifi` dependency. This is needed because the binary Psycopg
  distribution bundles libpq/OpenSSL and does not automatically consume
  Python's `certifi` trust store. No TLS verification downgrade is permitted.

## Failure-stage output

The runner reports only a fixed stage identifier. Connection failures are classified locally into safe categories (missing/invalid DSN, TLS policy, authentication, TLS, DNS, timeout, network, other connection failure, or branch mismatch). Raw driver messages are never printed. It never prints exception
messages, tracebacks, DSNs, SQL parameters, repository contents, or credential
material.

| Stage | Meaning |
| --- | --- |
| `broker_guard` | Broker was not disabled |
| `forbidden_credentials_guard` | A forbidden private key or Broker credential was present |
| `worker_staging_connection_dsn_missing` / `verifier_staging_connection_dsn_missing` | Required DSN is empty |
| `worker_staging_connection_dsn_invalid` / `verifier_staging_connection_dsn_invalid` | DSN syntax could not be parsed |
| `worker_staging_connection_tls_policy` / `verifier_staging_connection_tls_policy` | DSN does not request `sslmode=verify-full` |
| `worker_staging_connection_authentication` / `verifier_staging_connection_authentication` | PostgreSQL rejected authentication |
| `worker_staging_connection_tls` / `verifier_staging_connection_tls` | TLS or certificate validation failed |
| `worker_staging_connection_dns` / `verifier_staging_connection_dns` | Hostname resolution failed |
| `worker_staging_connection_timeout` / `verifier_staging_connection_timeout` | Connection timed out |
| `worker_staging_connection_network` / `verifier_staging_connection_network` | Network or transport connection failed |
| `worker_staging_connection_connect_failed` / `verifier_staging_connection_connect_failed` | Other connection failure |
| `worker_staging_connection_branch_mismatch` / `verifier_staging_connection_branch_mismatch` | Connected endpoint did not prove the exact Staging branch |
| `runtime_imports` | Worker/Verifier runtime modules could not be imported |
| `worker_database_acl_preflight` | Worker login, role, routine, or table-isolation preflight failed |
| `verifier_database_acl_preflight` | Verifier login, role, routine, or table-isolation preflight failed |
| `worker_build` | Worker construction failed |
| `worker_run_once` | The bounded Worker pass failed |
| `verifier_build` | Verifier construction failed |
| `verifier_run_once` | The bounded Verifier pass failed |
| `runner_unclassified` | An unexpected failure occurred outside a classified stage |

A stage identifier narrows investigation; it is not proof of task completion.
A successful workflow must still be evaluated from its bounded outcome metadata
and independent database evidence. Do not mark Agent Runtime as verified solely
because checkout, dependency installation, or workflow setup succeeded.

## Operational response

1. Record the workflow run ID, checked-out commit, and fixed failure stage.
2. Investigate only that stage using read-only inspection first.
3. Never paste DSNs, passwords, tokens, private keys, or unredacted exception
   output into issues, pull requests, or chat.
4. Do not repeatedly dispatch the batch while the same failure remains
   unexplained.
5. Any Staging task creation or mutation outside the already approved bounded
   run requires separate explicit authorization. Production changes require
   separate explicit approval.
