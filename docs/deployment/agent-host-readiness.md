# Agent Host Liveness and Readiness

The Worker and Verifier expose two different health contracts on their local
health server (default port `8000`):

- `GET /health` is **liveness**. It returns HTTP 200 when the health server is
  running. It does not assert that PostgreSQL polling is working.
- `GET /ready` is **readiness**. It returns HTTP 503 until the process has
  completed a successful polling iteration. A failed iteration revokes
  readiness; a later successful iteration restores it. Readiness also expires
  when the last successful iteration becomes stale.

Deployment definitions must consume `/ready` as the Worker/Verifier readiness
probe and may use `/health` as the liveness probe. Do not use liveness as a
substitute for readiness: a process can be alive while its database capability
or polling loop is not operational.

The Docker image `HEALTHCHECK` intentionally remains a liveness check against
`/health`. Docker health status alone therefore does not prove Worker or
Verifier readiness. An orchestrator must configure the separate readiness
probe explicitly.

The isolated PostgreSQL runtime smoke test starts the actual Worker and
Verifier supervisor entry points using dedicated non-login capability roles,
empty-queue database routines, and disposable CI-only credentials. It proves
startup preflight, role switching, a real database polling iteration, and the
initial `/ready` 503-to-200 transition. It does not create or dispatch a task,
contact GitHub, or prove the Staging/Production runtime.
