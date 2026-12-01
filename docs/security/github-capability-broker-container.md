# GitHub Capability Broker — Container Packaging

## Scope

This document describes the dedicated Broker container build only. It does
not claim that a Broker service is deployed, that workload certificates exist,
or that the Broker has passed a live mTLS or database-backed integration test.

## Build

The public API continues to use the root `Dockerfile`. The isolated Broker
uses `Dockerfile.broker` and a separate, hash-verified dependency subset:

1. Install the canonical application dependencies from
   `requirements.lock.txt`.
2. Install only Broker-exclusive distributions from
   `requirements-broker-asgi-only.lock.txt` with `--no-deps`.
3. Run `pip check` to validate the resulting combined environment against
   installed package metadata.

The Broker-only lock intentionally excludes packages already pinned by the
canonical application lock (including AnyIO, Click, ExceptionGroup, h11,
idna, and typing-extensions). This prevents the second installation from
silently upgrading or downgrading the base runtime's shared dependencies.
Hashes are required for both installation steps.

`requirements-broker-asgi.in` records the direct optional dependency
(`anycorn==0.20.1`), and `requirements-broker-asgi.lock.txt` preserves the
complete hash-locked Broker resolution. CI verifies that the Broker-only lock
contains exactly the packages absent from the canonical application lock and
that each retained version and hash matches the full Broker resolution. The
Docker build's `pip check` is the compatibility gate; a successful image
build is still not a live service verification.

## Runtime contract

The container runs only
`jas_si_agent.github_capability_tls_server`. It does not start the public
API or a plaintext listener. The listener requires these readable files:

- `JAS_SI_CAPABILITY_TLS_SERVER_CERT`
- `JAS_SI_CAPABILITY_TLS_SERVER_KEY`
- `JAS_SI_CAPABILITY_TLS_CLIENT_CA`

Optional bind settings:

- `JAS_SI_CAPABILITY_TLS_BIND_HOST` (default `0.0.0.0`)
- `JAS_SI_CAPABILITY_TLS_BIND_PORT` (default `8443`)

The ASGI application is locked to
`jas_si_agent.github_capability_runtime:app`. The process fails closed when
any required certificate file is absent or unreadable. Certificates and
private keys must be supplied as runtime-mounted secrets; they must never be
baked into the image or committed to Git.

The Broker image intentionally has no unauthenticated HTTP healthcheck: its
listener requires mutual TLS, and the public API's HTTP healthcheck is not
appropriate for this isolated service.

## Verification boundaries

- Docker image build plus `pip check`: package/build verification.
- CI starts the image without TLS material and asserts that startup fails closed.
- CI exercises the actual TLS listener entrypoint over loopback sockets with ephemeral certificates: trusted client succeeds; missing and untrusted client certificates are rejected.
- Cloud-hosted mTLS connectivity, mounted production certificates, Broker database authorization, and Worker/Verifier end-to-end execution remain unverified.
- Broker database authorization and task-scoped GitHub reads: not verified here.
- Render service deployment: not performed; no paid compute is activated.

Do not deploy this image until certificate provisioning, the Broker database
role/DSN, workload identity configuration, and a dedicated mTLS integration
test have been independently reviewed.
