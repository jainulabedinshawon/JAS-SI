# Third-Party Dependency Inventory

**Status:** Inventory only — not a legal license clearance, SBOM, or proof that every runtime/build/deployment dependency is represented.

**Snapshot:** repository `main` at `83ab7df7e2fd50690046c980430387e1cd11f13f` (2026-12-06).

## Core Python runtime lock

Source: [`requirements.lock.txt`](../requirements.lock.txt), resolved from [`requirements.in`](../requirements.in). The committed lock pins versions and hashes. Packages:

- `annotated-doc==0.0.5`
- `annotated-types==0.8.0`
- `anyio==4.15.1`
- `certifi==2026.10.23`
- `cffi==2.1.1`
- `click==8.5.0`
- `cryptography==50.0.2`
- `exceptiongroup==1.3.1`
- `fastapi==0.162.5`
- `h11==0.16.0`
- `httpcore==1.0.9`
- `httpx==0.29.0`
- `idna==3.20`
- `opentelemetry-api==1.45.2`
- `psycopg-binary==3.3.9`
- `pycparser==3.11`
- `pydantic==2.14.4`
- `pydantic-core==2.50.5`
- `starlette==1.7.0`
- `typing-extensions==4.16.0`
- `typing-inspection==0.4.4`
- `uvicorn==0.54.0`

## Broker runtime dependencies

The Broker runtime uses the separate lock set:
- `requirements-broker-asgi.lock.txt` — complete Broker environment resolution.
- `requirements-broker-asgi-only.lock.txt` — Broker-exclusive subset intended to be installed alongside the Core lock.
- `requirements-broker-asgi.in` — Broker input requirements.

Broker-exclusive packages identified by comparing the committed subset with the Core lock:

- `anycorn==0.20.1`
- `h2==4.4.1`
- `hpack==4.2.0`
- `hyperframe==6.1.0`
- `markdown-it-py==4.3.0`
- `mdurl==0.1.2`
- `priority==2.0.0`
- `pygments==2.21.0`
- `rich==15.0.0`
- `rich-click==1.9.9`
- `sniffio==1.3.1`
- `tomli==2.5.0`
- `wsproto==1.3.2`

## License and attribution status

- This repository's own code is governed by the proprietary `LICENSE` file.
- Third-party dependencies are **not** relicensed by the repository license. Each package remains subject to its own upstream license and notices.
- This inventory does not yet record verified SPDX license identifiers, copyright holders, source URLs, notices, or transitive build-tool dependencies. Those items must be collected from authoritative package metadata and included in a release-specific SBOM before making a complete third-party license-compliance claim.
- Do not infer that a dependency is permissively licensed merely because it appears in a requirements file.

## Release maintenance

For each release candidate:
1. Regenerate and verify all committed dependency locks.
2. Generate a machine-readable SBOM (CycloneDX or SPDX) from the exact release build environment, including runtime and build dependencies.
3. Verify each component's license and preserve required notices.
4. Attach the SBOM and a human-readable notice file to the release.
5. Record the source commit and SHA-256 checksums for every published artifact.

Last reviewed: 2026-12-06.
