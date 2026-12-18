# Azguard

<p align="center">
  <img src="assets/azguard_logo.jpg" alt="Azguard logo" width="360">
</p>

[![CI](https://github.com/monk-eee/azguard/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azguard/actions/workflows/ci.yml)
[![Release](https://github.com/monk-eee/azguard/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azguard/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**A single-binary Rust Microsoft Entra ID authentication emulator built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

Run services protected by **MISE 2.x** (`Microsoft.Identity.ServiceEssentials`), `Microsoft.Identity.Web`, MSAL, `Azure.Identity` (`DefaultAzureCredential`), and RS256 JWKS validators locally without Docker or a live cloud tenant. Azguard provides Entra v1/v2 OpenID discovery, RS256 JWKS with live key rotation, `client_credentials` (client secret and `client_assertion`), App Service Managed Identity, seeded tenant/app/user/role topologies, local CA/TLS, fault injection, and a deterministic `TestClock` backed by SQLite WAL.

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure", "Microsoft Entra ID", "MSAL", and "MISE" are used only to describe wire compatibility. **Never put production secrets, real tenant credentials, or real signing keys into Azguard.**

## Status

**`v0.1.3` published (`azguard-oidc` and `azguard` on crates.io, Homebrew `monk-eee/tap/azguard`, multi-arch `ghcr.io/monk-eee/azguard`, and 6 signed native binaries on GitHub Releases).**

- **OIDC Discovery & Instance Metadata**: `/{tenant}/v2.0/.well-known/openid-configuration`, `/{tenant}/.well-known/openid-configuration`, `/{tenant}/discovery/v2.0/keys`, `/{tenant}/discovery/keys`, and `/common/discovery/instance`.
- **RS256 Signing & Live Key Rotation**: Pure-Rust zero-`unsafe` RSA-2048 key generation with PKCS#8 persistence, constant-time `ring` RS256 signing/verification, `{tenantid}` key `issuer` templates, and `POST /admin/keys/rotate` zero-downtime key rotation.
- **OAuth 2.0 & Managed Identity**: `POST /{tenant}/oauth2/v2.0/token` (`client_credentials` with constant-time secret verification and RS256 `private_key_jwt` / `client_assertion`), `GET /metadata/identity/oauth2/token` (App Service Managed Identity with `X-IDENTITY-HEADER` and `api-version=2019-08-01`), Entra v1/v2 claim synthesis (`tid`, mandatory `oid`, `idtyp`, `azp`/`appid`, `aud`, `roles`, `scp`, `upn`, `name`, `ver`, `uti`, `rh`), and authentic `AADSTS*` error responses.
- **Deterministic Test Harness**: Loopback-only `POST /admin/tokens/mint` for black-box test runners (Smokey/FSTOP), `--seed azguard.toml` idempotent seeding, `--tls-generate` local CA via `azuniverse-tls`, `--test-clock` via `azuniverse-clock`, `--fault-injection` via `azuniverse-faults`, and `azguard conformance export`.

## Quick start

Install via Homebrew (macOS & Linux) or crates.io:

```sh
brew install monk-eee/tap/azguard
# or
cargo install azguard --locked
azguard serve --in-memory
```

Or run the multi-arch distroless container from GHCR:

```sh
docker run --rm -p 127.0.0.1:10050:10050 -p 127.0.0.1:10051:10051 ghcr.io/monk-eee/azguard:0.1.3
```

Or run from source on the Azuniverse `10050` port block:

```sh
cargo run --locked -p azguard --bin azguard -- serve --in-memory
```

Check health on the admin port:

```sh
curl http://127.0.0.1:10051/healthz
```

Print local environment variables (`IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, authority URLs):

```sh
cargo run --locked -p azguard --bin azguard -- env
```

## Default ports

Every port can be overridden via CLI flags (`--port`, `--admin-port`). Inside FSTOP/Docker containers serving strict no-port HTTPS validators, pass `--port 443 --tls-generate`.

| Port | Role |
| --- | --- |
| `10050` | Entra OIDC / OAuth 2.0 / Managed Identity HTTP or HTTPS listener |
| `10051` | Azuniverse admin server (`/healthz`, `/readyz`, `/status`, `/metrics`, `/clock/*`, `/admin/keys/rotate`, `/admin/tokens/mint`) |

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| [`azguard-oidc`](crates/azguard-oidc/README.md) | Transport-independent (`axum`/`tokio`-free), zero-`unsafe` Entra OIDC/OAuth2 protocol, RSA-2048 keygen + `ring` RS256 signing/verification, Entra v1/v2 claims, and `AADSTS*` errors |
| [`azguard`](crates/azguard/README.md) | Entra auth emulator library and `azguard` CLI binary on `azuniverse-*` (`arty` + Oxidizer + SQLite WAL + TLS + faults + seeding) |

## Run checks locally

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

Repository audits (Python 3.11+, stdlib only):

```sh
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run scripts/test_audits.py
```

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Product specification](docs/specs/azguard.md) | Target scope (`v0.1.0`–`v0.4.0+`), MISE 2.7.0 spike evidence, schema, and FSTOP contract |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and verification criteria |
| [5-SDK verification matrix](tests/sdk-matrix/README.md) | Official `.NET`, `Python`, `JavaScript`, `Java`, and `Go` `DefaultAzureCredential` RS256 probes |
| [Onboarding](ONBOARDING.md) | Mental model, workspace layering, and getting started |
| [Contributing](CONTRIBUTING.md) | Validation commands, DCO sign-off, and PR discipline |
| [Agent instructions](AGENTS.md) | Rust, safety, and Oxidizer/`arty` engineering rules |
| [Changelog](CHANGELOG.md) | Release history and unreleased milestones |
| [Security policy](SECURITY.md) | Test-tool threat boundary and private vulnerability reporting |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and reporting |

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
