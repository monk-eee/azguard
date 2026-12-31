# Onboarding to Azguard

Azguard is a two-crate Rust workspace implementing a local Microsoft Entra ID
authentication emulator on top of the [Azuniverse](https://github.com/monk-eee/azuniverse)
platform crates (`=0.4.0`).

## Workspace layering

1. [`crates/azguard-oidc`](crates/azguard-oidc/README.md): Transport-independent
   Entra protocol types, pure-Rust RSA-2048 keygen + PKCS#8 DER encoding,
   `ring`-backed RS256 JWT signing and verification, Entra v1/v2 OpenID discovery
   and JWKS documents, OAuth 2.0 `client_credentials` / Managed Identity parsing,
   and `AADSTS*` error payloads. No `axum` or `tokio` dependencies.
2. [`crates/azguard`](crates/azguard/README.md): Server runtime booted via
   `azuniverse-runtime` (`arty` thread-per-core), SQLite WAL persistence via
   `azuniverse-store`, injectable time via `azuniverse-clock`, local CA/HTTPS via
   `azuniverse-tls`, fault injection via `azuniverse-faults`, idempotent TOML
   seeding via `azuniverse-seed`, admin extensions (`/admin/keys/rotate`,
   `/admin/tokens/mint`), and the `azguard` CLI.

## Running locally

```sh
cargo run --locked -p azguard --bin azguard -- serve --in-memory
```

Default ports: `10050` (Entra OIDC/OAuth2/MI) and `10051` (Azuniverse admin).
Admin routes other than `/healthz` and `/readyz` need the bearer token `serve`
reads or generates; see [Admin API token](README.md#admin-api-token).
See [docs/specs/azguard.md](docs/specs/azguard.md) for the full contract and
roadmap, and [CONTRIBUTING.md](CONTRIBUTING.md) for validation gates.
