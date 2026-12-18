# Changelog

All notable changes to Azguard are documented in this file.

## [Unreleased]

## [0.1.0] - 2026-12-18

### Added

- Initial `v0.1.0` workspace (`azguard-oidc` and `azguard`) on `azuniverse-* =0.2.1` (`arty` runtime, SQLite WAL, `TestClock`, `azuniverse-tls`, `azuniverse-faults`, `azuniverse-seed`).
- Entra v2.0 and v1.0 OpenID discovery, `/common/discovery/instance`, and RS256 JWKS with `{tenantid}` issuer templates and live zero-downtime key rotation (`POST /admin/keys/rotate`).
- Pure-Rust zero-`unsafe` RSA-2048 key generation with PKCS#8 persistence and constant-time `ring` RS256 JWT signing and verification.
- OAuth 2.0 `client_credentials` (constant-time `client_secret` and RS256 `private_key_jwt` / `client_assertion`), App Service Managed Identity (`GET /metadata/identity/oauth2/token`), loopback-only `POST /admin/tokens/mint`, Entra v1/v2 claim synthesis (`oid`, `tid`, `idtyp`, `azp`/`appid`, `roles`, `scp`, `upn`, `name`, `ver`, `uti`, `rh`), and authentic `AADSTS*` error responses.
- Idempotent `--seed azguard.toml` topology seeding, `azguard conformance export`, `azguard status --ready`, `--public-url`, wildcard-bind `Host`-header mint issuer derivation, and non-root Azure Linux distroless `Dockerfile` with FSTOP `HEALTHCHECK`.
- Interactive persona login (`GET/POST /{tenant}/oauth2/v2.0/authorize` with PKCE `S256` and headless `prompt=none&login_hint`), OIDC `id_token` (`nonce`, `at_hash`), `TestClock`-driven rotating `refresh_token` with family revocation on replay, Device Code flow (`/oauth2/v2.0/devicecode`, `/device`, `POST /admin/device/approve|deny`), and Logout (`ADR-0002`, SQLite schema v2).
- On-Behalf-Of (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of`), configurable JWT group overage (`_claim_names`/`_claim_sources`), opt-in `--graph-shim` (`/v1.0/me`, `/v1.0/users/{id}/memberOf`), and Continuous Access Evaluation instant revocation (`POST /admin/tokens/revoke`, `AADSTS50076`, `WWW-Authenticate: Bearer error="insufficient_claims"`) (`ADR-0003`, SQLite schema v3).
- Release automation (`release.yml`): 6 native binary archives, Cargo SPDX 2.3 SBOM, `SHA256SUMS`, `azguard.rb` Homebrew formula, build provenance attestations, and multi-arch `ghcr.io/monk-eee/azguard` OCI image.
