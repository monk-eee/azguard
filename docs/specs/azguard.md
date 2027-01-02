# Azguard — Product and Technical Specification

**Goal: A single-binary Rust Microsoft Entra ID authentication emulator (OIDC discovery, RS256 JWKS with live key rotation, OAuth 2.0 v1/v2 token issuance, Managed Identity, Workload Identity Federation, PKCE interactive persona login, OBO, and CAE) built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

**Repository:** `monk-eee/azguard`
**License:** `MIT OR Apache-2.0`
**Status:** Implemented through [`v0.4.0`](https://github.com/monk-eee/azguard/releases/tag/v0.4.0) (see the [changelog](../../CHANGELOG.md)). Section 5 keeps the original per-release plan and marks what isn't built. The MISE 2.7.0 runtime spike in section 3 passed 11/11 before [ADR-0001](../adr.d/0001-workspace-rs256-and-entra-v01-contract.md).

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure", "Microsoft Entra ID", "MSAL", and "MISE" are used only to describe wire compatibility. **Never put production secrets, real tenant credentials, real client secrets, or production signing keys into Azguard.** Azguard issues synthetic local tokens signed by ephemeral or local-only RSA keys for development and testing.

---

## 1. Product definition

Azguard is an open-source, single-binary Rust emulator for **Microsoft Entra ID authentication and token issuance** designed for local development, CI pipelines, FSTOP packs, Smokey black-box testing, and deterministic time/fault/revocation testing.

Applications keep their real production authentication middleware and SDKs — **MISE 2.x** (`Microsoft.Identity.ServiceEssentials`), `Microsoft.Identity.Web`, MSAL (`.NET`, `Python`, `JavaScript`, `Java`, `Go`), `Azure.Identity` (`DefaultAzureCredential`), and custom RS256 JWKS validators — and point their `Instance` / `Authority` / `IDENTITY_ENDPOINT` configuration at Azguard.

Azguard builds on pinned `azuniverse-*` (`=0.4.0`) platform crates for CLI plumbing, `arty` runtime bootstrap, the admin/health/metrics server and admin token, shared `TestClock`, fault injection, idempotent TOML seeding, local CA/TLS, and SQLite WAL storage. Azguard itself contains only Entra ID authentication protocol semantics; `azuniverse-identity` stays the small reusable validator/challenge library for platform consumers.

---

## 2. Why Azguard exists (and why generic OIDC mocks fail)

Teams building Azure services locally currently hit two bad workarounds:
1. **Auth bypass flags** (e.g., static local bearer tokens or `if (IsDev) skip auth`), leaving the real Entra/MISE validation pipeline completely untested locally and trapping black-box packs like FSTOP/Smokey on anonymous read-only routes.
2. **Shared dev tenants**, which require internet access, leak or rotate real secrets, fail intermittently in CI, and cannot deterministically test token expiry, key rotation, or revocation.

Generic OIDC emulators (Keycloak, Dex, `mock-oauth2-server`) do not match Entra ID's wire contract:
- Entra tenant-scoped v1 & v2 discovery/JWKS paths (`/{tid}/v2.0/.well-known/openid-configuration`, `/{tid}/discovery/v2.0/keys`, `{tenantid}` key `issuer` templates) and `/common/discovery/instance`.
- Entra claim shapes (`tid`, mandatory `oid`, `idtyp: "app" | "user"`, `azp`/`appid`, `aud` as bare GUID vs `api://<guid>`, `roles` vs `scp`, `ver`, `uti`, `rh`, `upn`, `name`, group overage `_claim_names`).
- Azure-native credential flows: App Service Managed Identity (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`), AKS Workload Identity (`AZURE_FEDERATED_TOKEN_FILE` / `private_key_jwt`), On-Behalf-Of (`jwt-bearer`), Device Code, and Continuous Access Evaluation (`claims` challenges).
- Entra-shaped `AADSTS*` error codes.

Built on `azuniverse-*`, Azguard adds capabilities no generic OIDC server provides:
1. **Shared `TestClock`** across Azguard + Azuifer + Azcipher + Azbus + the system under test — advance time 61 minutes via admin API and deterministically trigger token expiry, refresh-token rotation, or clock-skew edge cases with zero `sleep()`.
2. **On-demand JWKS key rotation and fault injection** — rotate signing keys (`kid`) live or inject `AADSTS*` errors, `429` + `Retry-After`, or transient JWKS `503` failures to test middleware resilience.
3. **Zero-config local HTTPS (`azuniverse-tls`)** — generates a local CA and leaf certs for strict HTTPS-only validators, including container `:443` binds.
4. **Declarative seeded tenant topology (`--seed azguard.toml`)** — version-controlled tenants, apps, service principals, personas/users, groups, app roles, and pre-consented scopes in a single native binary (`< 100 ms` startup, `--in-memory` mode for CI).

---

## 3. Empirical spike evidence (MISE 2.7.0 & Rust Entra validator)

Before drafting this specification, a live runtime spike was executed against `Microsoft.Identity.ServiceEssentials.AspNetCore 2.7.0` (matching `Docs.TaxonomyService`) and cross-checked against `Docs.rTaxonomyService`'s strict Rust Entra validator (`src/auth.rs`):

### Observed MISE 2.7.0 behavior (11/11 probes passed)
- **No hardcoded Microsoft cloud host allowlist:** MISE 2.7.0 accepted a custom `AzureAd:InboundPolicies:<i>:Instance` URI pointing directly at a local mock Azguard endpoint.
- **Exact wire requests made by MISE 2.7.0:**
  1. `GET /{tenantId}/v2.0/.well-known/openid-configuration`
  2. `GET /{tenantId}/discovery/v2.0/keys`
- **Transport:** MISE 2.7.0 worked over plain HTTP on loopback/internal container networks *and* over HTTPS once the local CA is trusted in the OS/container trust store (`SSL_CERT_FILE` / `update-ca-certificates`).
- **Observed claim & validation rules:**
  - **RS256 RSA JWKS** with `kid` and `x5t` required (`Successfully retrieved 0 token decrypt keys and 1 signing keys`).
  - **`oid` is mandatory by default** (`AllowTokensWithoutOid` defaults to `false`; omitting `oid` failed with `The oid claim is required but was not present in the token` → `401`).
  - **`tid` enforced against `ValidTenantIds`** (mismatch → `401`).
  - **`idtyp` (`"app"` / `"user"`)** validated under `Protocols.Bearer.TokenTypes.AccessToken` (`AppToken` + `UserToken`, `AllowMissingIdTypeClaim: false`).
  - **`aud` validated** for both bare GUID (`<clientId>`) and `api://<clientId>` (bare GUID is canonical v2.0 without MISE non-GUID telemetry warnings).
  - **`exp`/`nbf`** enforced (`IDX10223` on expired token → `401`).
  - **`roles`** mapped cleanly to ASP.NET Core `ClaimTypes.Role` (`200 OK` on matching role, `403 Forbidden` on missing role).
  - **MISE non-PII audit claims logged:** `uti`, `kid`, `iss`, `iat`, `azp`, `exp`, `aud`, `nbf`.

### Observed strict Rust Entra validator contract (`Docs.rTaxonomyService`)
- **RS256 only:** rejects non-RSA keys; requires `kty == "RSA"`, `alg == "RS256"`, `use == "sig"`, `kid` (1–128 chars), RSA modulus `n` (256–1024 bytes), exponent `e` (1–8 bytes), and supports Entra's `"issuer": "https://.../{tenantid}/v2.0"` key property.
- **Strict HTTPS without explicit port:** requires `https://` with no `:port` suffix — meaning Azguard must support binding `:443` cleanly inside FSTOP/Docker networks with an `azuniverse-tls` leaf certificate for its service hostname (e.g., `https://azguard/`).
- **Strict issuer path:** must equal `/{tenant}` (v1) or `/{tenant}/v2.0` (v2).
- **Claims:** `tid` (UUID), `iss`, `aud`, `exp`, `nbf`, `azp` / `appid` (UUID), `roles`, `scp`, `upn`, `name`.

---

## 4. Compatibility contract and conformance

The compatibility boundary is the **Entra ID Authentication Wire Contract** across:
1. **OIDC Discovery & JWKS** (v2.0 primary, v1.0 compatibility, `/common/discovery/instance`).
2. **OAuth 2.0 Token & Authorization Endpoints** (`/{tid}/oauth2/v2.0/*` and `/{tid}/oauth2/*`).
3. **Azure Credential Endpoints** (App Service Managed Identity `IDENTITY_ENDPOINT` + AKS Workload Identity federated token files).
4. **Optional Minimal Graph Profile/Group Shim** (opt-in `/v1.0/me` and `/v1.0/users/{id}/memberOf` for group-overage & user-profile consumers).

Every operation is tracked in the canonical conformance manifest [`crates/azguard/conformance/entra.json`](../../crates/azguard/conformance/entra.json) using the standard Azuniverse states (`exact`, `compatible`, `known-difference`, `unsupported`) and exported via `azguard conformance export`. Never claim parity beyond recorded/tested evidence.

---

## 5. Functional scope and roadmap

### `v0.1.0` — MISE, S2S, RS256 JWKS & Managed Identity Core (Unblocks FSTOP & Taxonomy)

- **OIDC Discovery & Instance Metadata:**
  - `GET /{tenant}/v2.0/.well-known/openid-configuration` (accepts tenant GUID, configured domain alias, `common`, `organizations`).
  - `GET /{tenant}/.well-known/openid-configuration` (v1.0 compatibility).
  - `GET /{tenant}/discovery/v2.0/keys` & `GET /{tenant}/discovery/keys` (RS256 JWKS with `kty: "RSA"`, `use: "sig"`, `alg: "RS256"`, `kid`, `x5t`, `n`, `e`, and `{tenantid}` `issuer`).
  - `GET /common/discovery/instance` (MSAL instance discovery metadata for local hosts).
  - `GET /{tenant}/FederationMetadata/2007-06/FederationMetadata.xml` (WS-Federation signing certificates, read by the Azure SQL engine; [ADR-0005](../adr.d/0005-azure-sql-sign-in.md)).
- **RS256 Key Lifecycle:**
  - Generates and persists RSA-2048 signing keys (owner-only permissions, symlink/reparse refusal, zero `unsafe`).
  - Supports multiple active verification keys simultaneously for graceful rotation (`POST /admin/keys/rotate` activates a new signing `kid` while keeping previous keys in JWKS until pruned/retired).
- **Token Issuance (`POST /{tenant}/oauth2/v2.0/token` & v1 `/oauth2/token`):**
  - `grant_type=client_credentials`:
    - `client_secret` (constant-time verification against seeded secrets).
    - `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` (`private_key_jwt`, certificates registered on the app & federated workload identity assertions). The authorization code, refresh token, device code and on-behalf-of grants accept it too, and check it before they use up a code or token.
  - Full Entra v2.0 & v1.0 access token claim synthesis: `iss`, `aud` (bare GUID or `api://<guid>` per resource/version), `iat`, `nbf`, `exp` (from `azuniverse-clock`), `tid`, `oid`, `sub`, `azp`, `azpacr`, `appid`, `idtyp` (`"app"` / `"user"`), `ver` (`"2.0"` / `"1.0"`), `roles`, `scp`, `upn`, `name`, `uti`, `rh`. v1.0 tokens carry `appid` and `upn` but not `azp`, `azpacr` or `preferred_username`, and their `aud` is the resource exactly as requested, trailing slash included ([ADR-0007](../adr.d/0007-v1-tokens-for-first-party-azure-resources.md)).
  - Respects `accessTokenAcceptedVersion` (`1` or `2`) per seeded target API app registration, on every grant and Managed Identity, whichever token endpoint the client calls.
  - Azure SQL Database always gets v1.0 tokens with `aud` = `https://database.windows.net/`, registered or not.
  - Other first-party Azure resources (Storage, Key Vault, Service Bus, Cache for Redis, Resource Manager, Microsoft Graph), by app ID or address and registered or not, always get v1.0 tokens, as Entra issues them.
- **Azure Managed Identity & Workload Identity:**
  - App Service Managed Identity endpoint (`GET /metadata/identity/oauth2/token?api-version=2019-08-01&resource=...` with `X-IDENTITY-HEADER` and optional `client_id` / `mi_res_id` selecting among seeded managed identities), issuing RS256 Entra tokens with that identity's `oid`, `appid`/`azp`, and granted `roles` on the target resource.
  - CLI helper `azguard token mint` and admin endpoint `POST /admin/tokens/mint` (admin token required; remote calls need `--allow-remote-admin-mint`) for black-box test runners like Smokey to request typed app/user tokens for any seeded persona or service principal without hardcoding secrets.
  - Optional AKS Workload Identity helper writing a signed OIDC federated token file (`AZURE_FEDERATED_TOKEN_FILE`) accepted by Azguard's `client_assertion` flow.
- **Seeding, TLS & CLI:**
  - Idempotent `--seed azguard.toml` via `azuniverse-seed`.
  - `--tls-generate` / `--tls-cert/--tls-key` / `--tls-pfx` via `azuniverse-tls`, plus `azguard ca export --output <path>` (PEM).
  - CLI subcommands: `serve`, `status`, `doctor`, `reset`, `env`, `token mint`, `token federated`, `keys rotate`, `ca export`, `conformance export`.
- **v0.1.0 Acceptance Gate:**
  - Both `Docs.TaxonomyService` (.NET + MISE 2.7.0) and `Docs.rTaxonomyService` (Rust `TAXONOMY_AUTH=entra`) validate Azguard RS256 tokens end-to-end across `401`, `403`, and `200` role paths (`Admin`, `Corporate.All`, `Private.All`, `Localization.All`, `Corp.Write`).
  - All 5 official `Azure.Identity` SDKs (`.NET`, `Python`, `JavaScript`, `Java`, `Go`) acquire RS256 tokens via `DefaultAzureCredential` (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`) and `ClientSecretCredential`.

### `v0.2.0` — Interactive User Flows, PKCE, Refresh Tokens & Device Code

- **Authorization Code + PKCE (`GET/POST /{tenant}/oauth2/v2.0/authorize`):**
  - Embedded zero-dependency local HTML "Pick a Persona" login & consent screen (select any seeded user with their roles/groups/scopes — zero password/MFA friction in dev, plus optional scripted `?login_hint=<upn>&prompt=none` auto-approval for headless Playwright/integration tests).
  - Enforces `code_challenge` / `code_challenge_method=S256` (PKCE), `state`, `nonce`, and registered `redirect_uri`.
- **ID Tokens & Refresh Tokens:**
  - Issues OIDC `id_token` (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `nonce`, `tid`, `oid`, `preferred_username`, `name`, `email`, `ver`, `at_hash`).
  - Issues opaque rotating `refresh_token` persisted in SQLite WAL with expiry driven by `azuniverse-clock` (`grant_type=refresh_token`, configurable refresh-token TTL & sliding/revocation rules).
- **Device Code Flow (`POST /{tenant}/oauth2/v2.0/devicecode`):**
  - Returns `device_code`, `user_code`, `verification_uri`, `expires_in`, `interval`; supports both interactive browser approval at `/device` and deterministic admin API approval (`POST /admin/device/approve`) for CLI automated tests.
- **Logout (`GET /{tenant}/oauth2/v2.0/logout`):**
  - Clears local persona session and redirects to validated `post_logout_redirect_uri`.

### `v0.3.0` — Enterprise Flows, OBO, Group Overage, CAE & Faults

- **On-Behalf-Of (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of`):**
  - Validates the incoming user assertion against Azguard's own JWKS + middle-tier app credentials, checks downstream delegated permission, and mints a downstream access token preserving the user's `oid`/`sub`/`upn`/`name` with the middle-tier `azp`/`appid` and downstream `aud`/`scp`.
- **Groups & Group Overage:**
  - Emits `groups` claim up to configurable threshold (Entra default: 200 for JWT, configurable lower like `5` in tests to exercise overage cleanly!).
  - Above threshold, emits Entra's `_claim_names: {"groups": "src1"}` and `_claim_sources: {"src1": {"endpoint": "..."}}`.
- **Opt-in Minimal Graph Shim (`--graph-shim`):**
  - `GET /v1.0/me` and `GET /v1.0/users/{id}/memberOf` (and `transitiveMemberOf`) returning seeded persona profile & group memberships so apps resolving group overage or user metadata work offline.
  - Every Graph route needs a token for Microsoft Graph or for Azguard's own address ([ADR-0005](../adr.d/0005-azure-sql-sign-in.md)), issued in a tenant Azguard holds; any other token gets `401 InvalidAuthenticationToken`. Azguard's own address comes from its configuration (`--public-url`, and any port on a non-loopback name in `--public-url`, `--tls-host`, `--allow-host` or its certificate) or from the `Host` name on the scheme and port Azguard listens on.
  - Directory contract for other products ([ADR-0006](../adr.d/0006-serve-the-shared-directory-contract.md)): `GET /v1.0/directoryObjects/{id}` and, for a user, group or service principal, `POST .../checkMemberGroups` (at most 20 ids) and `POST .../getMemberGroups` under `/v1.0/directoryObjects/{id}` or `/v1.0/users/{id}`.
- **Continuous Access Evaluation (CAE) & Revocation:**
  - Admin API `POST /admin/tokens/revoke` (by `oid`, `tid`, `appid`, or `uti`) updates a per-principal `not_before` / revocation event.
  - Within the revocation's second, the revocation's sequence number decides: each access token carries the number of the newest revocation when it was issued in its opaque `rh` claim (`0.AZGUARD.<number>`), and codes and refresh tokens store it, so a revocation stops what was issued before it in that second but not a new sign-in ([ADR-0008](../adr.d/0008-order-revocations-within-a-second.md)).
  - Supports `claims` parameter challenges and `WWW-Authenticate` CAE challenge helpers + `xms_cc: ["CP1"]` token capability tracking.
- **`AADSTS*` Error Fidelity & Fault Presets:**
  - Authentic Entra error JSON (`error`, `error_description` with `AADSTS*` code, `error_codes`, `timestamp`, `trace_id`, `correlation_id`) for invalid client (`AADSTS700016`), bad secret (`AADSTS7000215`), unconsented scope (`AADSTS65001`), expired grant (`AADSTS70008`), CAE challenge (`AADSTS50076`), plus `azuniverse-faults` rules for `429` throttling and JWKS `503` outages.

### `v0.4.0+` — Ecosystem Matrix, `azuniverse up`, Benchmarks & Releases

- **5-SDK Verification Matrix in CI:** `Azure.Identity` `DefaultAzureCredential` across `.NET`, `Python`, `JavaScript`, `Java`, `Go` ([tests/sdk-matrix](../../tests/sdk-matrix/README.md)), plus MSAL certificate sign-in for `.NET` and `Python` ([tests/msal-certificate](../../tests/msal-certificate)). *Not built:* `Microsoft.Identity.Web` / MISE 2.x, FastAPI, Express, and Spring Security probes in CI.
- **Family Orchestration (`azuniverse up --with azguard`):**
  - One Azguard RS256 JWKS trusted by Azuifer, Azcipher, Azbus, Azcrate, Azforge, Azredit, and user services simultaneously, and one shared `TestClock` across the products that support it (Azforge and Azredit don't). `azuniverse up` starts Azguard itself; Azguard started separately registers with the host through `AZUNIVERSE_ADMIN_URL` and the host's admin token.
- **Conformance, Benchmarks & Packaging:**
  - `azuniverse-bench` load suite (`cargo run --release --locked -p azguard --example bench`), 6-target native binaries + SPDX SBOM + signed provenance, Homebrew formula (`monk-eee/tap/azguard`), crates.io via Trusted Publishing, and a non-root Azure Linux distroless OCI image (`ghcr.io/monk-eee/azguard`) for FSTOP. *Not built:* `azuniverse-testkit` sanitized wire cassettes.

---

## 6. System architecture

```text
MISE 2.x / Microsoft.Identity.Web / MSAL / Azure.Identity / Rust Entra validators / Smokey
                                       |
      azguard (arty via azuniverse-runtime, HTTP/HTTPS + :443 container mode, CLI, UI)
        ├── protocol  (OIDC discovery, JWKS, OAuth2 token/auth/device/OBO, MI, AADSTS errors)
        ├── keys      (RS256 key generation, PKCS#8 persistence, active/retiring key ring)
        ├── store     (Tenant/App/Persona/Grant/RefreshToken/Revocation store over azuniverse-store)
        ├── login_ui  (Embedded local persona picker & device-code approval pages)
        └── cli / admin
                                       |
                       +---------------+---------------+
                       |                               |
                 azguard-oidc                 azuniverse-* (=0.4.0)
           (sans-I/O Entra protocol,    (runtime, clock, store, tls, faults,
            claims, PKCE, AADSTS)        seed; dev-only: bench, identity)
```

- `#![forbid(unsafe_code)]`, `clippy::unwrap_used` and `clippy::expect_used` denied outside tests, Rust 2024 edition.
- `azguard-oidc` stays transport-independent (no `axum`/`tokio` dependency) and models Entra v1/v2 claims, discovery docs, JWKS, PKCE, OAuth2 request/response validation, and `AADSTS*` errors cleanly.
- RSA-2048 key generation is zero-`unsafe` pure Rust (`num-bigint` primes from `ring`'s system randomness), and `ring` does RS256 signing and verification ([ADR-0001](../adr.d/0001-workspace-rs256-and-entra-v01-contract.md)).
- Signing private keys, client secrets, refresh tokens, auth codes, and minted JWTs are kept out of logs and error messages. `RsaSigningKey`, `MintedJwt` and `ApplicationRecord` implement `Debug` without their secrets.

---

## 7. Port registry and FSTOP integration

Azguard reserves the **`10050` block** in the Azuniverse port registry (all overridable):

| Port | Flag | Protocol / Role |
| --- | --- | --- |
| `10050` | `--port` | Entra OIDC / OAuth 2.0 / Managed Identity HTTP or HTTPS listener (bind `443` in containers when serving strict no-port HTTPS validators like `Docs.rTaxonomyService`). |
| `10051` | `--admin-port` | Azuniverse admin server (`/healthz`, `/readyz`, `/status`, `/metrics`, `/clock/*` with `--test-clock`, `/faults` with `--fault-injection`, `/admin/keys/*`, `/admin/tokens/*` including `mint` and `revoke`, `/admin/device/*`, and the admin directory `/admin/tenants`, `/admin/apps`, `/admin/users`, `/admin/assignments`). Every route except `/healthz` and `/readyz` needs `Authorization: Bearer <admin token>`; on `127.0.0.1` unless `--bind` is loopback or `--admin-bind same`. |

### FSTOP contract (`entra-auth/v1`)

An FSTOP pack adds an `azguard` component providing `entra-auth/v1` (OIDC authority URL, managed-identity endpoint + header, admin URL, and optional local CA PEM):
- **`.NET` services (MISE 2.x):** override `AzureAd__InboundPolicies__<i>__Instance=http://azguard:10050/` (or `https://azguard/` with `SSL_CERT_FILE` trusting the Azguard CA) and set `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` for outbound `DefaultAzureCredential`.
- **Rust services (e.g., `Docs.rTaxonomyService`):** run `TAXONOMY_AUTH=entra` against `https://azguard/{tid}/discovery/v2.0/keys` with the Azguard CA mounted into the container trust store.
- **Smokey / FSTOP test runners:** call `POST http://azguard:10051/admin/tokens/mint` with the admin token from the file named by `AZGUARD_ADMIN_TOKEN_FILE` (or use `client_credentials`) to obtain signed RS256 app/user tokens for each role and assert `401`, `403`, and `200` parity across providers.

---

## 8. Persistence model (SQLite WAL)

Backed by `azuniverse-store` (`=0.4.0`, dedicated writer actor + concurrent WAL reader pool, or shared-cache `:memory:`). The schema is at migration 6 (`azguard doctor` reports it); times are whole seconds except on `signing_keys`:

- `signing_keys`: `(kid, state [active|verify_only], pkcs8_der, created_at_ms, retired_at_ms)`. `DELETE /admin/keys/{kid}` removes a key.
- `tenants`: `(tenant_id, name, domain, access_token_ttl_secs, refresh_token_ttl_secs, group_overage_threshold)`.
- `applications`: `(tenant_id, client_id, object_id, display_name, identifier_uris_json, access_token_version, client_secret, managed_identity, app_roles_json, scopes_json, redirect_uris_json, federated_subjects_json, federated_issuers_json, certificates_json)`.
- `users`: `(tenant_id, oid, upn, display_name, email, groups_json)`.
- `role_assignments`: `(tenant_id, resource_client_id, principal_oid, roles_json, scopes_json)`.
- `auth_codes`: `(code_hash, tenant_id, client_id, user_oid, redirect_uri, scope, nonce, code_challenge, code_challenge_method, expires_at_secs, consumed_at_secs, issued_at_secs, revocation_seq)`.
- `refresh_tokens`: `(token_hash, family_id, tenant_id, client_id, user_oid, scope, issued_at_secs, expires_at_secs, revoked_at_secs, revocation_seq)`.
- `device_codes`: `(device_code_hash, user_code, tenant_id, client_id, scope, status [pending|approved|denied|consumed], user_oid, expires_at_secs, approved_at_secs, revocation_seq)`; `revocation_seq` is the largest `revocations.id` when the row was issued or approved.
- `revocations`: `(id, tenant_id, subject_kind [oid|appid|uti], subject_id, not_before_secs, reason)`.

---

## 9. Seeding (`azguard.toml`)

Declarative, idempotent seeding via `azuniverse-seed`:

```toml
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"
refresh_token_ttl = "P14D"

[[apps]]
tenant = "contoso-local"
client_id = "4b747966-149a-46f6-9002-10d31530f106"
object_id = "11111111-1111-4111-8111-111111111111"
display_name = "taxonomy-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
access_token_version = 2
app_roles = ["Admin", "Private.All", "Corporate.All", "Localization.All", "Corp.Write", "DevRelOffering.Write"]
scopes = ["access_as_user"]

[[apps]]
tenant = "contoso-local"
client_id = "357ce9aa-b161-4be3-9f01-26c9536a5155"
object_id = "22222222-2222-4222-8222-222222222222"
display_name = "taxonomy-importer"
client_secret = "local-dev-secret-not-for-prod"
managed_identity = true

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
groups = ["44444444-4444-4444-8444-444444444444"]

[[assignments]]
tenant = "contoso-local"
resource = "taxonomy-api"
principal = "taxonomy-importer"
roles = ["Admin"]

[[assignments]]
tenant = "contoso-local"
resource = "taxonomy-api"
principal = "alice@contoso.local"
roles = ["Corporate.All", "Corp.Write"]
scopes = ["access_as_user"]
```

---

## 10. Local safety and explicit non-goals

### Safety rules (non-negotiable)
- **Loopback by default:** binds `127.0.0.1` unless `--bind` says otherwise. With a non-loopback `--bind`, the admin listener stays on `127.0.0.1` unless `--admin-bind same` or `AZGUARD_ADMIN_BIND=same` ([Azuniverse ADR-0018](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0018-give-the-admin-listener-its-own-address.md)). `--test-clock` and `--fault-injection` always refuse a non-loopback listener. Admin changes, including `/admin/tokens/mint`, need `--allow-remote-admin-mint` when the admin listener isn't loopback; with a non-loopback `--bind` and no `--admin-bind` choice, that flag stops the start.
- **Admin token:** every admin route except `/healthz` and `/readyz` needs `Authorization: Bearer <token>` ([Azuniverse ADR-0031](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0031-authenticate-the-admin-api.md)). `serve` reads it from `--admin-token-file`, `AZGUARD_ADMIN_TOKEN_FILE` or `AZGUARD_ADMIN_TOKEN` (both variables, or a blank or invalid value, stop the start), or generates one into `<location>/admin-token` (a private temporary folder with `--in-memory`) and logs the file, never the token. The Entra, OIDC, OAuth 2.0 and Managed Identity endpoints on the data listener don't use it. Registration with an `azuniverse` host sends the host's token from `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN` and announces Azguard's own token; if the host's token can't be read, Azguard warns and runs standalone.
- **Admin changes:** POSTs that change state must send `Content-Type: application/json`.
- **Admin callers:** the admin listener refuses requests from other websites. On loopback it answers loopback names; on any other address it also answers IP addresses, single-label names and private suffixes. `--allow-admin-host` adds names.
- **Host names:** the sign-in and token listener answers local, private and configured names only (`--public-url`, `--tls-host`, `--allow-host`, and the names in a supplied certificate). It checks `Origin` only for `POST /device`, which must come from its own address or `--public-url`, because web apps on other origins sign in through the rest.
- **Synthetic identity boundary:** Azguard never signs with, imports, or proxies real Microsoft Entra ID keys or credentials. Issuer URLs reflect Azguard's own local authority by default (never silently spoofing `login.microsoftonline.com`).
- **Redaction everywhere:** tokens, private keys, client secrets, auth codes, and refresh tokens are never logged, printed in error messages, or written raw into cassettes.
- **No silent downgrade:** unsigned (`alg: none`) or algorithm-confused assertions are rejected; `client_secret` uses constant-time comparison.

### Explicit non-goals (`v0.x`)
- Full Microsoft Graph directory CRUD, user provisioning, SCIM, or license management.
- Full Conditional Access policy authoring/evaluation engine, FIDO2/WebAuthn/MFA hardware flows, or B2B external guest invitations.
- SAML 2.0 / WS-Federation / Azure AD B2C Identity Experience Framework (IEF) custom XML policies.
- Azure Resource Manager (ARM) RBAC inheritance trees or Privileged Identity Management (PIM) activation workflows.
- Impersonating Azure IMDS (`169.254.169.254`, which requires host routing/root privileges).
