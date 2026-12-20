# ADR-0004: Full Entra protocol (UserInfo, IMDS, Workload Identity), expanded Graph shim, Admin Directory, and CLI

- **Status:** Accepted

> **Live verification evidence (2026-12-20):** Verified in `monk-eee/azguard#19` (14/14 CI checks green across Linux/macOS/Windows + 5-SDK `DefaultAzureCredential` matrix) and live 3-binary integration against `azuniverse` Workbench UI + `azguard --graph-shim`: auto-registration via `AZUNIVERSE_ADMIN_URL`, `GET /admin/directory` (zero `client_secret` exposure), live user creation, `POST /admin/tokens/mint` + `/admin/tokens/verify`, `GET /{tid}/oidc/userinfo`, `GET /v1.0/users`, IMDS `Metadata: true` (`api-version=2018-02-01`), and `POST /admin/keys/rotate` + `DELETE /admin/keys/{kid}` invalidating retired-key tokens.

## Context

Azguard `v0.1.0`–`v0.3.0` established OIDC discovery/JWKS, `client_credentials`
(secret and `private_key_jwt`), App Service Managed Identity, interactive PKCE
Auth Code + rotating refresh tokens + Device Code, On-Behalf-Of (`jwt-bearer`),
group overage, a minimal `--graph-shim` (`/v1.0/me`, `/memberOf`), and CAE
revocation.

To fulfill the remaining Microsoft Entra ID emulator contract in
[docs/specs/azguard.md](../specs/azguard.md) and power a rich Entra ID Workbench
UI in Azuniverse without adding external crate dependencies, five capabilities
were still needed:

1. **OIDC UserInfo** (`GET`/`POST /{tenant}/oidc/userinfo` and `/oidc/userinfo`)
   advertised via tenant-scoped `userinfo_endpoint` in OpenID discovery.
2. **Azure VM / AKS / Container Apps IMDS Managed Identity** (`Metadata: true`,
   `api-version=2018-02-01` or `2019-08-01`, `client_id` / `object_id` /
   `mi_res_id`) alongside existing App Service Managed Identity.
3. **AKS Workload Identity Federation** (`AZURE_FEDERATED_TOKEN_FILE` /
   `WorkloadIdentityCredential`) accepting RS256 OIDC assertions for
   `api://AzureADTokenExchange` bound to configured `federated_subjects` and
   optional `federated_issuers`.
4. **Expanded opt-in `--graph-shim`** (`/v1.0/users`, `/v1.0/users/{id}`,
   `POST /v1.0/users/{id}/checkMemberGroups`, `/v1.0/groups`,
   `/v1.0/groups/{id}`, `/v1.0/groups/{id}/members`, `/v1.0/applications`,
   `/v1.0/servicePrincipals`, `/v1.0/organization`).
5. **Admin Directory CRUD, key lifecycle, live JWT verifier, pending device
   codes, and operational CLI subcommands** (`azguard token mint`,
   `azguard token federated`, `azguard keys rotate`, `azguard ca export`).

## Decision and scope

1. **Entra protocol & Azure credential flows (`azguard-oidc`, `http.rs`, `http_identity.rs`):**
   - Advertise `"userinfo_endpoint": "{base}/{tenant}/oidc/userinfo"` in
     `OpenIdConfiguration` and serve `GET`/`POST /{tenant}/oidc/userinfo` and
     `/oidc/userinfo`. UserInfo authenticates Bearer RS256 tokens against live
     JWKS, `TestClock` `exp`/`nbf`, and CAE revocations (`401` +
     `WWW-Authenticate` `insufficient_claims` challenge when revoked), enriching
     response fields from `store.find_user` when present and falling back to
     token claims for minted tokens.
   - Extend `GET /metadata/identity/oauth2/token`: when `X-IDENTITY-HEADER` is
     present, App Service MI semantics (`api-version=2019-08-01` + constant-time
     secret validation) remain 100% unchanged; when `X-IDENTITY-HEADER` is
     absent and `Metadata: true` is present, IMDS mode accepts
     `api-version=2018-02-01` or `2019-08-01`, resolves `client_id` /
     `object_id` / `mi_res_id`, and returns `access_token`, `expires_on`,
     `expires_in`, `not_before`, `resource`, `token_type: "Bearer"`, and
     `client_id`.
   - Add additive SQLite schema migration v4 (`GUARD_SCHEMA.supported() == 4`)
     adding `federated_subjects_json` and `federated_issuers_json` (`DEFAULT '[]'`)
     to `applications` so existing v1–v3 databases upgrade automatically.
   - Extend `verify_client_assertion` using `verify_rs256_raw` to accept
     Workload Identity federated assertions signed by Azguard's live JWKS when
     `aud` matches `api://AzureADTokenExchange` (or the token endpoint), `sub`
     matches `caller.federated_subjects`, and (when non-empty) `iss` matches
     `caller.federated_issuers`, while preserving existing `private_key_jwt`.
2. **Expanded `--graph-shim` (`graph_shim.rs`):**
   - Reuse the shared Bearer RS256 + `TestClock` + CAE verifier across every
     Graph route (`/v1.0/me`, `/v1.0/users`, `/v1.0/users/{id}`,
     `/v1.0/users/{id}/memberOf`, `/v1.0/users/{id}/transitiveMemberOf`,
     `POST /v1.0/users/{id}/checkMemberGroups`, `/v1.0/groups`,
     `/v1.0/groups/{id}`, `/v1.0/groups/{id}/members`, `/v1.0/applications`,
     `/v1.0/servicePrincipals`, `/v1.0/organization`).
   - Application and service principal Graph responses expose only non-secret
     metadata (`id`, `appId`, `displayName`, `identifierUris`, `appRoles`) and
     never include `client_secret`.
3. **Admin Directory, Key Lifecycle, Token Verify & Pending Device Codes (`admin_ext.rs`, `admin_directory.rs`, `store_directory.rs`):**
   - Mount on port `10051`:
     - `GET /admin/directory` (alias `GET /admin/personas`) returning tenants,
       redacted apps, users, assignments, key summaries, revocations, and
       pending unexpired device codes.
     - Full persisted CRUD: `GET`/`POST /admin/tenants`, `GET`/`POST /admin/apps`,
       `DELETE /admin/apps/{client_id}`, `GET`/`POST /admin/users`,
       `DELETE /admin/users/{oid}`, `GET`/`POST`/`DELETE /admin/assignments`,
       and `GET /admin/device/pending`.
     - `GET /admin/keys` and `DELETE /admin/keys/{kid}` (`409 Conflict` when
       targeting the active signing key; `404 Not Found` when unknown; `200 OK`
       when deleting a `verify_only` key).
     - `POST /admin/tokens/verify` returning `200 OK` structured diagnostics
       (`valid`, `signature_valid`, `clock_valid`, `revoked`, `reason`, `kid`,
       `header`, `claims`) without returning `500` on malformed JWTs.
     - Backwards-compatible request aliases: `aud`/`tid`/`sub` on
       `POST /admin/tokens/mint`, and `{ oid }` / `{ sub }` (defaulting
       `subject_kind = Oid`) on `POST /admin/tokens/revoke`.
4. **Operational CLI subcommands (`cli.rs`, `cli_ops.rs`):**
   - Add `azguard token mint`, `azguard token federated`, `azguard keys rotate`,
     and `azguard ca export --format pem --output <PATH>` using only existing
     workspace dependencies.

## Security boundaries

- **No secret leakage on admin or Graph reads:** `AdminAppView` structurally
  omits `client_secret` and exposes only `has_client_secret: bool`. Graph
  `/v1.0/applications` and `/v1.0/servicePrincipals` never serialize
  `client_secret`. `GET /admin/device/pending` never exposes `device_code_hash`.
- **Active signing key protection:** `DELETE /admin/keys/{kid}` refuses to
  delete an `active` signing key (`409 Conflict`), requiring rotation first so
  the authority never loses its active signer.
- **Loopback-only admin mutations:** directory CRUD, key deletion, and token
  minting remain gated on loopback binds (or explicit `--allow-remote-admin-mint`).
- **Strict Bearer + `TestClock` + CAE verification:** every UserInfo and Graph
  shim request verifies RS256 against live JWKS, enforces `TestClock` `exp`/`nbf`,
  and returns `401` + `WWW-Authenticate` CAE challenges when revoked.
- **Public-only CA export without clobbering:** `azguard ca export` rejects any
  file containing `PRIVATE KEY` markers, exports only X.509 `CERTIFICATE` PEM
  blocks, and atomically refuses to overwrite an existing output file
  (`create_new(true)`).

## Alternatives and consequences

- **Accepting unsigned or HS256 assertions for Workload Identity:** rejected;
  requiring RS256 verification against Azguard's live JWKS prevents algorithm
  confusion and mirrors real Entra token-exchange cryptography.
- **Allowing `GET /admin/directory` to return `client_secret` for UI convenience:**
  rejected; returning secrets on read endpoints violates Azguard's redaction
  boundary and risks leaking credentials into browser logs or screenshots.
- **Replacing App Service MI with IMDS:** rejected; discriminating on
  `X-IDENTITY-HEADER` vs `Metadata: true` preserves 100% of existing App Service
  MI behavior and tests while adding IMDS support on the same route.
- **Adding an external HTTP client crate for CLI subcommands:** rejected; a
  bounded `std::net::TcpStream` client targeting loopback admin endpoints keeps
  `Cargo.lock` unchanged and avoids dependency bloat.

## Verification criteria

- Unit tests in `azguard-oidc` verify tenant-scoped `userinfo_endpoint` in v1/v2
  discovery documents.
- Real-socket integration tests (`crates/azguard/tests/expanded_entra.rs` and
  `crates/azguard/tests/admin_directory.rs`) verify:
  - OIDC UserInfo `200` (user-enriched and minted-token fallback), `401` on
    `TestClock` expiry, and `401` + `WWW-Authenticate: ... insufficient_claims`
    after CAE revocation.
  - IMDS Managed Identity (`Metadata: true`, `api-version=2018-02-01` and
    `2019-08-01`, `client_id` / `object_id` / `mi_res_id`, `expires_on`,
    `expires_in`, `not_before`) alongside unchanged App Service MI tests.
  - Workload Identity Federation exchanging a federated RS256 assertion
    (`aud = api://AzureADTokenExchange`, matching `sub` and `iss`) for a
    downstream RS256 access token, plus `401` rejection for mismatched subject
    or issuer.
  - Expanded `--graph-shim` routes (`/v1.0/users` with `$top`/`$search`/`$filter`,
    `/v1.0/users/{id}`, `POST /v1.0/users/{id}/checkMemberGroups`, `/v1.0/groups`,
    `/v1.0/groups/{id}`, `/v1.0/groups/{id}/members`, `/v1.0/applications`,
    `/v1.0/servicePrincipals`, `/v1.0/organization`) verifying `client_secret`
    never appears and CAE revocation returns `401`.
  - Admin Directory CRUD, `/admin/directory` & `/admin/personas` redaction of
    `client_secret`, `GET`/`DELETE /admin/keys/{kid}` (`409` active, `200`
    retired, old token rejected after retirement), `POST /admin/tokens/verify`
    (valid, tampered, malformed, expired via `TestClock`, CAE revoked),
    `GET /admin/device/pending`, and `aud`/`tid`/`sub`/`oid` mint/revoke aliases.
- Real-binary CLI tests (`crates/azguard/tests/cli_smoke.rs`) verify `--help`
  and end-to-end execution of `azguard token mint`, `azguard token federated`,
  `azguard keys rotate`, and `azguard ca export` (including overwrite refusal).

## Rollout and rollback

Additive SQLite migration v4 (`GUARD_SCHEMA.supported() == 4`), additive HTTP
and admin routes, and additive CLI subcommands. All `v0.1.0`–`v0.3.0` contracts
and seeded databases remain backward-compatible.
