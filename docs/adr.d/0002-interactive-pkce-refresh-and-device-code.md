# ADR-0002: Interactive persona login (Auth Code + PKCE), ID tokens, rotating refresh tokens, and Device Code flow

- **Status:** Accepted

## Context

`v0.1.0` covered service-to-service (`client_credentials`), Managed Identity, and
loopback admin token minting. Interactive web apps, SPAs, BFFs, and developer
CLIs also rely on Entra ID v2.0 interactive and delegated grants:

- Authorization Code + PKCE (`S256`) via `/{tenant}/oauth2/v2.0/authorize`,
- OIDC `id_token` issuance (`nonce`, `at_hash`, `preferred_username`, `oid`, `tid`),
- Rotating `refresh_token` grants (`offline_access`) driven by `TestClock` with
  replay protection,
- Device Code flow (`/{tenant}/oauth2/v2.0/devicecode`, `urn:ietf:params:oauth:grant-type:device_code`)
  for headless CLIs,
- End-session logout (`/{tenant}/oauth2/v2.0/logout`).

## Decision and scope

1. **Protocol primitives in `azguard-oidc`:**
   - RFC 7636 PKCE `S256` verifier validation (`verify_pkce_s256`, constant-time
     digest comparison, 43–128 unreserved-char check).
   - OIDC Core §3.3.2.11 RS256 `at_hash` computation and `IdTokenClaims` +
     `mint_rs256_id_token`.
   - SHA-256 hex hashing (`sha256_hex`) so raw authorization codes, refresh
     tokens, and device codes are never stored in plaintext in SQLite.
   - Entra `AADSTS*` error payloads for `authorization_pending` (`AADSTS70016`),
     `expired_token` (`AADSTS70019`), `access_denied` (`AADSTS65004`), and
     `invalid_grant` (`AADSTS70000`).
2. **SQLite schema migration v2 (`azguard::store`):**
   - Add `redirect_uris_json` on `applications` (seeded via `azguard.toml`).
   - Add `auth_codes`, `refresh_tokens` (with `family_id` for replay detection),
     and `device_codes` tables.
   - Authorization codes are strictly single-use (`consumed_at_secs`).
   - Replaying an already-rotated refresh token atomically revokes every token
     in the same `family_id` and fails closed with `invalid_grant`.
   - A family's rows, used ones included, are deleted one day after its last
     token has expired. Deleting a used token sooner would hide its replay while
     a successor still works. The day allows for clock corrections. Authorization
     and device codes are deleted one day after they have expired. The clean-up
     runs with a new code or sign-in, at most once an hour.
3. **Zero-dependency embedded persona UI (`azguard::login_ui`):**
   - `GET /{tenant}/oauth2/v2.0/authorize` renders an HTML-escaped local "Pick a
     Persona" form listing seeded tenant users; `POST` mints an auth code and
     redirects `302 Found` to the validated `redirect_uri`.
   - For headless automated tests (Playwright/CI), `prompt=none&login_hint=<upn|oid>`
     immediately issues an authorization code and redirects without clicks.
   - `GET/POST /device` supports browser device-code approval, and
     `POST /admin/device/approve` / `POST /admin/device/deny` on the loopback
     admin port (`10051`) allow deterministic CLI testing.
   - `GET /{tenant}/oauth2/v2.0/logout` validates `post_logout_redirect_uri`
     against registered app redirect URIs (or loopback) before redirecting.

## Alternatives and consequences

- **Embedding a SPA/Node frontend for `/authorize`:** rejected to keep the
  single native Rust binary self-contained with zero runtime JS build tooling.
- **Allowing arbitrary `redirect_uri` open redirects:** rejected; redirect URIs
  must match an app's configured `redirect_uris` (or a loopback `http://127.0.0.1`
  / `http://localhost` URI when the app declares no `redirect_uris`).

## Verification criteria

- Unit tests in `azguard-oidc` verify PKCE `S256` acceptance/rejection, `at_hash`,
  and RS256 ID token claims (`nonce`, `at_hash`, `oid`, `tid`).
- Real-socket integration tests (`crates/azguard/tests/interactive_flows.rs`) verify:
  - HTML persona picker rendering + `POST /authorize` + headless `prompt=none&login_hint=...`
    code issuance + `grant_type=authorization_code` with valid/wrong PKCE verifier,
    single-use code replay rejection, and RS256 `access_token` + `id_token` + `refresh_token`.
  - `grant_type=refresh_token` rotation, `TestClock` expiry boundary, and replay of
    a rotated refresh token revoking the entire token family.
  - Device Code flow: `POST /devicecode` -> `authorization_pending` (`AADSTS70016`) ->
    `POST /admin/device/approve` -> `200 OK` RS256 token, plus denial (`AADSTS65004`)
    and `TestClock` expiry (`AADSTS70019`).
  - Logout redirect validation and local signed-out response.

## Rollout and rollback

Additive SQLite migration v2 (`GUARD_SCHEMA.supported() == 2`) and additive
routes; all existing `v0.1.0` endpoints and seed files remain backward-compatible.
