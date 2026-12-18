# ADR-0003: On-Behalf-Of (`jwt-bearer`), group overage, opt-in Graph shim, and CAE revocation

- **Status:** Accepted

## Context

Enterprise APIs and multi-tier Azure services require three additional Entra ID
behaviors beyond `v0.1.0` S2S and `v0.2.0` interactive flows:

1. **On-Behalf-Of (OBO):** A middle-tier API receives a user Bearer token and
   exchanges it via `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
   (`requested_token_use=on_behalf_of`) for a downstream API token preserving
   user identity (`oid`/`upn`/`name`) while setting `azp`/`appid` to the
   middle-tier application.
2. **Group overage and minimal Graph resolution:** Entra omits the `groups`
   array from JWTs when membership exceeds a threshold (200 by default) and
   emits `_claim_names: {"groups": "src1"}` plus
   `_claim_sources: {"src1": {"endpoint": "..."}}`. Apps resolving group
   overage or user profile need an opt-in local Graph shim (`/v1.0/me` and
   `/v1.0/users/{id}/memberOf`).
3. **Continuous Access Evaluation (CAE) & revocation:** Tests need a
   deterministic way to revoke active tokens by `oid`, `appid`, or `uti` and
   observe `AADSTS50076` / `WWW-Authenticate: Bearer error="insufficient_claims"`
   challenges before normal `exp` expiry.

## Decision and scope

1. **Protocol primitives in `azguard-oidc`:**
   - Extend `EntraClaims` with optional `_claim_names`, `_claim_sources`, and
     `xms_cc` (`["CP1"]`) plus `apply_group_overage`.
   - Add `OBO_GRANT_TYPE`, `cae_www_authenticate_header`, and Entra `AADSTS*`
     constructors for `AADSTS50013` (invalid OBO assertion), `AADSTS50076`
     (CAE step-up / revocation), and `AADSTS65001` (consent required).
2. **SQLite schema migration v3 (`azguard::store` & `azguard::store_enterprise`):**
   - Add `group_overage_threshold` (`DEFAULT 200`) to `tenants` (configurable
     per tenant in `azguard.toml`).
   - Add `revocations` table (`tenant_id`, `subject_kind` in `oid|appid|uti`,
     `subject_id`, `not_before_secs`, `reason`).
3. **OBO, opt-in Graph shim, and CAE admin controls:**
   - `POST /{tenant}/oauth2/v2.0/token` handles `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`
     with `requested_token_use=on_behalf_of`: verifies confidential client
     credentials, verifies the incoming user RS256 assertion against Azguard's
     JWKS, `TestClock` lifetime, middle-tier audience, and revocations, then
     issues a downstream RS256 token with user claims and downstream roles/scopes.
   - `--graph-shim` (opt-in, off by default) mounts `GET /v1.0/me`,
     `GET /v1.0/users/{id}/memberOf`, and `GET /v1.0/users/{id}/transitiveMemberOf`,
     validating Bearer RS256 signatures, `TestClock` expiry, and revocations
     (returning `401` with CAE `WWW-Authenticate` challenge when revoked).
   - `POST /admin/tokens/revoke` and `GET /admin/tokens/revocations` on the
     admin port (`10051`) manage revocations enforced across OBO, refresh
     tokens, and `--graph-shim`.

## Alternatives and consequences

- **Enabling the Graph shim unconditionally:** rejected to preserve Azguard's
  minimal opt-in surface; services that only need OIDC/OAuth2 should not expose
  synthetic Graph routes unless `--graph-shim` is passed.
- **Emulating full Microsoft Graph CRUD/directory APIs:** out of scope per
  `docs/specs/azguard.md` §10.

## Verification criteria

- Unit tests in `azguard-oidc` verify `apply_group_overage` below/at/above
  threshold and CAE `WWW-Authenticate` challenge formatting.
- Real-socket integration tests (`crates/azguard/tests/enterprise_flows.rs`) verify:
  - Full OBO chain (SPA -> Middle-Tier -> Downstream API) preserving user `oid`/`upn`
    with middle-tier `azp` and downstream `aud`/`roles`, plus rejections for bad
    secret (`AADSTS7000215`), wrong assertion audience (`AADSTS50013`), and
    expired assertions.
  - Group overage (`_claim_names`/`_claim_sources`) and `--graph-shim`
    `/v1.0/me` and `/v1.0/users/{oid}/memberOf` returning Graph-shaped JSON.
  - Instant CAE revocation via `POST /admin/tokens/revoke` blocking OBO,
    refresh tokens, and `/v1.0/me` (`401` + `error="insufficient_claims"`), while
    tokens issued after `not_before_secs` succeed.

## Rollout and rollback

Additive SQLite migration v3 (`GUARD_SCHEMA.supported() == 3`) and opt-in
`--graph-shim` flag; all `v0.1.0` and `v0.2.0` contracts remain backward-compatible.
