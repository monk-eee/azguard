# ADR-0001: Two-crate workspace, pure-Rust RSA-2048 + `ring` RS256, and `v0.1.0` Entra contract

- **Status:** Accepted

## Context

Services protected by MISE 2.x (`Microsoft.Identity.ServiceEssentials`),
`Microsoft.Identity.Web`, MSAL, and strict Rust Entra validators (such as
`Docs.TaxonomyService` and `Docs.rTaxonomyService`) require:

- **RS256** RSA signing keys and JWKS (`kty: "RSA"`, `alg: "RS256"`, `use: "sig"`,
  `kid`, `x5t`, `n`, `e`, and `{tenantid}` key `issuer` templates),
- Entra v2.0 & v1.0 OpenID discovery (`/{tenant}/v2.0/.well-known/openid-configuration`,
  `/{tenant}/discovery/v2.0/keys`, `/common/discovery/instance`),
- Entra-specific claims including mandatory `oid` (`AllowTokensWithoutOid: false`
  by default in MISE 2.7.0), `tid`, `idtyp` (`"app"` or `"user"`), `azp`/`appid`,
  `roles`, `scp`, `upn`, `name`, `ver`, `uti`, and `rh`,
- App Service Managed Identity (`IDENTITY_ENDPOINT` + `IDENTITY_HEADER`) and
  OAuth 2.0 `client_credentials` (client secret and `private_key_jwt`).

`azuniverse-identity` intentionally stays a small reusable validator/challenge
library with an ES256 local issuer because `ring` does not provide RSA key
generation. Meanwhile, the pure-Rust `rsa 0.9` crate carries an open timing
advisory (`RUSTSEC-2023-0071`) that fails `cargo deny check`, and `aws-lc-rs` /
`openssl` introduce native C/CMake/NASM build requirements across Windows, macOS,
and Linux.

## Decision and scope

1. **Two-crate workspace (`azguard-oidc` + `azguard`):**
   - `azguard-oidc` owns transport-independent Entra protocol models, RSA-2048
     key generation, PKCS#8 DER encoding, `ring`-backed RS256 signing and
     verification, discovery/JWKS builders, OAuth 2.0 request validation, and
     `AADSTS*` error serialization. It has no `axum` or `tokio` dependency.
   - `azguard` owns the `arty`-backed HTTP/HTTPS server (`azuniverse-runtime`),
     SQLite WAL store (`azuniverse-store`), injectable `Clock` (`azuniverse-clock`),
     local CA/TLS (`azuniverse-tls`), fault injection (`azuniverse-faults`),
     TOML seeding (`azuniverse-seed`), admin endpoints (`/admin/keys/rotate`,
     `/admin/tokens/mint`), and CLI on the `10050`/`10051` port block.
2. **RSA-2048 keygen + `ring::signature::RsaKeyPair` for RS256:**
   - Generate 2048-bit RSA keys in pure zero-`unsafe` Rust (`num-bigint` +
     `ring::rand::SystemRandom`, 40-round Miller-Rabin primality test), encode
     as standard PKCS#8 DER, and immediately load into `ring::signature::RsaKeyPair::from_pkcs8`
     so all mathematical invariants are validated and all RS256 signing and
     verification execute in `ring`'s constant-time assembly path.
3. **Zero `cargo deny` advisories and `#![forbid(unsafe_code)]`:**
   - All workspace crates enforce `#![forbid(unsafe_code)]`,
     `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, and pass
     `cargo deny --all-features --locked check` with zero ignored advisories.

4. **A panic ends only its own request, on both listeners:**
   - Azguard uses azuniverse's `PanicGuard`
     ([azuniverse ADR-0019](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0019-survive-panics-in-single-requests.md)).
     The client gets a 500, or its connection closes. The log names the panic once, as
     an error, and `/status` turns degraded.
   - This holds as long as each change is one transaction, codes and refresh tokens are
     used up last, and no lock stays poisoned.
     [`single_use.rs`](../../crates/azguard/tests/single_use.rs) and
     [`survive_panics.rs`](../../crates/azguard/tests/survive_panics.rs) check it. A panic in
     an accept loop still stops the process.

5. **Old signing keys are deleted a day after their last token has expired:**
   - A token is signed only with a key from `signing_key_until(exp)`, which saves the
     expiry first. It is rounded up to the next hour, so most tokens need no write. The key
     that signs is never deleted.
   - The time goes into the unused column `retired_at_ms`, so there is no new schema and
     an earlier version still opens the database.
   - Earlier versions don't save the expiry. To keep the record true when someone goes back
     and forward again, our key is stored as `verify_only` even while it signs. An earlier
     version then makes a key of its own and only checks tokens with ours. Its keys have no
     record and are never deleted automatically.
   - Rejected: a fixed time after the rotation, because `/admin/tokens/mint` accepts any
     lifetime.

## Alternatives and consequences

- **Using `rsa 0.9`:** rejected due to `RUSTSEC-2023-0071` failing `cargo deny`
  and non-constant-time RSA operations.
- **Using `aws-lc-rs` or `openssl`:** rejected to preserve zero-native-toolchain
  cross-platform builds on Linux, macOS, and Windows.
- **Expanding `azuniverse-identity` directly:** rejected because Entra tenant
  modeling, multi-key rotation, persona login, OBO, and CAE are Azure-service
  semantics that violate Azuniverse's service-independent platform rule.

Consequences:
- First-time RSA-2048 key generation takes ~50–250 ms in debug builds and
  persists the PKCS#8 key in SQLite WAL (or rotates on demand via
  `POST /admin/keys/rotate`). Tests use fast deterministic fixtures or one
  generated key per server instance.

## Verification criteria

- `cargo fmt --all -- --check`, `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`,
  `cargo test --locked --workspace --all-features`, and `cargo deny --all-features --locked check`
  pass cleanly.
- Pure-Rust RSA-2048 keygen produces PKCS#8 keys accepted by `ring::signature::RsaKeyPair::from_pkcs8`,
  exports valid JWKs (`kty: "RSA"`, `alg: "RS256"`, `use: "sig"`, 256-byte `n`),
  and signs JWTs verified by both `ring` and `azuniverse_identity::Validator` (`ValidationMode::Jwks`).
- Real-socket integration tests on `127.0.0.1:0` verify:
  - Discovery -> JWKS -> `client_credentials` -> RS256 verification and exact
    `TestClock` expiry boundary.
  - Zero-downtime live key rotation (`POST /admin/keys/rotate`) keeping prior
    verification keys in JWKS while signing new tokens with the new `kid`.
  - App Service Managed Identity (`GET /metadata/identity/oauth2/token`)
    enforcement (`401`/`403`/`400`/`200`).
  - Loopback-only `POST /admin/tokens/mint` producing MISE-compatible app & user tokens.
  - Authentic `AADSTS*` error codes on invalid credentials and bad grants.
  - Redaction: no `Debug` or `Display` output leaks private keys, secrets, or tokens.

## Rollout and rollback

Initial `v0.1.0` repository bootstrap. Reversible by retiring the crate before
any crates.io release; SQLite signing keys are standard PKCS#8 DER and can be
rotated or reset via `azguard reset --yes`.
