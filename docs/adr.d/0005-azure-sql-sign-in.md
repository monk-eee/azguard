# ADR-0005: Azure SQL Database sign-in

- **Status:** Proposed

## Context

Microsoft's Azure SQL Database container runs the real engine and can take its
Entra settings from the environment. A spike pointed it at Azguard and found that it
accepts Azguard identities, but only with a proxy supplying what Azguard lacked:

- **Signing certificates.** The engine reads WS-Federation metadata, not JWKS.
- **Token shape.** It accepts only v1.0 tokens for `https://database.windows.net/`.
  Azguard's managed identity endpoint always issued v2.0 tokens, and a registered
  resource's audience became its app ID.
- **The engine's own sign-in.** Before `CREATE USER ... FROM EXTERNAL PROVIDER` it
  signs in with a certificate. It names the certificate with `x5t`, sends no `kid`,
  and sends `exp` and `nbf` as strings. Azguard accepted only assertions signed by
  its own key.
- **Directory lookups.** It calls Graph with the tenant in the path, exact `eq`
  filters and `$select`, and sends the token with no `Bearer`.

## Decision and scope

1. Serve `/{tenant}/FederationMetadata/2007-06/FederationMetadata.xml` with every live
   signing certificate. For `common`, the entity ID keeps Entra's `{tenantid}`
   placeholder.
2. Treat Azure SQL as a known resource, by app ID `022907d3-0f1b-48f7-badc-1ba6abab6d66`
   or by URL, whether or not it is registered. Every grant and managed identity issues
   v1.0 tokens with the audience `https://database.windows.net/`. **Other resources
   keep their current audience**, because the other `az*` emulators rely on it. A
   sign-in that asks for Azure SQL and another registered API gets that API's token.
3. Honour a registered resource's `access_token_version` in managed identity tokens.
4. Return Entra's v1.0 response from `/oauth2/token` for client credentials: numbers as
   strings, plus `expires_on`, `not_before` and `resource`.
5. Let an app register certificates (`certificates` in the seed or `POST /admin/apps`)
   and sign in with an assertion signed by one, using RS256 or PS256. The issuer and
   subject must both be the client ID, the audience must be this token endpoint, and
   the lifetime is checked with Entra's five-minute allowance. Certificates apply to
   client credentials only.
6. Serve users, groups, applications and service principals under `/v1.0/{tenant}/`.
   The tenant must match the token. Support exact `eq` filters, and `$select` in the
   order asked for. Graph routes alone accept a token with no scheme.

The admin API shows certificate thumbprints. SQLite migration 5 adds the certificates.

**A certificate's validity dates are not checked.** `TestClock` can move time far from
a certificate's real dates, and this is a development emulator.

## Alternatives and consequences

- **Keep a proxy beside Azguard.** Rejected: it would hold a second copy of the token
  rules and need Azguard's mint endpoint.
- **Ask people to register Azure SQL in the seed.** Rejected: its ID and audience are
  the same in every Entra tenant, and a missing entry fails with an unhelpful error.
- **Add an X.509 crate.** Rejected: only the RSA public key is needed, and the existing
  DER reader finds it. Certificates with other key types are refused.

Consequences:

- An app that requested an Azure SQL token from Azguard used to get the app ID as the
  audience, or a v2.0 token. It now gets what Entra sends.
- Managed identity tokens become v1.0 for any resource registered with
  `access_token_version = 1`.
- Clients that read `expires_in` from the v1.0 endpoint must accept a string, as they
  must with Entra.
- `$filter` on groups, applications and service principals used to be ignored. It is
  now applied, and an unsupported one returns 400.
- Azguard names groups `group-<id>`, so `CREATE USER` must use that name.

## Verification criteria

- [tests/azure_sql.rs](../../crates/azguard/tests/azure_sql.rs) copies the engine's own
  requests. It covers rotation, every grant, unchanged audiences elsewhere, eight
  refused assertions, a forged signature, tenant mismatch and an upgrade from
  migration 4.
- The real engine must pass with no proxy: managed identity, default credential and
  client secret sign-in, `CREATE USER` from the directory and by SID, and permissions.
  It must refuse a wrong audience, a wrong issuer, a tampered token, an expired token
  and an unknown user. Results are recorded in the pull request.

Not verified: people signing in interactively, ARM64, and a comparison with a live
Azure SQL Database.

## Rollout and rollback

The change is additive apart from the consequences above. Older versions of Azguard
refuse a data directory that has migration 5, so keep a copy before upgrading if you
may need to go back. Reverting the commit removes the routes and the seed field.
