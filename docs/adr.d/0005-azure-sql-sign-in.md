# ADR-0005: Azure SQL Database sign-in

- **Status:** Accepted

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
   [ADR-0007](0007-v1-tokens-for-first-party-azure-resources.md) later extended the
   v1.0 rule to the other first-party Azure resources.
3. Honour a registered resource's `access_token_version` in managed identity tokens.
4. Return Entra's v1.0 response from `/oauth2/token` for client credentials: numbers as
   strings, plus `expires_on`, `not_before` and `resource`.
5. Let an app register certificates (`certificates` in the seed or `POST /admin/apps`)
   and sign in with an assertion signed by one, using RS256 or PS256. The issuer and
   subject must both be the client ID, the audience must be this token endpoint, and
   the lifetime is checked with Entra's five-minute allowance. Every grant accepts a
   `client_assertion` under the same rules, because MSAL sends one whenever an app has
   a certificate. An invalid one is refused before the code or token is used up. An app
   that sends no secret and no assertion is treated as before.
6. Serve users, groups, applications and service principals under `/v1.0/{tenant}/`.
   The tenant must match the token. Support exact `eq` filters, and `$select` in the
   order asked for. A filter on an unknown field returns 400, and an unknown field in
   `$select` comes back as null. Graph routes alone accept a token with no scheme.
7. Accept only tokens for Microsoft Graph or for Azguard itself on Graph routes. The
   engine asks for a token for `https://<azguard host>`, so Azguard's own address
   counts. Azguard decides it from its configuration and the port it listens on: the
   configured public URL; a name in `--public-url`, `--tls-host`, `--allow-host` or
   its certificate, on any port; or the name in the request's `Host` header, only
   with Azguard's scheme and the port it listens on. Loopback names count only in the
   last way, because certificates often hold `localhost` and another server may listen
   there. An app registered with one of those addresses gets its client ID as the
   audience, and that counts too.
8. Issue v1.0 tokens for Azure SQL from `/admin/tokens/mint` unless the request sets
   `version`.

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
- Apps that call Graph routes with a token for another service now get 401.
- The `Host` header used to decide part of the audience check on its own, so a caller
  could present a token for `localhost:10020` or `vault.internal` by naming it there.
  [Issue #32](https://github.com/monk-eee/azguard/issues/32) narrowed this: a name in
  `Host` now counts only on the port Azguard listens on. A token for another port on a
  loopback name is refused whatever `Host` says. A private name such as
  `vault.internal` still counts on Azguard's own port, where it can only mean Azguard.
  Behind a published container port that differs from Azguard's, the outside address
  counts only if it is configured, for example with `--public-url`.

## Verification criteria

- [tests/azure_sql.rs](../../crates/azguard/tests/azure_sql.rs) copies the engine's own
  requests. It covers rotation, every grant, unchanged audiences elsewhere, nine
  refused assertions, a forged signature, tenant mismatch, Graph audiences, filters
  and an upgrade from migration 4. Every grant takes a valid certificate, workload
  identity or Azguard-signed assertion, and refuses invalid ones without using up the
  code or token.
- [tests/msal-certificate](../../tests/msal-certificate/run.py) must pass with MSAL.NET,
  MSAL for Python and Azure Identity: sign-in with a code, renewal, on-behalf-of and
  client credentials. It runs in CI.
- [tests/azure-sql](../../tests/azure-sql/README.md) must pass against the real engine
  with no proxy: managed identity, default credential and client secret sign-in,
  `CREATE USER` from the directory and by SID, and permissions. The engine must refuse
  a wrong audience, a wrong issuer, a changed token, an expired token and an unknown
  user. Graph must refuse Key Vault and Azure SQL tokens.

### Results

All 30 checks passed on 2 January 2027.

| Component | Version tested |
| --- | --- |
| Azguard | 0.4.1 plus unreleased changes, built from commit `44d24dd` |
| Azure SQL Database container | 18.0.256.6210, `sha256:a3591ad6a6b0e47e768de141cd211c0bef2bf0b739cec0ff21b777894d6b411a` |
| `SELECT @@VERSION` | Microsoft SQL Azure (RTM) - 12.0.2000.8, built 8 December 2026 |
| Client | Microsoft.Data.SqlClient 8.0.0 with Microsoft.Data.SqlClient.Extensions.Azure 8.0.0 on .NET SDK 10.0.405 |
| Podman | 6.2.1, Linux x64 |

The previous run, on 23 December 2026, also passed all 30 checks with Azguard 0.2.1 plus
commit `3e71a19` and Microsoft.Data.SqlClient 6.1.8. Without the Extensions.Azure
package, SqlClient 8.0.0 answers every `Active Directory` sign-in method with "Cannot find
an authentication provider".

Not tested:

- People signing in interactively. The checks for people use tokens from
  `/admin/tokens/mint`.
- ARM64.
- Docker.
- A live Azure SQL Database.
- Certificate sign-in with MSAL for Java, JavaScript or Go.
- Other drivers, such as JDBC, ODBC and Go.

## Rollout and rollback

The change is additive apart from the consequences above. Older versions of Azguard
refuse a data directory that has migration 5, so keep a copy before upgrading if you
may need to go back. Reverting the commit removes the routes and the seed field.
