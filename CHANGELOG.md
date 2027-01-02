# Changelog

All notable changes to Azguard are documented in this file.

## [Unreleased]

## [0.5.0] - 2027-01-02

**Upgrading from 0.4.1:** if a published container port or proxy puts Azguard behind a port
other than the one it listens on, and clients call the `--graph-shim` routes with a token for
Azguard's own address, start Azguard with `--public-url` set to the outside address. Graph
routes no longer take that address from the `Host` header alone (#32).

### Added

- A release preview's container image test also checks that the image runs as
  `65532:65532`, that Docker reports it healthy, that OpenID discovery answers with the
  issuer for the address used, and that a host name Azguard doesn't know gets `403` on
  both ports.
- `azguard.exe` has Windows version details. Its product name, version, description and
  copyright now show in Windows and in code-signing checks; see [Releasing](CONTRIBUTING.md#releasing).

### Changed

- The Azure SQL lab's client uses Microsoft.Data.SqlClient 8.0.0, up from 6.1.8, and
  adds `Microsoft.Data.SqlClient.Extensions.Azure` 8.0.0. Since SqlClient 7.0, the
  `Active Directory Managed Identity`, `Active Directory Default` and
  `Active Directory Service Principal` sign-in methods the lab uses are in that package
  (#43). It also pins `Microsoft.Bcl.Cryptography` 10.0.16, because SqlClient 8.0.0 brings
  in 10.0.15, which has GHSA-jhxf-6qff-p2jg. All 30 lab checks pass against the real
  engine ([ADR-0005](docs/adr.d/0005-azure-sql-sign-in.md#results)).
- The minimum supported Rust version and the pinned toolchain are now 1.101.0, and the
  container image is built with it.
- For crate users: `AuthCodeOutcome` and `DevicePollOutcome` have a new `Revoked`
  variant, and `GuardStore::revocation_not_before` takes an `Issued` (issue time and
  revocation number, from `Issued::of_token(iat, rh)`) instead of `iat`.
- For crate users: `HttpState` has a new `own_address` field, built with
  `http_guard::OwnAddress::new(tls, port)`.

### Fixed

- **Revoking a person or app stops everything from the same second that came before it
  (#36).** An access token, sign-in code or approved device code issued earlier in the
  second of the revocation kept working until it expired: on `/v1.0/me`,
  `/oidc/userinfo`, `/admin/tokens/verify`, as an on-behalf-of assertion, and at the token
  endpoint. Each now carries the number of the newest revocation when it was issued, in
  the access token's `rh` claim (`0.AZGUARD.<number>`) or in the store (migration 6), and
  a revocation stops what carries a smaller number
  ([ADR-0008](docs/adr.d/0008-order-revocations-within-a-second.md)). Signing in again in
  the same second still works, so tests under a frozen `--test-clock` can revoke and sign
  in again. A revoked code is used up and answers `interaction_required`
  (`AADSTS50076`). A token without a number, such as one from an older Azguard, counts as
  issued before every revocation from its second.
- `--graph-shim` routes decide Azguard's own address from its configuration and the port it
  listens on, not from the `Host` header alone. A token for `http://localhost:10020` is now
  refused on an Azguard listening on another port, whatever `Host` says. Names in
  `--public-url`, `--tls-host`, `--allow-host` and the certificate count on any port, and a
  container or Compose service name counts on the port Azguard listens on. Behind a published
  port that differs from Azguard's, pass `--public-url` with the outside address
  ([#32](https://github.com/monk-eee/azguard/issues/32)).

## [0.4.1] - 2027-01-02

**Upgrading from 0.4.0:** replace the binary or image; flags, ports, data and the admin token
are unchanged. Tokens for first-party Azure resources (Storage, Key Vault, Service Bus, Cache
for Redis, Resource Manager, Microsoft Graph) are now v1.0 tokens with the `<base>/<tenant>/`
issuer, as Entra issues them, so an emulator that trusts only the `/v2.0` issuer must also
trust `<base>/<tenant>/`. Every Azuniverse family product's documented setup already trusts
both.

### Added

- `serve` prints where it listens and where the admin token is on standard output, once it is
  ready: `azguard entra: <url>`, `azguard admin: <url>`, then `azguard admin token file: <path>`
  or `azguard admin token variable: <name>`, as Azcipher does. Scripts can read the ports
  `--port 0` and `--admin-port 0` chose from there; the JSON or text log on standard error is
  unchanged.
- CI replays the README's `<!-- replay -->` blocks (`azguard --version`, `azguard --help`,
  and an in-memory `serve` probed on `/readyz`, `/healthz` and OpenID discovery) against the
  build on every system the Rust checks run on, with Azuniverse's shared `replay-docs.py` and
  a new [replay.toml](replay.toml); see
  [CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands) (Azuniverse ADR-0032).

### Fixed

- Tokens for first-party Azure resources are v1.0 from every endpoint, as Entra issues
  them: Azure Storage, Key Vault, Service Bus, Cache for Redis, Resource Manager and
  Microsoft Graph join Azure SQL Database, by address or app ID, registered or not
  ([ADR-0007](docs/adr.d/0007-v1-tokens-for-first-party-azure-resources.md)). Entra
  picks the version from the resource, not the endpoint. Azguard 0.4.0 issued v2.0
  tokens for them from the v2.0 token endpoint, Managed Identity, delegated grants and
  on-behalf-of. The tokens now have `ver` `1.0`, the `<base>/<tenant>/` issuer, and
  `aud` exactly as requested, so `https://redis.azure.com//.default` and Managed
  Identity's `resource=https://redis.azure.com/` keep the trailing slash that 0.4.0
  dropped. Every v1.0 token names its client in `appid` and its user in `upn`, without
  `azp`, `azpacr` or `preferred_username`. A registered app with
  `access_token_version = 1` gets the URI it was asked for as `aud`, rather than its
  client ID, and delegated grants now honour `access_token_version` too. Apps
  registered with `access_token_version = 2` (the default) keep getting v2.0 tokens.
  **Resource emulators that trust only the `/v2.0` issuer must also trust
  `<base>/<tenant>/`**, as the README's interoperability commands show.
- `azguard --help` starts with Azguard's own description instead of the description of
  Azuniverse's shared runtime flags ("Flags shared by every product…"); `azguard -h` was
  already right. The README's replayed `azguard --help` block now checks that description.

## [0.4.0] - 2026-12-31

**Upgrading from 0.3.2:** this release is built on Azuniverse 0.4.0 and protects the admin API.
Anything that calls port `10051` (`/status`, `/metrics`, `/clock/*`, `/faults` or `/admin/*`),
including `azguard status`, `token mint` and `keys rotate`, must now use the admin token;
`/healthz`, `/readyz` and every Entra, OIDC, OAuth 2.0 and Managed Identity endpoint on `10050`
are unchanged. With a non-loopback `--bind`, add `--admin-bind same` to reach the admin API from
elsewhere. New and off by default: with `--graph-shim`, Azguard serves the shared directory
that Azcipher 0.3.0 uses to grant Key Vault access to groups.

### Added

- With `--graph-shim`, Azguard serves the shared directory contract other products use to
  resolve callers: `GET /v1.0/directoryObjects/{id}`, and `checkMemberGroups` (at most 20
  group IDs) and `getMemberGroups` on `/v1.0/directoryObjects/{id}` and `/v1.0/users/{id}`
  ([ADR-0006](docs/adr.d/0006-serve-the-shared-directory-contract.md)).

### Changed

- **Breaking — anyone who calls the admin API (port `10051`) must send a token.** Every
  admin route, including `/status`, `/metrics`, `/clock/*`, `/faults` and `/admin/*`,
  answers `401` without `Authorization: Bearer <admin token>`
  ([Azuniverse ADR-0031](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0031-authenticate-the-admin-api.md)).
  `/healthz` and `/readyz` stay open, and the Entra, OIDC, OAuth 2.0 and Managed Identity
  endpoints on port `10050` are unchanged. `serve` reads the token from
  `--admin-token-file`, `AZGUARD_ADMIN_TOKEN_FILE` or `AZGUARD_ADMIN_TOKEN`, or generates
  one into `<location>/admin-token` (a private temporary folder with `--in-memory`), and
  logs where it is, never the token. Setting both variables, or a blank or invalid value,
  stops the start. `azguard status`, `token mint`, `token federated` and `keys rotate` find
  the token the same way, so pass them the same `--location`, flag or variable.
- **Breaking — with a non-loopback `--bind`, the admin API now stays on `127.0.0.1`.**
  Callers on other machines or in other containers must add `--admin-bind same` or set
  `AZGUARD_ADMIN_BIND=same`
  ([Azuniverse ADR-0018](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0018-give-the-admin-listener-its-own-address.md)).
  `--allow-remote-admin-mint` with a non-loopback `--bind` now stops the start until you
  choose `--admin-bind same` or `--admin-bind loopback`. Admin changes from the same machine
  no longer need `--allow-remote-admin-mint` when only `--bind` is non-loopback: the rule now
  looks at the admin address.
- **Breaking — container users who call the admin API from outside the container** must
  mount a private token file and set `AZGUARD_ADMIN_TOKEN_FILE`. The image sets
  `AZGUARD_ADMIN_BIND=same`, so its published admin port keeps working with that token, and
  its health check still uses `/readyz`.
- Registration with an `azuniverse` host sends the host's token from
  `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN` and announces Azguard's own admin
  token. If the host's token can't be read, Azguard warns and runs standalone.
- Built on the Azuniverse `0.4.0` platform crates, with `anyspawn` 0.14, `arty` 0.9 and
  `rallocator` 0.6, which they require.
- Every Graph shim route now refuses, with `401 InvalidAuthenticationToken`, a token whose
  `tid` names a tenant Azguard doesn't hold. Tokens Azguard issues always name a tenant it
  holds, so existing callers aren't affected.

## [0.3.2] - 2026-12-24

### Security

**Keys, the database and token files are now private to you.** You are affected only if
other people have an account on the same computer; on Windows, only if the data folder is
outside your own user folder, for example on `D:`.

- On Windows, those people could read and change everything in such a folder, including
  the private key of the local certificate authority.
- On Linux and macOS, they could read the database, with its signing keys and client
  secrets, but not change it.

The next start tightens existing files, the database's `-wal` and `-shm` files included.
If it can't, a warning names the file and the reason. A new data folder on Windows is
private too. One that exists stays as it is, but if others can add files to it, a warning
shows the command that stops them. Token files written with
`azguard token federated --out` are private from now on too. An older one is replaced by
the next run of that command. Others can still read a certificate from
`azguard ca export`, but no longer change it.

**If you see "other users of this computer can add and rename files in ...",** stop Azguard
and run the command in that warning. In the default log format, the command has extra
backslashes. To copy it, start with `--log-format text`, or use the command below. On
Windows you can instead copy the folder into your user profile, use the copy and delete
the old one. Don't move it, because a moved folder keeps its old permissions. If you don't
trust the other users, start with a new, empty data folder there instead, because a copy
keeps anything they changed. Until you have done one of these, someone could put their own
files in the old folder.

**To protect a data folder now, before you update,** stop Azguard and run one of these.
Other accounts then lose access, except administrators, the system and, on Windows,
accounts that the folder itself names. So don't use it if another user or a container with
another user ID needs the folder.

- Linux and macOS: `chmod 700 <data folder>`
- Windows, PowerShell:

  ```powershell
  icacls "D:\data" /inheritance:r /remove:g "*S-1-1-0" "*S-1-5-11" "*S-1-5-32-545" /grant:r "$env:USERDOMAIN\${env:USERNAME}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"
  ```

**If someone you don't trust could already have read the files,** replace what was in
them:

- Certificate authority: stop Azguard, delete `local-ca.pem` in the data folder and
  start it again. Remove the old certificate wherever you trusted it, and trust the new
  one. The old one must go: its key can still sign certificates.
- Signing key: `azguard keys rotate` makes a new one, but the old one stays valid for
  checking tokens. So also delete it: `GET /admin/keys` on the admin port lists the keys,
  and `DELETE /admin/keys/<kid>` removes one. Tokens signed with it stop working. Or start
  over with `azguard reset --yes`, which deletes the whole database.
- Client secrets: set new ones, and change them wherever they are real.

**If another user or container reads the database directly on Linux or macOS**, run it as
the same user from now on. Public certificates stay readable there. On Windows, another
account can't read the certificate in a new data folder: create the folder first, or copy
the certificate.

### Fixed

- **An interrupted sign-in can be tried again.** Azguard used up the sign-in code, device
  code or refresh token first and made the new tokens afterwards. If a request stopped in
  between, for example because the client disconnected, the code was gone. With a refresh
  token it was worse: when the app tried again, Azguard took it for a stolen token and
  signed the person out. Now it uses them up last. If the connection breaks after that,
  so that only the answer is lost, the person still has to sign in again.
- **Signing in with a deleted user or app gets a clear answer.** A code or refresh token
  for one was answered with an internal error (500). Now it's `invalid_grant`, which tells
  the app to sign in again, and the code or token is used up.
- **Revoking a person or app also stops refresh tokens from the same second (#36).**
  Azguard compares whole seconds, so a refresh token issued just before the revocation
  kept working. An access token from that second still works until it expires.
- **HTTPS works with a moved test clock.** The certificate got the date of `--test-clock`.
  With a date far in the future, clients refused it, and Azguard didn't start again with
  the real time. If Azguard doesn't start after this update because its certificate has
  the wrong date, delete `local-ca.pem` in the data folder, start Azguard and trust the
  new certificate.
- **Old refresh tokens no longer pile up in the database.** Azguard never deleted them.
  Now it deletes a session's tokens one day after the last of them has expired: 15 days
  after the last use, with the default lifetime of 14 days. Until then it keeps used
  tokens too, so that it can still end the session if someone uses a stolen one. If
  someone signs in while the test clock is far ahead, sessions that have expired by then
  are deleted, and don't come back when the clock is set back.
- **Old sign-in codes and device codes no longer pile up either.** Azguard deletes them one
  day after they have expired, used or not.
- **Signing in no longer gets slower with every key rotation.** Azguard loaded all signing
  keys for each sign-in. Now it loads only the one it signs with.
- **Old signing keys no longer pile up.** Azguard kept every key it had ever used and sent
  them all to every client. After several hundred rotations the list was too long for
  Azcipher, Azbus and others that use azuniverse to accept. Now Azguard notes when a key's
  last token expires and removes the key a day later. Clients still find a key for every
  token that is valid, also for one from `azguard token mint` with a long lifetime. What
  you may notice:
  - After a rotation, the old key leaves the published list, usually about a day after its
    last token has expired.
  - A test that checks the signature of a token that expired long ago fails once its key is
    gone.
  - If you move the test clock far ahead and back, keys removed in between don't return.
  - Keys from before this update stay, because Azguard doesn't know what they signed. To
    remove them, `GET /admin/keys` on the admin port lists them, and
    `DELETE /admin/keys/<kid>` removes one. If there are 50 or more, Azguard mentions it
    when it starts.
- **Key rotation no longer holds up sign-ins.** While Azguard made a new signing key,
  every sign-in waited until it was done. In our tests an app's sign-in then took about
  90 ms or more; now it takes about 2 ms. Listing the directory holds up sign-ins less too.
  There is a cost on Linux: when 4 to 16 people sign in at the same moment, Azguard
  handled 3 to 15% fewer sign-ins per second in our tests, and a typical one took up to
  about 2 ms longer. We don't know the cause yet and are looking for it.

### Changed

- **A bug that makes one request fail no longer stops Azguard.** Before, a panic while
  answering a request ended the process, and with `--in-memory` everything in it was
  lost. Now that request gets a 500, or its connection closes, and all others go on. The
  log has an error with the place in the code, and `/status` reports `health` as
  `degraded` with the number of panics. Please report it.
- **For users of the azguard crate:** `active_signing_key` and `insert_active_key` are gone.
  Use `signing_key_until` with the token's expiry, and `rotate_signing_key`. `RefreshOutcome` has a new variant,
  `SessionRevoked`, so a `match` that lists every variant needs one more arm. It's now
  `#[non_exhaustive]`: add a `_` arm.
- Uses azuniverse 0.3.9.

## [0.3.1] - 2026-12-24

### Fixed

- **A slow or silent HTTPS client no longer holds up the others.** Azguard finished
  one TLS handshake before it started the next, so a client that connected and sent
  nothing made every new one wait up to 10 seconds.
- **Azguard keeps answering when nobody reads its log.** If its log went to a pipe
  that nobody read, as when a test runner captures the output, Azguard stopped
  answering once the pipe was full. In our test that took about 230 tokens. Now
  requests never wait for the log. If the reader is too slow, lines are dropped,
  errors last, and the log says how many. Lines are written up to 20 ms later, so a
  killed process can lose the last ones.
- **A failed start ends even when nobody reads why.** The message used to wait for
  ever if the pipe was full.
- **A log file that can't be opened stops the start.** Azguard says why and ends.
  Before, it ran without a log and didn't mention it.
- **A normal stop saves writes that are still queued.** Azguard waits up to 5 seconds
  for them before it ends. Changes that Azguard had confirmed were never at risk.

### Changed

- Uses azuniverse 0.3.6.

## [0.3.0] - 2026-12-23

Microsoft's Azure SQL Database container can now use Azguard as its Entra tenant.
Apps can also sign in with a certificate, on every grant.

### What may break

- **You can't go back to an older version with the same data directory.** 0.3.0
  upgrades the directory you pass to `--location` the first time it opens it. Older
  versions then refuse to start with it. If you may need to go back, stop Azguard and
  copy the directory before you upgrade. `--in-memory` isn't affected.
- **`User.Read` alone no longer works on the `--graph-shim` routes,** such as
  `/v1.0/me`. They now accept only tokens for Microsoft Graph or for Azguard itself,
  and answer 401 to any other. Before, a token for Key Vault or any other service
  could list the directory. When a person signs in, do both of these:
  1. Ask for `https://graph.microsoft.com/User.Read` instead of `User.Read`.
  2. Register Microsoft Graph in the seed:

     ```toml
     [[apps]]
     tenant = "contoso-local"
     client_id = "00000003-0000-0000-c000-000000000000"
     display_name = "Microsoft Graph"
     identifier_uris = ["https://graph.microsoft.com"]
     ```

  An app that signs in as itself asks for `https://graph.microsoft.com/.default`.
- **An invalid `client_assertion` is refused on every grant.** The authorization
  code, refresh token and device code grants used to ignore it. They now check it as
  client credentials does, and answer 401 with `AADSTS700027` before the code or
  token is used up. Check apps that use one of these:
  - **A certificate:** register it for the app (see
    [Certificate sign-in](README.md#sign-in-with-a-certificate)).
  - **Workload identity:** Azguard must have issued the assertion, for example with
    `azguard token federated`. One from a real cluster or from Entra used to be
    ignored on these three grants and now gets 401. `federated_subjects` doesn't
    change that.
- **An `eq` filter on Graph users matches the whole value,** ignoring case.
  `displayName eq 'Ali'` no longer finds "Alice". Use `startswith(displayName,'Ali')`.
- **Graph filters that Azguard can't apply return 400.** On groups, applications and
  service principals, `$filter` used to be ignored.
- **Managed identity tokens follow the resource's `access_token_version`.** They
  were always v2.0. A resource registered with version 1 now gets a v1.0 token.
- **`/oauth2/token` sends `expires_in` as a string** for client credentials, as
  Entra's v1.0 endpoint does. It also adds `expires_on`, `not_before` and `resource`.
- **Tokens for `https://database.windows.net` are always v1.0** with that audience,
  including those from `/admin/tokens/mint` and `azguard token mint`. An explicit
  `version` in a mint request still wins.

### Not tested

- Azure SQL on ARM64 or in Docker, a live Azure SQL Database, and drivers other than
  Microsoft.Data.SqlClient, such as JDBC, ODBC and Go.
- People signing in to Azure SQL interactively. The checks use tokens from
  `/admin/tokens/mint`.
- Certificate sign-in with MSAL for Java, JavaScript or Go.

The Azure SQL checks ran against the real engine with Azguard built from commit
`3e71a19`. [ADR-0005](docs/adr.d/0005-azure-sql-sign-in.md#results) lists the versions
that were tested.

### Added

- **Azure SQL Database sign-in:** see [Use with Azure SQL](README.md#use-with-azure-sql).
- **Certificate sign-in:** register `certificates` in the seed or through
  `POST /admin/apps`, and use one instead of a client secret. Tested with MSAL.NET,
  MSAL for Python and both Azure Identity libraries: sign-in with a code, renewal,
  on-behalf-of and client credentials.
- **Workload identity on every grant,** including refresh and on-behalf-of.
- **WS-Federation metadata** at `/{tenant}/FederationMetadata/2007-06/FederationMetadata.xml`.
- **Graph lookups by tenant:** `/v1.0/{tenant}/users`, `groups`, `applications` and
  `servicePrincipals`, with exact `eq` filters and `$select`.

### Changed

- **Faster replies over plain HTTP on Linux.** A reply sent in several small writes no
  longer waits about 40 ms. This comes with azuniverse 0.3.5.

## [0.2.1] - 2026-12-23

### Security

- **Azguard refuses admin requests from other websites.** Upgrade if you run
  Azguard 0.2.0 or earlier. On loopback, the admin listener answers
  `localhost`, `127.0.0.1` and `[::1]`. On any other address, as in the
  container image, it also answers IP addresses, single-label names and private
  suffixes, so `http://azguard:10051/admin/tokens/mint` works from another
  container without a new flag. For any other name, use
  `--allow-admin-host NAME` or a comma-separated `AZGUARD_ALLOW_ADMIN_HOST`.
  Refusals are JSON with status 403. `/healthz` and `/readyz` answer any name
  when the request has no `Origin` header.
- **The `/device` page only takes answers from itself.** Azguard refuses a
  device code approval or denial that another website posts. Behind a proxy that
  changes `Host`, set `--public-url` to the address people open.
- **Admin changes need the same opt-in as minting.** Key rotation, token
  revocation and device code approval or denial now return 403 on a
  non-loopback bind unless you pass `--allow-remote-admin-mint`. Before, only
  minting and directory changes did. The container image passes the flag, so
  its default command isn't affected.
- **Admin POSTs that change something must send `Content-Type: application/json`,**
  even with an empty body. Other requests get 415. This covers `/admin/*`,
  `/clock/*` and `/faults`, but not `/admin/tokens/verify`. Add
  `-H "Content-Type: application/json"` to scripts that call, for example,
  `POST /admin/keys/rotate` without a body. `azguard keys rotate` sends it from
  this version, so use a CLI at least as new as the server.
- **The sign-in and token listener refuses names it doesn't know.** It answers
  `localhost`, IP addresses, single-label names such as `azguard`, names ending
  in `.localhost`, `.internal`, `.local`, `.invalid` or `.test`, and the names in
  `--public-url`, `--tls-host` and a certificate you supply with `--tls-cert` or
  `--tls-pfx`. Anything else gets 403. If you reach Azguard
  by another name, start it with `--allow-host NAME` or set
  `AZGUARD_ALLOW_HOST` to a comma-separated list.
- **Client assertions must be for Azguard's token endpoint, as in Entra.** An
  assertion signed by Azguard's own key now needs an `aud` that is this server's
  token URL, such as `http://127.0.0.1:10050/<tenant>/oauth2/v2.0/token`. The v1.0
  URL and the tenant's name or domain work too. Use the same host name you send
  the request to. Anything else gets 401. If you create assertions with
  `/admin/tokens/mint`, set `aud` to that URL. Workload identity tokens for
  `api://AzureADTokenExchange` work as before.
- **Container names with a dot may need a flag.** `azguard` and
  `azguard.my-namespace.svc.cluster.local` work. Shorter forms such as
  `azguard.my-namespace`, `azguard.my-namespace.svc` and Docker's
  `container.network` look like public names, so add them with `--allow-host` for
  sign-in and `--allow-admin-host` for the admin port.

### Fixed

- On Windows, a refused POST could drop the connection instead of returning its
  error. Azguard now reads the request body first, for up to two seconds and 32 KiB. This
  covers the admin errors about `--allow-remote-admin-mint` and `Content-Type`,
  and both refusals on the sign-in and token listener. An admin POST refused for
  its host name or `Origin` can still drop the connection on Windows.

## [0.2.0] - 2026-12-20

### Added

- **Full Entra protocol, Graph shim, Admin Directory & CLI ([ADR-0004](docs/adr.d/0004-full-entra-protocol-directory-admin-and-graph.md) — `Accepted`, `#19`):**
  - **OIDC UserInfo:** Added `GET`/`POST /{tenant}/oidc/userinfo` and `/oidc/userinfo` (Bearer RS256 + `TestClock` + CAE challenge) and advertised `userinfo_endpoint` in `OpenIdConfiguration`.
  - **Azure VM/AKS IMDS Managed Identity:** Extended `GET /metadata/identity/oauth2/token` to support IMDS `Metadata: true` (`api-version=2018-02-01` & `2019-08-01`, `client_id`, `object_id`, `mi_res_id`, `expires_on`) alongside App Service MI (`X-IDENTITY-HEADER`).
  - **AKS Workload Identity Federation:** Added `federated_subjects`/`federated_issuers` on `[[apps]]` (additive SQLite v4 migration), self-issued JWKS federated assertion verification (`api://AzureADTokenExchange`), and `azguard token federated` writing `AZURE_FEDERATED_TOKEN_FILE`.
  - **Expanded `--graph-shim` (Microsoft Graph v1.0):** Added Bearer-authenticated `/v1.0/users`, `/users/{id}`, `POST /users/{id}/checkMemberGroups`, `/v1.0/groups`, `/groups/{id}`, `/groups/{id}/members`, `/v1.0/applications`, `/v1.0/servicePrincipals`, and `/v1.0/organization` (secret-safe).
  - **Runtime Admin Directory, Key Lifecycle & JWT Verify (`port 10051`):** Added `GET /admin/directory` (alias `/admin/personas`), CRUD for `/admin/tenants`, `/admin/apps`, `/admin/users`, `/admin/assignments`, `GET /admin/keys`, `DELETE /admin/keys/{kid}` (`409` on active key), `POST /admin/tokens/verify`, `GET /admin/device/pending`, and backwards-compatible `aud`/`tid`/`sub`/`oid` aliases on `/admin/tokens/mint` & `/revoke`.
  - **CLI subcommands:** Added `azguard token mint`, `azguard token federated`, `azguard keys rotate`, and `azguard ca export --format pem --output <PATH>`.
- **Documentation (`#18`):** Expanded `README.md` with standalone Homebrew/crates.io/GHCR usage, Azuniverse interoperability & family table, and copy-pasteable GitHub Actions + Azure DevOps Pipelines CI snippets.

## [0.1.3] - 2026-12-18

### Changed

- Upgraded all 8 `azuniverse-*` platform crate pins from `=0.2.1` to `=0.3.0`, adopting the Microsoft Oxidizer `arty 0.8` / `anyspawn 0.13` / `bytesbuf 0.16` / `fetch 0.23` / `tick 0.11` / `observed 0.32` lockstep.

## [0.1.2] - 2026-12-18

### Fixed

- Matched live Microsoft Entra ID JWKS `x5c` certificate chain + `x5t` thumbprint, tenant `issuer` resolution, and authentic `AADSTS*` error codes (8/8 exact differential parity).

### Added

- Live Microsoft Entra ID differential harness (`tests/differential/run_diff.py`, `sanitize.py`, `test_differential.py`) with sanitized evidence (`tests/differential/evidence/differential-report.json`).
- Initial crates.io publication of `azguard-oidc` and `azguard` (`cargo install azguard --locked`).

## [0.1.1] - 2026-12-18

### Added

- Opt-in `azuniverse up --with azguard` loopback host discovery registration (`AZUNIVERSE_ADMIN_URL`, `crates/azguard/src/host_reg.rs`).
- `azuniverse-bench` (`=0.2.1`) load and latency harness (`crates/azguard/examples/bench.rs`) measuring RS256 token mint/verify throughput and process RSS.
- 5-SDK `DefaultAzureCredential` RS256 CI verification matrix (`.NET`, `Go`, `Java`, `JavaScript`, `Python`) in `.github/workflows/sdk-matrix.yml` and `tests/sdk-matrix/`.
- 2-stage crates.io OIDC Trusted Publishing workflow (`.github/workflows/publish-crates.yml`).
- Real-socket HTTPS (`--tls-generate`) + `--fault-injection` integration tests (`crates/azguard/tests/tls_and_faults.rs`) and real-binary CLI smoke tests (`crates/azguard/tests/cli_smoke.rs`).
- Homebrew formula published to `monk-eee/homebrew-tap` (`brew install monk-eee/tap/azguard`).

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
