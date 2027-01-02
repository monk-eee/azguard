# Azguard

<p align="center">
  <img src="assets/azguard_logo.jpg" alt="Azguard logo" width="360">
</p>

[![CI](https://github.com/monk-eee/azguard/actions/workflows/ci.yml/badge.svg?branch=main&event=push)](https://github.com/monk-eee/azguard/actions/workflows/ci.yml)
[![Release](https://github.com/monk-eee/azguard/actions/workflows/release.yml/badge.svg?event=push)](https://github.com/monk-eee/azguard/actions/workflows/release.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)

**A single-binary Rust Microsoft Entra ID authentication emulator built on [Azuniverse](https://github.com/monk-eee/azuniverse).**

Run services protected by **MISE 2.x** (`Microsoft.Identity.ServiceEssentials`), `Microsoft.Identity.Web`, MSAL, `Azure.Identity` (`DefaultAzureCredential`), and RS256 JWKS validators locally without Docker or a live cloud tenant. Azguard runs completely standalone without an Azuniverse host process, providing Entra v1/v2 OpenID discovery, RS256 JWKS with live key rotation, `client_credentials` (client secret and `client_assertion`), App Service Managed Identity, seeded tenant/app/user/role topologies, local CA/TLS, fault injection, and a deterministic `TestClock` backed by SQLite WAL.

[Standalone usage](#standalone-usage) | [Interoperability & Azuniverse](#interoperability-with-azuniverse) | [GitHub Actions & Azure DevOps CI](#use-in-ci-github-actions--azure-devops) | [Default ports](#default-ports) | [Status](#status) | [Project docs](#project-docs)

> Personal open-source project. Not affiliated with, endorsed by, or supported by Microsoft. "Azure", "Microsoft Entra ID", "MSAL", and "MISE" are used only to describe wire compatibility. **Never put production secrets, real tenant credentials, or real signing keys into Azguard.**

## Status

**[`v0.5.0`](https://github.com/monk-eee/azguard/releases/tag/v0.5.0) published (`azguard-oidc` and `azguard` on [crates.io](https://crates.io/crates/azguard), Homebrew `monk-eee/tap/azguard`, multi-arch `ghcr.io/monk-eee/azguard:0.5.0`, and 6 signed native binaries on GitHub Releases).**

- **OIDC Discovery & Instance Metadata**: `/{tenant}/v2.0/.well-known/openid-configuration`, `/{tenant}/.well-known/openid-configuration`, `/{tenant}/discovery/v2.0/keys`, `/{tenant}/discovery/keys`, and `/common/discovery/instance`.
- **RS256 Signing & Live Key Rotation**: Pure-Rust zero-`unsafe` RSA-2048 key generation with PKCS#8 persistence, constant-time `ring` RS256 signing/verification, `{tenantid}` key `issuer` templates, and `POST /admin/keys/rotate` zero-downtime key rotation.
- **OAuth 2.0 & Managed Identity**: `POST /{tenant}/oauth2/v2.0/token` (`client_credentials` with constant-time secret verification and RS256 `private_key_jwt` / `client_assertion`), `GET /metadata/identity/oauth2/token` (App Service Managed Identity with `X-IDENTITY-HEADER` and `api-version=2019-08-01`), Entra v1/v2 claim synthesis (`tid`, mandatory `oid`, `idtyp`, `azp`/`appid`, `aud`, `roles`, `scp`, `upn`, `name`, `ver`, `uti`, `rh`), and authentic `AADSTS*` error responses.
- **Deterministic Test Harness**: Token-protected `POST /admin/tokens/mint` for black-box test runners (Smokey/FSTOP), `--seed azguard.toml` idempotent seeding, `--tls-generate` local CA via `azuniverse-tls`, `--test-clock` via `azuniverse-clock`, `--fault-injection` via `azuniverse-faults`, and `azguard conformance export`.

## Standalone usage

### Install and start

```sh
# Homebrew (macOS & Linux)
brew install monk-eee/tap/azguard

# Or crates.io
cargo install azguard --locked

# Start standalone (OIDC/OAuth/MI on :10050, Admin on :10051)
azguard serve --in-memory
```

Or run the multi-arch distroless container from GHCR (no Rust toolchain required). To call its admin API from the host, mount a private token file and name it with `AZGUARD_ADMIN_TOKEN_FILE` (the container runs as user `65532`, which must be able to read it):

```sh
docker run --rm -p 127.0.0.1:10050:10050 -p 127.0.0.1:10051:10051 \
  --mount type=bind,source="$PWD/admin-token",target=/run/admin-token,readonly \
  --env AZGUARD_ADMIN_TOKEN_FILE=/run/admin-token \
  ghcr.io/monk-eee/azguard:0.5.0
```

Or run from source:

```sh
cargo run --locked -p azguard --bin azguard -- serve --in-memory
```

Check what you installed. CI runs these against the build and compares the output ([CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands)):

<!-- replay -->
```console
$ azguard --version
azguard [version]
```

<!-- replay -->
```console
$ azguard --help
Local Microsoft Entra ID authentication emulator built on Azuniverse

Usage: azguard [OPTIONS] <COMMAND>

Commands:
  serve        Run the Azguard Entra OIDC/OAuth2/MI and admin servers
  status       Check the status or readiness of a running Azguard instance via its admin port
  doctor       Inspect the local data directory and SQLite schema version
  reset        Remove the Azguard SQLite database files under `--location` (requires `--yes`)
  env          Print ready-to-use local Entra / Managed Identity environment variables
  token        Mint Entra access tokens or federated OIDC assertions via a running Azguard admin server
  keys         Manage signing keys on a running Azguard instance
  ca           Export the public local development CA certificate created by `--tls-generate`
  conformance  Export the canonical Azguard conformance manifest (`json` or `markdown`)
  help         Print this message or the help of the given subcommand(s)

Options:
...
```

### Verify discovery, mint a token, or wire `DefaultAzureCredential`

```sh
# Readiness & OpenID discovery
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10051/readyz
curl --noproxy 127.0.0.1 --fail http://127.0.0.1:10050/contoso.local/v2.0/.well-known/openid-configuration

# Export IDENTITY_ENDPOINT, IDENTITY_HEADER, and authority URLs for DefaultAzureCredential
eval "$(azguard env)"
```

`serve` prints where it listens and where it wrote the admin token on standard output (since `v0.4.1`; `v0.4.0` reports them only in its log on standard error). `/readyz` and `/healthz` on the admin port need no token, and neither does OpenID discovery on `10050`:

<!-- replay -->
```console
$ azguard serve --in-memory &
azguard entra: http://127.0.0.1:10050
azguard admin: http://127.0.0.1:10051
azguard admin token file: [..]/admin-token
$ curl -s http://127.0.0.1:10051/readyz
ready
$ curl -s http://127.0.0.1:10051/healthz
ok
$ curl -s http://127.0.0.1:10050/contoso.local/v2.0/.well-known/openid-configuration
{"issuer":"http://127.0.0.1:10050/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0",[..]}
```

For durable state, pass `--location ./data`. To pre-seed tenants, apps, secrets, users, and app roles, pass `--seed azguard.toml`.

### Admin API token

Every admin route except `/healthz` and `/readyz` needs `Authorization: Bearer <admin token>` ([Azuniverse ADR-0031](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0031-authenticate-the-admin-api.md)). The Entra endpoints on port `10050`, including Managed Identity, don't. `serve` reads the token from `--admin-token-file`, `AZGUARD_ADMIN_TOKEN_FILE` or `AZGUARD_ADMIN_TOKEN` (32 to 512 visible characters; setting both variables, or a blank or invalid value, stops the start). Otherwise it generates one into `<location>/admin-token`, or a private temporary folder with `--in-memory`, and logs where it is, never the token. `azguard status`, `token`, and `keys` find it the same way, so pass them the same `--location` or variable:

```sh
curl --fail -H "Authorization: Bearer $(cat ./data/admin-token)" http://127.0.0.1:10051/status
azguard --location ./data token mint --audience api://orders
```

With a non-loopback `--bind`, the admin listener stays on `127.0.0.1` unless you pass `--admin-bind same` or set `AZGUARD_ADMIN_BIND=same` ([Azuniverse ADR-0018](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0018-give-the-admin-listener-its-own-address.md)). Admin changes from other machines, including `/admin/tokens/mint`, also need `--allow-remote-admin-mint`; with a non-loopback `--bind`, that flag refuses to start until you choose `--admin-bind same` or `--admin-bind loopback`. The container image sets `AZGUARD_ADMIN_BIND=same`.

## Interoperability with Azuniverse

Azguard is the shared **Entra ID RS256 identity provider** for the **[Azuniverse](https://github.com/monk-eee/azuniverse)** `az*` family. It is built on the published `azuniverse-*` `=0.4.0` crates. Every downstream emulator consumes Azguard's standard OIDC/JWKS endpoint over HTTP/HTTPS — no shared libraries or private IPC:

```sh
# Start Azguard with your tenant/app/role topology
azguard serve --in-memory --seed azguard.toml
```

Then point any combination of resource emulators at Azguard's live JWKS URL (`http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys`). Each picks up new keys after `POST /admin/keys/rotate` without a restart:

- **[Azuifer](https://github.com/monk-eee/azuifer) (Storage):** `azuifer serve --in-memory --tls-generate --oauth jwks --oauth-jwks http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys --oauth-issuer "<v1>,<v2>" --oauth-audience <storage-aud>`
- **[Azcipher](https://github.com/monk-eee/azcipher) (Key Vault):** `azcipher serve --in-memory --location ./vault --tls-generate --auth jwks --authz roles --jwks-url http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys --jwks-issuer <v1> --jwks-issuer <v2>`
- **[Azbus](https://github.com/monk-eee/azbus) (Service Bus):** `azbus serve --in-memory --queue orders --auth jwks --authz roles --jwks-url http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys --jwks-issuer <v1> --jwks-issuer <v2> --jwks-audience <sb-aud>`
- **[Azcrate](https://github.com/monk-eee/azcrate) (Container Registry):** `azcrate serve --registry http://127.0.0.1:5000 --location ./crate --auth jwks --jwks-url http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys --issuer <v1> --issuer <v2> --audience <acr-aud>`
- **[Azforge](https://github.com/monk-eee/azforge) (GitHub and Azure Repos):** `azforge serve --azure-issuer <issuer> --azure-jwks http://127.0.0.1:10050/<tenant>/discovery/v2.0/keys --azure-member appid:<client-id>:<project>:contribute`. Azforge trusts one issuer, so give it the one in the tokens you send. Tokens need the Azure DevOps audience `499b84ac-1321-427f-aa17-267ca6975798` unless you pass `--azure-audience` ([signed Azure requests](https://github.com/monk-eee/azforge/blob/main/docs/clients.md#signed-azure-requests)).
- **[Azredit](https://github.com/monk-eee/azredit) (Cache for Redis):** runs as the container `ghcr.io/monk-eee/azredit`, TLS on port `6380`. Put it and Azguard on one container network, start Azguard with `--bind 0.0.0.0 --public-url http://azguard:10050`, and set `AZREDIT_JWKS_URL=http://azguard:10050/<tenant>/discovery/v2.0/keys` and `AZREDIT_ISSUER="<v2> <v1>"` (space-separated). Clients sign in with `AUTH <oid> <token>` using a token for `https://redis.azure.com`, where the username is the token's `oid` ([run it with Azguard](https://github.com/monk-eee/azredit#run-it-with-azguard)).
- **Workbench UI & one-command local stack:** `azuniverse up --with azguard` starts Azguard and registers it. To register an Azguard you start yourself, export `AZUNIVERSE_ADMIN_URL=http://127.0.0.1:10010`, with the host's token in `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN`. Azguard then registers itself and its own admin token into the [Azuniverse Workbench UI](https://github.com/monk-eee/azuniverse#workbench-ui) Entra ID Explorer (mint tokens, decode JWTs in memory, rotate keys, trigger CAE revocation, and advance `TestClock` in lockstep). If the host's token can't be read, Azguard warns and runs standalone. To launch the whole family, see the [Azuniverse local stack guide](https://github.com/monk-eee/azuniverse/blob/main/docs/local-stack.md).

Here `<v1>` is `http://127.0.0.1:10050/<tenant>/` and `<v2>` is `http://127.0.0.1:10050/<tenant>/v2.0`, or the same paths under `--public-url`.

| Product | Azure service | Default ports | Role |
| --- | --- | --- | --- |
| **[Azuniverse](https://github.com/monk-eee/azuniverse)** | — | `10010` admin/UI, `10011` identity | Optional shared host and platform libraries: local CA, `TestClock` fan-out and the Workbench `/ui` |
| **[Azuifer](https://github.com/monk-eee/azuifer)** | Azure Storage | `10000`–`10004` data, `10005` admin | Emulates Blob, Queue, Table, Data Lake Storage Gen2 (DFS) and Azure Files |
| **[Azcipher](https://github.com/monk-eee/azcipher)** | Azure Key Vault | `10020` HTTPS, `10021` admin | Emulates secrets, keys and certificates over HTTPS |
| **[Azbus](https://github.com/monk-eee/azbus)** | Azure Service Bus | `10040` AMQP, `10041` HTTP, `10042` admin | Emulates queues, topics and subscriptions over AMQP 1.0, AtomPub and WebSockets |
| **Azguard** *(this repo)* | Microsoft Entra ID | `10050` OIDC, `10051` admin | Issues OIDC, OAuth 2.0 and managed identity tokens that the other emulators validate |
| **[Azcrate](https://github.com/monk-eee/azcrate)** | Azure Container Registry | `10060` HTTPS, `10061` admin | Serves OCI Distribution v2 and the ACR `/acr/v1/*` APIs |
| **[Azforge](https://github.com/monk-eee/azforge)** | GitHub and Azure Repos | `10070` Git and APIs, `10071` admin | Serves Git smart HTTP and the GitHub and Azure Repos REST APIs |
| **[Azredit](https://github.com/monk-eee/azredit)** | Azure Cache for Redis | `6380` TLS | A Redis 6.0.20 fork with Entra sign-in, shipped as the Linux container `ghcr.io/monk-eee/azredit` |

For each product's latest release and the Azuniverse versions it pins, see the [family table](https://github.com/monk-eee/azuniverse#the-az-family).

## Sign in with a certificate

An app can prove who it is with a certificate instead of a client secret. Register the public part in the seed:

```toml
[[apps]]
tenant = "contoso-local"
client_id = "5a1e0000-0000-4000-8000-000000000001"
display_name = "web"
certificates = ["""
-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----
"""]
```

Then give the certificate and its key to MSAL (`WithCertificate`) or Azure Identity (`ClientCertificateCredential`), and turn off instance discovery. It works for every way of getting a token: client credentials, a sign-in code, renewal and on-behalf-of. MSAL needs HTTPS, so start Azguard with `--tls-generate` and trust its `azguard-ca.pem`. The [MSAL test clients](tests/msal-certificate) show the settings for .NET and Python.

Azguard checks the signature, not the certificate's own dates or issuer.

## Use with Azure SQL

Microsoft's [Azure SQL Database container](https://mcr.microsoft.com/artifact/mar/mssql/azure-sql-db-server/about) can use Azguard as its Entra tenant, so apps sign in with a managed identity or `Active Directory Default` instead of a password.

Run Azguard with `--graph-shim` and HTTPS on port 443, because the engine can't be given another port. Give it a stable name such as `identity.example.internal`, then set these on the SQL container:

| Variable | Value |
| --- | --- |
| `MSSQL_AAD_FEDERATION_METADATA_ENDPOINT` | `identity.example.internal` (the name only: a URL crashes the engine) |
| `MSSQL_AAD_AUTHENTICATION_ENDPOINT` | `identity.example.internal` |
| `MSSQL_AAD_MS_GRAPH_END_POINT` | `identity.example.internal` |
| `MSSQL_AAD_ISSUER_URL`, `MSSQL_AAD_STS_URL` | `https://identity.example.internal/` |
| `MSSQL_AAD_PRIMARY_TENANT` | Your seeded tenant ID |
| `MSSQL_AAD_CLIENT_ID` | An app seeded for the engine itself |
| `MSSQL_AAD_CERTIFICATE_FILE_PATH` | A `.pfx` for that app, with an empty export password |
| `MSSQL_AAD_SERVER_ADMIN_NAME`, `_SID`, `_TYPE` | The seeded user who administers the server: name, object ID, and `0` |

Then:

- **Register the engine's certificate** in the seed. It holds only the public part:

  ```toml
  [[apps]]
  tenant = "contoso-local"
  client_id = "5a1e0000-0000-4000-8000-0000000000e1"
  display_name = "sql-engine"
  certificates = ["""
  -----BEGIN CERTIFICATE-----
  ...
  -----END CERTIFICATE-----
  """]
  ```

- **Trust Azguard's certificate** by copying its CA into `/var/opt/mssql/security/ca-certificates/` in the SQL container.
- **Send `login.windows.net` to Azguard, for the SQL container only.** `CREATE USER ... FROM EXTERNAL PROVIDER` uses that fixed name, so Azguard's certificate must cover it too: with `--tls-generate`, pass `--tls-host login.windows.net` and `--tls-host` with Azguard's own name, or supply a certificate that covers both. Otherwise Azguard answers `login.windows.net` with 403. Signing in doesn't need this.
- **Graph takes tokens for Azguard's own address.** That is `--public-url`, a name in `--tls-host`, `--allow-host` or Azguard's certificate on any port, or the name the caller used on the port Azguard listens on. If a published container port differs from the one Azguard listens on, pass `--public-url` with the outside address.
- **Keep Azguard's keys** with `--location`. The engine caches them, so if Azguard restarts with new keys, sign-in fails until SQL restarts.

You don't need to register Azure SQL itself. Azguard names groups `group-<id>`, so use that name in `CREATE USER`. [ADR-0005](docs/adr.d/0005-azure-sql-sign-in.md) lists what is and isn't tested, and [tests/azure-sql](tests/azure-sql/README.md) runs the checks.

## Use in CI (GitHub Actions & Azure DevOps)

### GitHub Actions

Run Azguard as a `services:` container so unmodified `DefaultAzureCredential`, MSAL, and MISE tests get live RS256 OIDC + Managed Identity tokens offline:

```yaml
jobs:
  test:
    runs-on: ubuntu-latest
    services:
      azguard:
        image: ghcr.io/monk-eee/azguard:0.5.0
        ports:
          - 10050:10050
          - 10051:10051
    steps:
      - uses: actions/checkout@v4
      - name: Wait for Azguard
        run: curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10051/readyz
      - name: Run auth integration tests
        env:
          IDENTITY_ENDPOINT: http://127.0.0.1:10050/metadata/identity/oauth2/token
          IDENTITY_HEADER: azguard-local-identity-secret
          AZGUARD_AUTHORITY: http://127.0.0.1:10050/contoso.local/v2.0
        run: dotnet test
```

### Azure DevOps Pipelines

Run Azguard as a sidecar service container on Microsoft-hosted Ubuntu agents (`azure-pipelines.yml`):

```yaml
trigger:
  - main

pool:
  vmImage: ubuntu-latest

resources:
  containers:
    - container: azguard
      image: ghcr.io/monk-eee/azguard:0.5.0
      ports:
        - 10050:10050
        - 10051:10051

services:
  azguard: azguard

steps:
  - script: |
      curl --noproxy 127.0.0.1 --fail --retry 15 --retry-connrefused http://127.0.0.1:10051/readyz
    displayName: Wait for Azguard
  - script: dotnet test
    displayName: Run auth integration tests
    env:
      IDENTITY_ENDPOINT: http://127.0.0.1:10050/metadata/identity/oauth2/token
      IDENTITY_HEADER: azguard-local-identity-secret
      AZGUARD_AUTHORITY: http://127.0.0.1:10050/contoso.local/v2.0
```

## Default ports

Every port can be overridden via CLI flags (`--port`, `--admin-port`). Inside FSTOP/Docker containers serving strict no-port HTTPS validators, pass `--port 443 --tls-generate`.

| Port | Role |
| --- | --- |
| `10050` | Entra OIDC / OAuth 2.0 / Managed Identity HTTP or HTTPS listener |
| `10051` | Azuniverse admin server (`/healthz`, `/readyz`, `/status`, `/metrics`, `/clock/*` with `--test-clock`, `/faults` with `--fault-injection`, and `/admin/*` such as `/admin/keys/rotate` and `/admin/tokens/mint`). Every route except `/healthz` and `/readyz` needs the [admin token](#admin-api-token); POSTs that change state need `Content-Type: application/json`. On `127.0.0.1` unless `--bind` is loopback or `--admin-bind same` |

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| [`azguard-oidc`](crates/azguard-oidc/README.md) | Transport-independent (`axum`/`tokio`-free), zero-`unsafe` Entra OIDC/OAuth2 protocol, RSA-2048 keygen + `ring` RS256 signing/verification, Entra v1/v2 claims, and `AADSTS*` errors |
| [`azguard`](crates/azguard/README.md) | Entra auth emulator library and `azguard` CLI binary on `azuniverse-*` (`arty` + Oxidizer + SQLite WAL + TLS + faults + seeding) |

## Run checks locally

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
```

Repository audits (Python 3.11+, stdlib only):

```sh
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run python -m unittest discover -s scripts -p "test_*.py"
uv run python -m unittest discover -s packaging -p "test_*.py"
```

To replay the README's documented commands against your build, see [CONTRIBUTING](CONTRIBUTING.md#replaying-documented-commands).

## Project docs

| Start here | What you'll find |
| --- | --- |
| [Product specification](docs/specs/azguard.md) | Target scope (`v0.1.0`–`v0.4.0+`), MISE 2.7.0 spike evidence, schema, and FSTOP contract |
| [Architecture decision records](docs/adr.d/README.md) | Design choices, alternatives, and verification criteria |
| [5-SDK verification matrix](tests/sdk-matrix/README.md) | Official `.NET`, `Python`, `JavaScript`, `Java`, and `Go` `DefaultAzureCredential` RS256 probes |
| [Onboarding](ONBOARDING.md) | Mental model, workspace layering, and getting started |
| [Contributing](CONTRIBUTING.md) | Validation commands, DCO sign-off, and PR discipline |
| [Agent instructions](AGENTS.md) | Rust, safety, and Oxidizer/`arty` engineering rules |
| [Changelog](CHANGELOG.md) | Release history and unreleased milestones |
| [Security policy](SECURITY.md) | Test-tool threat boundary and private vulnerability reporting |
| [Code of conduct](CODE_OF_CONDUCT.md) | Community standards and reporting |

Licensed under either the [MIT License](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), at your option.
