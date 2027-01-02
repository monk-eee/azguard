# ADR-0007: v1.0 access tokens for first-party Azure resources

- **Status:** Accepted

## Context

Entra picks an access token's version from the resource's app registration
(`accessTokenAcceptedVersion`; `null` or `1` gives v1.0 and `2` gives v2.0), not from
the endpoint the client called
([access tokens](https://learn.microsoft.com/entra/identity-platform/access-tokens#token-formats)).
First-party Azure resource APIs leave it unset, so they get v1.0 tokens. A v1.0 token
has the `/<tenant>/` issuer, names its client in `appid` rather than `azp`, and may
carry the resource URI the client asked for as `aud`
([claims reference](https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference)).

[monk-eee/azredit#2](https://github.com/monk-eee/azredit/pull/2) captured this from
real Entra with the Azure CLI for Azure Cache for Redis: for
`https://redis.azure.com/.default`, `https://redis.azure.com//.default` and
`acca5fbb-b7e4-4009-81f1-37e38fd66d78/.default`, Entra issued `ver` `1.0`, the
`https://sts.windows.net/<tid>/` issuer, and an `aud` of exactly the requested resource
(`https://redis.azure.com`, `https://redis.azure.com/` or the app ID). Azguard 0.4.0
issued v2.0 tokens and dropped the trailing slash.

[ADR-0005](0005-azure-sql-sign-in.md) already treats Azure SQL Database this way, and
kept every other resource's audience because downstream emulators relied on it. Those
emulators now document trusting both the v1.0 and v2.0 issuers.

## Decision and scope

1. Extend ADR-0005's Azure SQL rule to a fixed list of first-party resources, matched by
   app ID or address whether or not they are registered: Azure SQL Database, Storage
   (`https://storage.azure.com`), Key Vault (`https://vault.azure.net`), Service Bus
   (`https://servicebus.azure.net`), Cache for Redis (`https://redis.azure.com`),
   Resource Manager (`https://management.azure.com`,
   `https://management.core.windows.net`) and Microsoft Graph. Client credentials,
   Managed Identity, authorization code, refresh token, device code, on-behalf-of and
   `/admin/tokens/mint` issue them v1.0 tokens from either token endpoint.
2. A v1.0 token's `aud` is the resource exactly as requested: only `/.default` is
   removed from a scope, so a trailing slash stays. Azure SQL keeps its fixed
   `https://database.windows.net/`. This also applies to registered apps with
   `access_token_version = 1`, which used to get their client ID when asked for by URI.
3. v1.0 tokens carry `appid` and `upn` but not `azp`, `azpacr` or `preferred_username`.
   v2.0 tokens are unchanged, including `appid`, which Azuniverse's identity crate reads.
4. Delegated grants honour a registered API's `access_token_version`, as client
   credentials and Managed Identity already did.
5. Unchanged: the issuer stays on Azguard's own address (`<base>/<tenant>/`), both
   discovery documents and issuers remain, the default `access_token_version` for
   registered apps stays `2`, and unregistered non-first-party resources keep their
   current version.

## Alternatives and consequences

- **Add a Redis-only rule beside Azure SQL's.** Rejected: the rule is Entra's for every
  first-party resource, and a second special case would duplicate the first.
- **Default registered apps to `accessTokenAcceptedVersion` 1, as Entra does.**
  Rejected for now: it changes every existing seed and store and every consumer that
  trusts only the v2.0 issuer.
- **Emit `appidacr` and `unique_name`.** Deferred: adding fields to the public
  `EntraClaims` struct breaks code that builds it, which a patch release must not do.

Consequences:

- A resource emulator that trusts only `<base>/<tenant>/v2.0`, or reads `azp`, refuses
  Azguard tokens for these resources until it also trusts `<base>/<tenant>/`.
- Graph tokens for an app registered with Graph's address carry
  `https://graph.microsoft.com` as `aud` rather than that app's client ID. The Graph
  shim accepts both.
- The 5-SDK matrix now expects a v1.0 Azure Storage token.

## Verification criteria

- [tests/azure_sql.rs](../../crates/azguard/tests/azure_sql.rs)
  `first_party_resources_get_v1_tokens_for_the_resource_as_requested` fails if any
  Redis scope form, the v1.0 endpoint or Managed Identity (`https://redis.azure.com/`,
  Storage, Service Bus, Resource Manager) issues a v2.0 token, changes the requested
  audience, or keeps `azp`.
- `an_app_that_accepts_v2_tokens_gets_them_from_every_endpoint` fails if an app
  registered with `access_token_version = 2` gets a v1.0 token from any endpoint.
- The [5-SDK matrix](../../tests/sdk-matrix/README.md) fails unless each SDK's
  `DefaultAzureCredential` gets `ver` `1.0` and the `/<tenant>/` issuer for Storage.

## Rollout and rollback

Ships in a patch release with a changelog entry naming the affected resources and
claims. Consumers must trust both issuers first. Reverting the commit restores the
previous tokens; no stored data changes.
