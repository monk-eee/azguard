# ADR-0006: Serve the shared directory contract

- **Status:** Accepted

## Context

Azuniverse [ADR-0027](https://github.com/monk-eee/azuniverse/blob/main/docs/adr.d/0027-share-one-directory-through-graph.md)
makes Azguard the one directory of the Azuniverse family. Other products resolve
callers and group memberships through Microsoft Graph v1.0 calls that Azguard
serves. Before this record, the Graph shim answered `/me`, users, groups and
applications, and `POST /v1.0/users/{id}/checkMemberGroups`. It didn't serve
`directoryObjects`, `getMemberGroups`, or a limit on `groupIds`. It also accepted a
validly signed Graph token whose `tid` named a tenant Azguard doesn't hold, and then
looked objects up in that tenant.

## Decision and scope

Under `--graph-shim`, Azguard serves exactly the calls in the contract, from its
seeded tenants, users, applications and groups:

- `GET /v1.0/directoryObjects/{id}`: a user (by object ID only), an application's
  service principal (by object ID, never its secret), or a group, with
  `@odata.type` and `@odata.context`.
- `POST /v1.0/directoryObjects/{id}/checkMemberGroups` and
  `POST /v1.0/users/{id}/checkMemberGroups`: at most 20 `groupIds`, matched
  case-insensitively.
- `POST /v1.0/directoryObjects/{id}/getMemberGroups` and
  `POST /v1.0/users/{id}/getMemberGroups`: the body is exactly
  `{"securityEnabledOnly": bool}`. Every seeded group is security-enabled, so both
  values return every group.

Answers are a `Collection(Edm.String)` `value`. Groups and service principals hold
no memberships in Azguard's model, so they return an empty collection. Errors use
Graph's error object: `404 Request_ResourceNotFound` for an object the token's
tenant doesn't hold, and `400 Request_BadRequest` for more than 20 group IDs or a
malformed body.

**Tenant agreement.** Every Graph route now checks that the token's `tid` names a
tenant Azguard holds, after the signature and audience checks. Otherwise it answers
`401 InvalidAuthenticationToken`. Lookups use only the token's tenant.

Group membership stays direct: Azguard doesn't model nested groups. Write calls,
`$filter`, `$select`, and paging on these routes stay out of scope.

## Alternatives and consequences

- **A non-Graph directory API.** Rejected: consumers would depend on Azguard's
  implementation rather than a real Azure protocol.
- **Answer for any `tid` the signature covers.** Rejected: a token minted for one
  tenant could then probe another, and consumers could disagree about the caller's
  tenant.
- Tenant agreement adds one tenant lookup per Graph call. Tokens Azguard issues
  always name a tenant it holds, so existing callers aren't affected.

## Verification criteria

- `cargo test -p azguard --test graph_directory` covers each route for a user,
  service principal and group; `404` for an unknown ID, a UPN on
  `directoryObjects`, and a user in another tenant; `400` for 21 group IDs on both
  `checkMemberGroups` paths and for a malformed `getMemberGroups` body; and `401`
  for a correctly signed token whose `tid` Azguard doesn't hold. Without
  `--graph-shim`, the same calls get `404` while the token endpoint and JWKS
  still answer.
- The existing Graph shim tests pass unchanged.

## Rollout and rollback

The routes exist only with `--graph-shim`. To roll back, remove the routes and the
tenant check; consumers then deny with `DirectoryUnavailable` or
`DirectoryCallerUnknown` rather than allow.
