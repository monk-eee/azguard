# ADR-0008: Order revocations within a second by sequence number

- **Status:** Accepted

## Context

A CAE revocation ([ADR-0003](0003-obo-group-overage-graph-shim-and-cae.md)) stops
what was issued before its `not_before_secs`. Token times are whole seconds, so a
token, sign-in code or device code approval from the second of the revocation was not
stopped ([monk-eee/azguard#36](https://github.com/monk-eee/azguard/issues/36)). It
still worked on `/v1.0/me`, `/oidc/userinfo`, `/admin/tokens/verify` and as an
on-behalf-of assertion, and a code could still be redeemed, until it expired. Tests
run under a frozen `--test-clock`, so everything they do happens in the same second.

Azguard 0.3.2 fixed refresh tokens only, by moving the existing ones of the revoked
person or app one second back when the revocation was recorded. Access tokens are
signed and can't be moved.

## Decision and scope

1. Everything issued carries the sequence number of the newest revocation when it was
   issued: the revocation's `id`, which only grows. An access token carries it in its
   opaque `rh` claim as `0.AZGUARD.<number>`; Entra documents `rh` as an internal claim
   it uses to revalidate tokens. `refresh_tokens`, `auth_codes` and `device_codes` store
   it in a new `revocation_seq` column (migration 6), with the code's issue time and the
   device code's approval time.
2. An `oid` or `appid` revocation `(not_before_secs, id)` stops what was issued at
   `issued_at` with sequence `seq` when `issued_at < not_before_secs`, or
   `issued_at = not_before_secs` and `seq < id`. A `uti` revocation is unchanged.
3. Azguard reads the time before the sequence number, so a revocation recorded after
   the read has a later or equal `not_before_secs` and a larger `id`. On-behalf-of reads
   both before it checks the incoming assertion, so a revocation between the check and
   the new token stops the new token too.
4. A revoked sign-in code or approved device code is used up and answers
   `interaction_required` (`AADSTS50076`), like a revoked refresh token.
   `AuthCodeOutcome::Revoked` and `DevicePollOutcome::Revoked` are new.
5. A token without a number in `rh`, and a row from before migration 6, counts as
   issued before every revocation from its second. This is what 0.3.2 did for refresh
   tokens, so the 0.3.2 adjustment is removed.

Revocations from earlier seconds, `uti` revocations and tokens from later seconds
behave as before.

## Alternatives and consequences

- **Refuse everything from the revocation's second.** Under a frozen clock no one
  could sign in again after a revocation, so the issue rejects it.
- **Millisecond `iat`.** Entra's `iat` is whole seconds, and a frozen clock doesn't
  move at all.
- **A new public claim.** Adding a field to `EntraClaims` breaks every struct literal
  of it ([ADR-0007](0007-v1-tokens-for-first-party-azure-resources.md)); `rh` already
  exists and is opaque to clients.

Tokens minted outside Azguard, or by an older Azguard, have no number and are refused
in the revocation's second, which only matters under a frozen clock. Each token costs
one more read of the largest revocation `id`.

## Verification criteria

- `a_revocation_stops_tokens_and_codes_from_the_same_second_but_not_new_ones` in
  [enterprise_flows.rs](../../crates/azguard/tests/enterprise_flows.rs), under a frozen
  clock: after the revocation, the earlier Graph token gets `401` on `/v1.0/me` and
  `/oidc/userinfo` and `revoked: true` from `/admin/tokens/verify`, the earlier
  middle-tier token gets `AADSTS50076` from on-behalf-of, and the earlier sign-in code
  and approved device code get `interaction_required`; a new sign-in in the same second
  works on all three. It fails on the code before this change.
- `a_revocation_stops_refresh_tokens_from_the_same_second_but_not_new_ones` in
  [single_use.rs](../../crates/azguard/tests/single_use.rs) still passes without the
  0.3.2 adjustment.

## Acceptance

Accepted on 2027-01-02 and released in 0.5.0. Both verification criteria are met by
[#55](https://github.com/monk-eee/azguard/pull/55), merged with every check green: the
same-second test fails on the code before the change and passes after it, and the refresh
token test passes without the 0.3.2 adjustment.

## Rollout and rollback

Migration 6 only adds columns with a default of 0, so an existing store keeps working.
Reverting the change doesn't remove the columns, and an older Azguard refuses a store
at migration 6, as [ADR-0005](0005-azure-sql-sign-in.md) notes for migration 5; keep a
copy of the data directory before upgrading if you may go back.
