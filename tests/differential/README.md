# Live Microsoft Entra ID Differential Conformance Harness

Compares observable Microsoft Entra ID wire responses between a live Microsoft
Entra ID tenant (`https://login.microsoftonline.com/{tenant}`) and local
`azguard` across OIDC v2/v1 discovery, RS256 JWKS, `/common/discovery/instance`,
`AADSTS*` error envelopes, and `client_credentials` token claim shapes.

Ordinary CI stays **100% offline** (`--mode local` and `test_differential.py`).
Never commit real tenant IDs, client secrets, JWTs, or unsanitized captures.

## Run offline against local Azguard

```sh
cargo build --locked -p azguard --bin azguard
python tests/differential/run_diff.py --mode local --azguard target/debug/azguard
```

## Run live differential comparison against a personal Entra tenant

```sh
export AZGUARD_LIVE_TENANT="<your-personal-tenant-id>"
export AZGUARD_LIVE_CLIENT_ID="<disposable-app-client-id>"
export AZGUARD_LIVE_CLIENT_SECRET="<disposable-app-secret>"
python tests/differential/run_diff.py --mode compare --azguard target/debug/azguard --out tests/differential/evidence
```

`sanitize.py` redacts live authority hosts, UUIDs, JWTs, timestamps, and any
explicit secrets before writing to disk and aborts if any forbidden pattern
survives.

## Archived live Microsoft Entra ID evidence

- [`evidence/differential-report.json`](evidence/differential-report.json) and
  [`evidence/differential-report.md`](evidence/differential-report.md) — **4/8 `exact`**,
  **4 documented differences** (`jwks_v2_keys` `x5c` vs `{tenantid}` issuer,
  `error_unknown_client` `400 unauthorized_client` vs `401 invalid_client`,
  `error_missing_scope` validation order `7000216` vs `700016`, and bare-app vs
  service-principal `oid`/`sub` claims).
