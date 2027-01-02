# Working on Azguard

> Azguard implements Microsoft Entra ID authentication and token issuance on top of
> [Azuniverse](https://github.com/monk-eee/azuniverse) without duplicating
> platform plumbing or adding pass-through wrappers.

Read the [product specification](docs/specs/azguard.md) and the
[ADR index](docs/adr.d/README.md) before changing architecture, token claims,
key management, persistence schemas, or authentication boundaries.

## Architecture and boundaries

- Dependencies point strictly downward: `azguard` -> `azguard-oidc` (transport-independent,
  no `axum`/`tokio`) and `azguard` -> `azuniverse-*`.
- Call published `azuniverse-*` (`=0.4.0`) crates directly (`azuniverse_runtime::boot`,
  `azuniverse_runtime::exec`, `azuniverse_clock`, `azuniverse_store`, `azuniverse_tls`,
  `azuniverse_faults`, `azuniverse_seed`, etc.). Do not build thin wrapper modules around them.
- Keep `Cargo.toml` on exact published crates.io versions (never git dependencies).

## Rust, Oxidizer, and safety

- Pinned toolchain in [rust-toolchain.toml](rust-toolchain.toml) (`1.101.0`,
  Rust 2024 edition, MSRV `1.101`), committed `Cargo.lock`, and [deny.toml](deny.toml).
- `#![forbid(unsafe_code)]`, `clippy::unwrap_used = "deny"`, and
  `clippy::expect_used = "deny"` outside tests in every crate. Never use
  `panic!()` or `todo!()` on normal execution paths.
- Boot `azguard` with `azuniverse_runtime::boot::block_on_with` (`arty`
  across all cores, 1-thread passive Tokio reactor, `MonitorPolicy::disabled()`
  by default) and serve HTTP/HTTPS with `azuniverse_runtime::serve_arty_guarded`.
  Never spawn listeners on `axum::serve`.
- Use constant-time RS256 signing/verification via `ring::signature::RsaKeyPair`
  and constant-time comparison for client secrets and managed-identity headers.
- Inject time via `azuniverse-clock` everywhere token `iat`/`nbf`/`exp` or
  grant lifetimes are evaluated; test exact boundaries without wall-clock sleeps.
- Sanitize tokens, private keys, client secrets, and headers before logging or
  recording; never emit secrets in `Debug`, `Display`, or HTTP errors.
- Source files at 1,000–1,999 lines are an informational watch band; 2,000+ is a
  hard failure ([audit-file-size.py](scripts/audit-file-size.py)). Split by
  responsibility rather than chasing line counts.

## Local safety and validation

- Bind `127.0.0.1` by default. Refuse `--test-clock` and `--fault-injection` on
  non-loopback binds, and admin changes including `/admin/tokens/mint` on a
  non-loopback admin address unless `--allow-remote-admin-mint` is given.
- Keep every admin route except `/healthz` and `/readyz` behind the admin token
  (`AdminAuth` from `RuntimeConfig::load_admin_token`, Azuniverse ADR-0031) and the
  admin listener on loopback unless `--admin-bind same` (ADR-0018). Entra and
  Managed Identity endpoints stay on the data listener, outside the admin token.
- Never check in PowerShell scripts; keep scripts portable Python (stdlib only,
  run via `uv run`).
- Run the full merge gate before finishing:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
cargo deny --all-features --locked check
uv run scripts/audit-docs.py
uv run scripts/audit-file-size.py
uv run scripts/audit-packages.py
uv run python -m unittest discover -s scripts -p "test_*.py"
uv run python -m unittest discover -s packaging -p "test_*.py"
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for DCO sign-off and PR checklists.
