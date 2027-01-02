# Contributing to Azguard

Thank you for contributing to Azguard. Please read [AGENTS.md](AGENTS.md),
[docs/specs/azguard.md](docs/specs/azguard.md), and [docs/adr.d/README.md](docs/adr.d/README.md)
before opening a pull request.

## Commits and licensing

- All contributions are dual-licensed under `MIT OR Apache-2.0`.
- Use conventional commit subjects (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Sign off commits with DCO (`git commit -s`).

## Validation

Run these checks locally before opening or merging a PR:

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

On Windows, set `CARGO_TARGET_DIR` to a local cache directory (for example on drive `D:`)
rather than committing machine-specific paths.

## Replaying documented commands

A `console` block whose line before the fence is `<!-- replay -->` is checked against the build. CI replays every marked block after the Rust tests on each system it checks, with Azuniverse's shared [`replay-docs` action](https://github.com/monk-eee/azuniverse/tree/242d415a8dc68de64cd3573f4098f30339ea68f6/.github/actions/replay-docs), which runs [`replay-docs.py`](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py), both pinned to a commit ([Azuniverse ADR-0032](https://github.com/monk-eee/azuniverse/blob/242d415a8dc68de64cd3573f4098f30339ea68f6/docs/adr.d/0032-replay-documented-commands-in-every-product.md)). A line starting `$ ` is a command and the lines after it are its output; `[..]` matches any text within a line, a line of `...` any number of lines, and `[version]` the workspace version. Only `azguard` and loopback `curl` run, without a shell. [replay.toml](replay.toml) names the binary, the ports `serve` announces on standard output and the line after which it is ready. When a block fails, correct the page, not the product. To replay locally from the repository root:

```sh
uv run https://raw.githubusercontent.com/monk-eee/azuniverse/242d415a8dc68de64cd3573f4098f30339ea68f6/scripts/replay-docs.py --repo-root .
```

To skip the build, pass `--binary target/debug/azguard`; otherwise the script runs `cargo build --locked`. Don't copy the script into this repository; move the pin in this section and in [rust.yml](.github/workflows/rust.yml) to take a fix.

## Mac checks

Macs are scarce, so neither pull requests nor merges run the Mac checks. A change
that breaks macOS shows up the next night or in a release preview:

- **Every night** they run on `main`, but only if its newest commit hasn't passed them
  yet. If they fail, hang or never get a Mac, an issue opens automatically.
  Cancelling a run by hand doesn't open one.
- **A release preview** runs the Rust checks on the exact commit to release.

Run them before merging if you change:

- how files or folders are read, written, renamed, locked or deleted
- paths, links or temporary folders
- HTTPS, certificates or keys
- starting or stopping processes
- signals, sockets, pipes or shutdown

To do that, add the `mac` label to the pull request before your next push. The
label keeps the Mac checks on until you remove it. To test a branch without
pushing, run `gh workflow run ci.yml --ref your-branch` and link the run in the
pull request.

## Releasing

1. Set the version and write its section in `CHANGELOG.md`.
2. Run the **Release** workflow by hand on the commit you will tag. This preview
   runs all checks, builds the six archives and the container image, tests them,
   and publishes nothing. If a job fails, choose **Re-run failed jobs**. After
   **Re-run all jobs** it's unclear which files were tested, so a tag refuses them.
3. Push a `vX.Y.Z` tag on exactly that commit. It publishes the preview's files and
   image in a few minutes and needs no Mac. It stops if that commit has no passed
   preview, if the preview's files have expired (after 90 days) or if the version is
   already released. The release page links to the preview, because the signed
   provenance names the tag's run, which only fetched the files.
4. When that Release run has finished, publish `azguard-oidc` and then `azguard` from the
   tag: `gh workflow run publish-crates.yml --ref vX.Y.Z -f dry_run=false`. It signs in with
   [crates.io Trusted Publishing](https://crates.io/docs/trusted-publishing) (`auth_mode: oidc`,
   the default): both crates trust repository `monk-eee/azguard`, workflow
   `publish-crates.yml` and environment `release`, and no registry token is stored.
   `auth_mode: bootstrap_token` is only for creating a new crate: add a short-lived
   `CARGO_REGISTRY_TOKEN` to the `release` environment, publish, register Trusted Publishing
   for the crate, then delete the secret and revoke the token.
5. Update Homebrew: open a pull request on
   [`monk-eee/homebrew-tap`](https://github.com/monk-eee/homebrew-tap) that replaces
   `Formula/azguard.rb` with the release's `azguard.rb` asset. The Release workflow
   generates that formula from the release's `SHA256SUMS` but doesn't push it to the tap.
6. Open a pull request that moves the docs to the new release.
   [audit-docs.py](scripts/audit-docs.py) compares image tags, release links and archive
   names with the newest `vX.Y.Z` tag before the checked commit, not with `Cargo.toml`, so
   it fails on `main` from the moment the tag is pushed until this pull request merges. It
   reads the tags from Git: CI checks out with `fetch-depth: 0`. A line that names an older
   release on purpose, such as dated test evidence, ends with
   `<!-- keep-version X.Y.Z: why -->`; the audit fails if the reason is missing or once the
   line stops naming that version.

`azguard.exe` carries a Windows version resource, which code signing and Windows security
tools read. The [build script](crates/azguard/build.rs) embeds it for Windows targets only,
using [`winresource`](https://crates.io/crates/winresource) and the resource compiler of the
Windows SDK. It takes the file and product versions from the crate version and the company
and copyright from `crates/azguard/LICENSE-MIT`, so they can't drift. The
[`version_resource` test](crates/azguard/tests/version_resource.rs) reads them back from the
built executable in the Windows leg of CI. To check a downloaded executable, run
`(Get-Item azguard.exe).VersionInfo | Format-List` in PowerShell.
