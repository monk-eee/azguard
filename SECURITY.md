# Security Policy

## Threat boundary

Azguard is a **local development and testing emulator**. Signing keys, seeded
test client secrets, tenant metadata, and synthetic user personas are stored for
local development in SQLite (or memory). Never run Azguard with production
credentials, real Entra tenant secrets, real signing keys, or exposed to
untrusted networks.

By default, Azguard binds strictly to `127.0.0.1`, refuses non-loopback admin
token minting / test-clock / fault-injection unless explicitly opted in, uses
constant-time RS256 signing via `ring` and constant-time secret verification,
redacts tokens and keys from logs and errors, and enforces `#![forbid(unsafe_code)]`.

## Reporting a vulnerability

Please report security issues privately through GitHub Security Advisories on
`monk-eee/azguard` rather than opening a public issue.
