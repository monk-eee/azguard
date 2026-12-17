# azguard-oidc

Transport-independent Microsoft Entra ID authentication protocol primitives for
[Azguard](https://github.com/monk-eee/azguard): pure-Rust RSA-2048 key generation
with PKCS#8 DER encoding, `ring`-backed constant-time RS256 JWT signing and
verification, Entra v1/v2 OpenID discovery and JWKS documents, OAuth 2.0
`client_credentials` / Managed Identity helpers, and `AADSTS*` error payloads.

Licensed under either the [MIT License](LICENSE-MIT) or [Apache License 2.0](LICENSE-APACHE).
