//! Transport-independent Microsoft Entra ID OIDC and OAuth 2.0 protocol primitives for Azguard.
//!
//! - [`keys`]: Pure-Rust RSA-2048 key generation, PKCS#8 DER encoding, `ring`-backed
//!   constant-time RS256 signing and verification, and Entra JWKS formatting.
//! - [`claims`]: Strongly typed Entra v1.0/v2.0 JWT claims, RS256 minting/verification,
//!   and token-safe [`claims::TokenAudit`] summaries.
//! - [`discovery`]: Entra v2.0/v1.0 OpenID configuration and MSAL instance discovery documents.
//! - [`oauth`]: OAuth 2.0 token/managed-identity responses, scope parsing, constant-time secret
//!   verification, and Entra `AADSTS*` error payloads.

pub mod claims;
pub mod discovery;
pub mod error;
pub mod keys;
pub mod oauth;

pub use claims::{EntraClaims, IdentityType, JwtHeader, MintedJwt, TokenAudit, TokenVersion};
pub use discovery::{InstanceDiscoveryResponse, OpenIdConfiguration};
pub use error::OidcError;
pub use keys::{JwksDocument, RsaJwk, RsaSigningKey};
pub use oauth::{ManagedIdentityResponse, OAuthErrorBody, TokenResponse, constant_time_eq};
