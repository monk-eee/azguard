//! Transport-independent Microsoft Entra ID OIDC and OAuth 2.0 protocol primitives for Azguard.
//!
//! - [`keys`]: Pure-Rust RSA-2048 key generation, PKCS#8 DER encoding, `ring`-backed
//!   constant-time RS256 signing and verification, and Entra JWKS formatting.
//! - [`claims`]: Strongly typed Entra v1.0/v2.0 JWT claims, RS256 minting/verification,
//!   and token-safe [`claims::TokenAudit`] summaries.
//! - [`certificate`]: Client certificates and the assertions signed with them.
//! - [`discovery`]: Entra v2.0/v1.0 OpenID configuration, MSAL instance discovery and
//!   WS-Federation metadata documents.
//! - [`oauth`]: OAuth 2.0 token/managed-identity responses, scope parsing, constant-time secret
//!   verification, and Entra `AADSTS*` error payloads.

pub mod certificate;
pub mod claims;
pub mod discovery;
pub mod error;
pub mod keys;
pub mod oauth;

pub use certificate::{ClientCertificate, verify_certificate_assertion};
pub use claims::{
    EntraClaims, IdTokenClaims, IdentityType, JwtHeader, MintedJwt, TokenAudit, TokenVersion,
    UserInfoResponse, apply_group_overage, compute_at_hash, mint_rs256_id_token, mint_rs256_jwt,
    verify_rs256_jwt, verify_rs256_raw,
};
pub use discovery::{InstanceDiscoveryResponse, OpenIdConfiguration};
pub use error::OidcError;
pub use keys::{JwksDocument, RsaJwk, RsaSigningKey};
pub use oauth::{
    DEVICE_CODE_GRANT_TYPE, DeviceAuthorizationResponse, IMDS_API_VERSION, ManagedIdentityResponse,
    OAuthErrorBody, OBO_GRANT_TYPE, TokenResponse, WORKLOAD_IDENTITY_AUDIENCE,
    cae_www_authenticate_header, constant_time_eq, sha256_hex, verify_pkce_s256,
};
