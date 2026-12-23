//! Structured error types for `azguard-oidc`. Never include private keys, secrets, or raw tokens.

use thiserror::Error;

/// Errors produced by `azguard-oidc` cryptographic and protocol operations.
#[derive(Debug, Error)]
pub enum OidcError {
    /// Randomness source failed during key generation or signing.
    #[error("cryptographic RNG failure")]
    RngFailure,
    /// RSA key generation failed to produce valid parameters within the bounded attempt limit.
    #[error("RSA key generation failed: {0}")]
    KeyGeneration(&'static str),
    /// Persisted or supplied PKCS#8 RSA key material could not be parsed by `ring`.
    #[error("invalid RSA PKCS#8 key material")]
    InvalidPkcs8,
    /// A client certificate could not be used.
    #[error("invalid client certificate: {0}")]
    InvalidCertificate(&'static str),
    /// RSA signing failed.
    #[error("RS256 signing failed")]
    SigningFailed,
    /// JWT encoding or decoding failed.
    #[error("malformed JWT: {0}")]
    MalformedJwt(&'static str),
    /// Signature or algorithm verification failed.
    #[error("JWT signature verification failed")]
    InvalidSignature,
    /// Base64URL decoding failed.
    #[error("invalid base64url encoding")]
    InvalidBase64,
    /// JSON serialization or deserialization failed.
    #[error("JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
}
