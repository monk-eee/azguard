//! Strongly typed Entra ID v1/v2 JWT claims, RS256 minting/verification, and token auditing.

use crate::error::OidcError;
use crate::keys::{RsaJwk, RsaSigningKey, verify_rs256_jwk};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Maximum accepted compact JWT size (16 KiB, matching Azuniverse/Entra bounds).
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Entra access token schema version (`accessTokenAcceptedVersion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TokenVersion {
    /// Entra v1.0 (`ver: "1.0"`, `appid`).
    V1,
    /// Entra v2.0 (`ver: "2.0"`, `azp`).
    #[default]
    V2,
}

impl TokenVersion {
    /// Claim value for `ver`.
    #[must_use]
    pub const fn as_claim(self) -> &'static str {
        match self {
            Self::V1 => "1.0",
            Self::V2 => "2.0",
        }
    }
}

/// Entra `idtyp` claim distinguishing app-only tokens from delegated user tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityType {
    /// Application / service principal / managed-identity token (`idtyp: "app"`).
    App,
    /// Delegated user token (`idtyp: "user"`).
    User,
}

impl IdentityType {
    /// Claim value for `idtyp`.
    #[must_use]
    pub const fn as_claim(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::User => "user",
        }
    }
}

/// Standard Entra RS256 JWT header.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtHeader {
    pub alg: String,
    pub typ: String,
    pub kid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub x5t: Option<String>,
}

/// Entra ID access token payload covering MISE 2.x and strict RS256 validators.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntraClaims {
    pub aud: String,
    pub iss: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub tid: String,
    pub oid: String,
    pub sub: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub azp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub azpacr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub appid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idtyp: Option<String>,
    pub ver: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scp: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(
        default,
        rename = "_claim_names",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub claim_names: BTreeMap<String, String>,
    #[serde(
        default,
        rename = "_claim_sources",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub claim_sources: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub xms_cc: Vec<String>,
    pub uti: String,
    pub rh: String,
}

/// Applies Entra group overage semantics: embeds `groups` directly when `groups.len() <= threshold`,
/// or emits `_claim_names`/`_claim_sources` pointing at `member_of_endpoint` when exceeded.
pub fn apply_group_overage(
    claims: &mut EntraClaims,
    groups: Vec<String>,
    threshold: usize,
    member_of_endpoint: &str,
) {
    if groups.len() <= threshold {
        claims.groups = groups;
        claims.claim_names.clear();
        claims.claim_sources.clear();
    } else {
        claims.groups.clear();
        claims
            .claim_names
            .insert("groups".to_owned(), "src1".to_owned());
        claims.claim_sources.insert(
            "src1".to_owned(),
            serde_json::json!({ "endpoint": member_of_endpoint }),
        );
    }
}

/// OIDC ID token payload (`openid` scope) emitted alongside access tokens in interactive flows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdTokenClaims {
    pub aud: String,
    pub iss: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub tid: String,
    pub oid: String,
    pub sub: String,
    pub ver: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub uti: String,
    pub rh: String,
}

/// Computes the OIDC Core §3.3.2.11 `at_hash` for `RS256` (base64url of left-most 128 bits of SHA-256).
#[must_use]
pub fn compute_at_hash(access_token: &str) -> String {
    let hash = digest::digest(&digest::SHA256, access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&hash.as_ref()[..16])
}

/// Mints a signed `RS256` OIDC ID token using `key`.
///
/// # Errors
///
/// Returns [`OidcError`] if JSON serialization or `ring` RS256 signing fails.
pub fn mint_rs256_id_token(
    key: &RsaSigningKey,
    claims: &IdTokenClaims,
) -> Result<MintedJwt, OidcError> {
    let header = JwtHeader {
        alg: "RS256".to_owned(),
        typ: "JWT".to_owned(),
        kid: key.kid().to_owned(),
        x5t: Some(key.x5t().to_owned()),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = key.sign_rs256(signing_input.as_bytes())?;
    let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig));
    let digest = digest::digest(&digest::SHA256, token.as_bytes());
    let mut sha256 = String::from("sha256:");
    for b in &digest.as_ref()[..8] {
        use fmt::Write as _;
        let _ = write!(&mut sha256, "{b:02x}");
    }
    let audit = TokenAudit {
        sha256,
        kid: key.kid().to_owned(),
        iss: claims.iss.clone(),
        aud: claims.aud.clone(),
        tid: claims.tid.clone(),
        oid: claims.oid.clone(),
        azp: None,
        idtyp: Some(IdentityType::User.as_claim().to_owned()),
        exp: claims.exp,
        nbf: claims.nbf,
        roles: claims.roles.clone(),
    };
    Ok(MintedJwt { token, audit })
}

/// Safe non-secret audit record for logging or telemetry (never contains raw JWT segments).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct TokenAudit {
    pub sha256: String,
    pub kid: String,
    pub iss: String,
    pub aud: String,
    pub tid: String,
    pub oid: String,
    pub azp: Option<String>,
    pub idtyp: Option<String>,
    pub exp: i64,
    pub nbf: i64,
    pub roles: Vec<String>,
}

/// Redacted wrapper around a signed compact JWT string.
#[derive(Clone)]
pub struct MintedJwt {
    token: String,
    audit: TokenAudit,
}

impl fmt::Debug for MintedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MintedJwt")
            .field("token", &"<redacted>")
            .field("audit", &self.audit)
            .finish()
    }
}

impl MintedJwt {
    /// Returns the compact JWS string for placing in a token response body.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.token
    }

    /// Consumes the wrapper and returns the compact JWS string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.token
    }

    /// Safe metadata summary for logging and diagnostics.
    #[must_use]
    pub fn audit(&self) -> &TokenAudit {
        &self.audit
    }
}

/// Mints a signed `RS256` compact JWT using `key`.
///
/// # Errors
///
/// Returns [`OidcError`] if JSON serialization or `ring` RS256 signing fails.
pub fn mint_rs256_jwt(key: &RsaSigningKey, claims: &EntraClaims) -> Result<MintedJwt, OidcError> {
    let header = JwtHeader {
        alg: "RS256".to_owned(),
        typ: "JWT".to_owned(),
        kid: key.kid().to_owned(),
        x5t: Some(key.x5t().to_owned()),
    };
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let claims_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims)?);
    let signing_input = format!("{header_b64}.{claims_b64}");
    let sig = key.sign_rs256(signing_input.as_bytes())?;
    let token = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig));
    let digest = digest::digest(&digest::SHA256, token.as_bytes());
    let mut sha256 = String::from("sha256:");
    for b in &digest.as_ref()[..8] {
        use fmt::Write as _;
        let _ = write!(&mut sha256, "{b:02x}");
    }
    let audit = TokenAudit {
        sha256,
        kid: key.kid().to_owned(),
        iss: claims.iss.clone(),
        aud: claims.aud.clone(),
        tid: claims.tid.clone(),
        oid: claims.oid.clone(),
        azp: claims.azp.clone().or_else(|| claims.appid.clone()),
        idtyp: claims.idtyp.clone(),
        exp: claims.exp,
        nbf: claims.nbf,
        roles: claims.roles.clone(),
    };
    Ok(MintedJwt { token, audit })
}

/// Standard OpenID Connect UserInfo response (`/{tenant}/oidc/userinfo`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserInfoResponse {
    pub sub: String,
    pub oid: String,
    pub tid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upn: Option<String>,
}

/// Verifies an `RS256` compact JWT against a set of public [`RsaJwk`]s and returns the raw
/// decoded JSON payload alongside the verified [`JwtHeader`].
///
/// Enforces `alg == "RS256"` and rejects `none`, symmetric, or mismatched algorithms.
///
/// # Errors
///
/// Returns [`OidcError`] if the token is malformed, exceeds [`MAX_JWT_BYTES`], or fails signature
/// verification.
pub fn verify_rs256_raw(
    token: &str,
    keys: &[&RsaJwk],
) -> Result<(JwtHeader, serde_json::Value), OidcError> {
    if token.is_empty() || token.len() > MAX_JWT_BYTES {
        return Err(OidcError::MalformedJwt("token length out of bounds"));
    }
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(OidcError::MalformedJwt("expected 3 JWS segments"));
    };

    let header_bytes = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| OidcError::InvalidBase64)?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)?;
    if header.alg != "RS256" {
        return Err(OidcError::InvalidSignature);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| OidcError::InvalidBase64)?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    let matched = keys
        .iter()
        .filter(|k| k.kid == header.kid)
        .any(|k| verify_rs256_jwk(k, signing_input.as_bytes(), &sig_bytes).is_ok());
    if !matched {
        return Err(OidcError::InvalidSignature);
    }

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| OidcError::InvalidBase64)?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)?;
    Ok((header, claims))
}

/// Verifies an `RS256` compact JWT against a set of public [`RsaJwk`]s.
///
/// Enforces `alg == "RS256"` and rejects `none`, symmetric, or mismatched algorithms.
///
/// # Errors
///
/// Returns [`OidcError`] if the token is malformed, exceeds [`MAX_JWT_BYTES`], or fails signature
/// verification.
pub fn verify_rs256_jwt(
    token: &str,
    keys: &[&RsaJwk],
) -> Result<(JwtHeader, EntraClaims), OidcError> {
    let (header, raw_claims) = verify_rs256_raw(token, keys)?;
    let claims: EntraClaims = serde_json::from_value(raw_claims)?;
    Ok((header, claims))
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn mints_and_verifies_entra_v2_token_and_redacts_debug() {
        let key = RsaSigningKey::generate().expect("key");
        let jwk = key.to_jwk(None);
        let claims = EntraClaims {
            aud: "4b747966-149a-46f6-9002-10d31530f106".to_owned(),
            iss: "https://azguard/72f988bf-86f1-41af-91ab-2d7cd011db47/v2.0".to_owned(),
            iat: 1_700_000_000,
            nbf: 1_700_000_000,
            exp: 1_700_003_600,
            tid: "72f988bf-86f1-41af-91ab-2d7cd011db47".to_owned(),
            oid: "11111111-1111-4111-8111-111111111111".to_owned(),
            sub: "11111111-1111-4111-8111-111111111111".to_owned(),
            azp: Some("357ce9aa-b161-4be3-9f01-26c9536a5155".to_owned()),
            azpacr: Some("1".to_owned()),
            appid: Some("357ce9aa-b161-4be3-9f01-26c9536a5155".to_owned()),
            idtyp: Some("app".to_owned()),
            ver: TokenVersion::V2.as_claim().to_owned(),
            roles: vec!["Admin".to_owned()],
            scp: None,
            upn: None,
            name: None,
            preferred_username: None,
            email: None,
            groups: Vec::new(),
            claim_names: BTreeMap::new(),
            claim_sources: BTreeMap::new(),
            xms_cc: Vec::new(),
            uti: "test-uti".to_owned(),
            rh: "0.AZGUARD".to_owned(),
        };

        let minted = mint_rs256_jwt(&key, &claims).expect("mint");
        let dbg = format!("{minted:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains(minted.as_str()));

        let (hdr, decoded) = verify_rs256_jwt(minted.as_str(), &[&jwk]).expect("verify");
        assert_eq!(hdr.alg, "RS256");
        assert_eq!(hdr.kid, key.kid());
        assert_eq!(decoded, claims);

        let mut overage_claims = claims;
        apply_group_overage(
            &mut overage_claims,
            vec!["g1".to_owned(), "g2".to_owned(), "g3".to_owned()],
            2,
            "http://127.0.0.1:10050/v1.0/users/111/memberOf",
        );
        assert!(overage_claims.groups.is_empty());
        assert_eq!(
            overage_claims.claim_names.get("groups").map(String::as_str),
            Some("src1")
        );
        assert!(overage_claims.claim_sources.contains_key("src1"));
    }
}
