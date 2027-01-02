//! Entra OAuth 2.0 responses, App Service Managed Identity payloads, and `AADSTS*` errors.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use uuid::Uuid;

/// App Service Managed Identity API version accepted by Azure SDKs (`DefaultAzureCredential`).
pub const MANAGED_IDENTITY_API_VERSION: &str = "2019-08-01";
/// Azure VM / AKS / Container Apps IMDS Managed Identity API version.
pub const IMDS_API_VERSION: &str = "2018-02-01";
/// App Service / IMDS Managed Identity path (`IDENTITY_ENDPOINT`).
pub const MANAGED_IDENTITY_PATH: &str = "/metadata/identity/oauth2/token";
/// Standard client-assertion type for `private_key_jwt` / federated workload identity.
pub const JWT_BEARER_CLIENT_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// Standard audience for AKS / Azure Workload Identity Federation assertions.
pub const WORKLOAD_IDENTITY_AUDIENCE: &str = "api://AzureADTokenExchange";
/// RFC 8628 Device Authorization grant type.
pub const DEVICE_CODE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// RFC 7523 / Entra On-Behalf-Of (OBO) JWT bearer grant type.
pub const OBO_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Azure SQL Database's application ID in every Entra tenant.
pub const AZURE_SQL_APP_ID: &str = "022907d3-0f1b-48f7-badc-1ba6abab6d66";
/// Audience Entra puts in access tokens for Azure SQL Database.
pub const AZURE_SQL_AUDIENCE: &str = "https://database.windows.net/";

/// Whether `resource` names Azure SQL Database. Entra issues v1.0 tokens for it whichever
/// endpoint the client calls, and the SQL engine refuses v2.0 tokens.
#[must_use]
pub fn is_azure_sql(resource: &str) -> bool {
    resource.eq_ignore_ascii_case(AZURE_SQL_APP_ID)
        || resource
            .trim_end_matches('/')
            .eq_ignore_ascii_case(AZURE_SQL_AUDIENCE.trim_end_matches('/'))
}

/// Microsoft Graph's application ID in every Entra tenant.
pub const GRAPH_APP_ID: &str = "00000003-0000-0000-c000-000000000000";
/// Microsoft Graph's address, which Entra also uses as a token audience.
pub const GRAPH_AUDIENCE: &str = "https://graph.microsoft.com";
/// Azure Cache for Redis's application ID in every Entra tenant.
pub const AZURE_REDIS_APP_ID: &str = "acca5fbb-b7e4-4009-81f1-37e38fd66d78";
/// Address clients ask Entra for when they sign in to Azure Cache for Redis.
pub const AZURE_REDIS_RESOURCE: &str = "https://redis.azure.com";

/// First-party Azure resource APIs, as application ID and address. Their apps leave
/// `accessTokenAcceptedVersion` unset, so Entra gives them v1.0 access tokens from every endpoint.
const FIRST_PARTY_V1_RESOURCES: [(&str, &str); 8] = [
    (AZURE_SQL_APP_ID, AZURE_SQL_AUDIENCE),
    (
        "e406a681-f3d4-42a8-90b6-c2b029497af1",
        "https://storage.azure.com",
    ),
    (
        "cfa8b339-82a2-471a-a3c9-0fc0be7a4093",
        "https://vault.azure.net",
    ),
    (
        "80369ed6-5f11-4dd9-bef3-692475845e77",
        "https://servicebus.azure.net",
    ),
    (AZURE_REDIS_APP_ID, AZURE_REDIS_RESOURCE),
    (
        "797f4846-ba00-4fd7-ba43-dac1f8f63013",
        "https://management.azure.com",
    ),
    (
        "797f4846-ba00-4fd7-ba43-dac1f8f63013",
        "https://management.core.windows.net",
    ),
    (GRAPH_APP_ID, GRAPH_AUDIENCE),
];

/// The application ID of the first-party Azure resource `resource` names, by ID or address, if
/// Entra gives that resource v1.0 access tokens. Azure SQL Database, Storage, Key Vault, Service
/// Bus, Cache for Redis, Resource Manager and Microsoft Graph are covered.
#[must_use]
pub fn first_party_v1_app_id(resource: &str) -> Option<&'static str> {
    let address = resource.trim_end_matches('/');
    FIRST_PARTY_V1_RESOURCES
        .iter()
        .find(|(app_id, uri)| {
            resource.eq_ignore_ascii_case(app_id)
                || address.eq_ignore_ascii_case(uri.trim_end_matches('/'))
        })
        .map(|(app_id, _)| *app_id)
}

/// Entra v1.0 token response (`POST /{tenant}/oauth2/token`), which sends numbers as strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct V1TokenResponse {
    pub token_type: String,
    pub expires_in: String,
    pub ext_expires_in: String,
    pub expires_on: String,
    pub not_before: String,
    pub resource: String,
    pub access_token: String,
}

/// Standard Entra OAuth 2.0 token response (`POST /{tenant}/oauth2/v2.0/token`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token_type: String,
    pub expires_in: i64,
    pub ext_expires_in: i64,
    pub access_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
}

/// Entra Device Code authorization response (`POST /{tenant}/oauth2/v2.0/devicecode`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceAuthorizationResponse {
    pub user_code: String,
    pub device_code: String,
    pub verification_uri: String,
    pub expires_in: i64,
    pub interval: i64,
    pub message: String,
}

/// App Service / IMDS Managed Identity response (`GET /metadata/identity/oauth2/token`).
///
/// Azure SDKs expect `expires_on` as a stringified Unix timestamp in seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedIdentityResponse {
    pub access_token: String,
    pub expires_on: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_in: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    pub resource: String,
    pub token_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

/// Entra-shaped OAuth 2.0 error payload carrying an `AADSTS*` error code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthErrorBody {
    pub error: String,
    pub error_description: String,
    pub error_codes: Vec<u32>,
    pub timestamp: String,
    pub trace_id: String,
    pub correlation_id: String,
}

impl OAuthErrorBody {
    /// Builds an Entra `AADSTS*` error body with generated trace and correlation IDs.
    #[must_use]
    pub fn aadsts(error: &str, code: u32, detail: &str, timestamp: String) -> Self {
        let trace_id = Uuid::new_v4().to_string();
        let correlation_id = Uuid::new_v4().to_string();
        Self {
            error: error.to_owned(),
            error_description: format!(
                "AADSTS{code}: {detail}\r\nTrace ID: {trace_id}\r\nCorrelation ID: {correlation_id}\r\nTimestamp: {timestamp}"
            ),
            error_codes: vec![code],
            timestamp,
            trace_id,
            correlation_id,
        }
    }

    /// `AADSTS700016`: Application not found in directory (Entra returns HTTP 400 `unauthorized_client`).
    #[must_use]
    pub fn invalid_client(detail: &str, timestamp: String) -> Self {
        Self::aadsts("unauthorized_client", 700_016, detail, timestamp)
    }

    /// `AADSTS7000216`: Missing `client_secret` or `client_assertion` on confidential client token request (Entra returns HTTP 401 `invalid_client`).
    #[must_use]
    pub fn missing_client_credential(timestamp: String) -> Self {
        Self::aadsts(
            "invalid_client",
            7_000_216,
            "The request body must contain one of the following parameters: 'client_secret' or 'client_assertion'.",
            timestamp,
        )
    }

    /// `AADSTS7000215`: Invalid client secret provided.
    #[must_use]
    pub fn invalid_client_secret(timestamp: String) -> Self {
        Self::aadsts(
            "invalid_client",
            7_000_215,
            "Invalid client secret provided.",
            timestamp,
        )
    }

    /// `AADSTS700027`: Client assertion failed signature or claim verification.
    #[must_use]
    pub fn invalid_client_assertion(detail: &str, timestamp: String) -> Self {
        Self::aadsts("invalid_client", 700_027, detail, timestamp)
    }

    /// `AADSTS70003`: Unsupported `grant_type`.
    #[must_use]
    pub fn unsupported_grant_type(grant_type: &str, timestamp: String) -> Self {
        Self::aadsts(
            "unsupported_grant_type",
            70_003,
            &format!("Unsupported grant_type '{grant_type}'."),
            timestamp,
        )
    }

    /// `AADSTS900144`: Missing required form or query parameter.
    #[must_use]
    pub fn missing_parameter(param: &str, timestamp: String) -> Self {
        Self::aadsts(
            "invalid_request",
            900_144,
            &format!("The request body must contain the following parameter: '{param}'."),
            timestamp,
        )
    }

    /// `AADSTS90002`: Tenant not found.
    #[must_use]
    pub fn tenant_not_found(tenant: &str, timestamp: String) -> Self {
        Self::aadsts(
            "invalid_request",
            90_002,
            &format!("Tenant '{tenant}' not found."),
            timestamp,
        )
    }

    /// `AADSTS500011`: Target resource / scope not found.
    #[must_use]
    pub fn resource_not_found(resource: &str, timestamp: String) -> Self {
        Self::aadsts(
            "invalid_scope",
            500_011,
            &format!("The resource principal named '{resource}' was not found in the tenant."),
            timestamp,
        )
    }

    /// `AADSTS70000`: Invalid, expired, or replayed authorization code or refresh token.
    #[must_use]
    pub fn invalid_grant(detail: &str, timestamp: String) -> Self {
        Self::aadsts("invalid_grant", 70_000, detail, timestamp)
    }

    /// `AADSTS70016`: Device code authorization pending user interaction.
    #[must_use]
    pub fn authorization_pending(timestamp: String) -> Self {
        Self::aadsts(
            "authorization_pending",
            70_016,
            "OAuth 2.0 device flow error. Authorization is pending. Continue polling.",
            timestamp,
        )
    }

    /// `AADSTS70019`: Device code expired before approval.
    #[must_use]
    pub fn expired_token(timestamp: String) -> Self {
        Self::aadsts(
            "expired_token",
            70_019,
            "Verification code expired.",
            timestamp,
        )
    }

    /// `AADSTS65004`: User declined consent or denied device-code sign-in.
    #[must_use]
    pub fn access_denied(detail: &str, timestamp: String) -> Self {
        Self::aadsts("access_denied", 65_004, detail, timestamp)
    }

    /// `AADSTS50013`: Assertion failed signature, audience, or lifetime validation in OBO.
    #[must_use]
    pub fn invalid_obo_assertion(detail: &str, timestamp: String) -> Self {
        Self::aadsts("invalid_grant", 50_013, detail, timestamp)
    }

    /// `AADSTS50076`: Continuous Access Evaluation (CAE) revocation or step-up required.
    #[must_use]
    pub fn interaction_required_cae(detail: &str, timestamp: String) -> Self {
        Self::aadsts("interaction_required", 50_076, detail, timestamp)
    }

    /// `AADSTS65001`: The user or administrator has not consented to use the application.
    #[must_use]
    pub fn consent_required(detail: &str, timestamp: String) -> Self {
        Self::aadsts("invalid_grant", 65_001, detail, timestamp)
    }
}

/// Formats an Entra Continuous Access Evaluation (CAE) `WWW-Authenticate` Bearer challenge header.
#[must_use]
pub fn cae_www_authenticate_header(authorization_uri: &str, not_before_secs: i64) -> String {
    let challenge_json = serde_json::json!({
        "access_token": {
            "nbf": {
                "essential": true,
                "value": not_before_secs.to_string()
            }
        }
    });
    let claims_b64 = URL_SAFE_NO_PAD.encode(challenge_json.to_string().as_bytes());
    format!(
        "Bearer realm=\"\", authorization_uri=\"{authorization_uri}\", error=\"insufficient_claims\", claims=\"{claims_b64}\""
    )
}

/// Constant-time byte comparison for client secrets and managed-identity headers.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    bool::from(a.ct_eq(b))
}

/// Lowercase hexadecimal SHA-256 hash used to persist opaque grant secrets without plaintext.
#[must_use]
pub fn sha256_hex(input: &str) -> String {
    let hash = digest::digest(&digest::SHA256, input.as_bytes());
    let mut out = String::with_capacity(64);
    for b in hash.as_ref() {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Validates an RFC 7636 PKCE `S256` `code_verifier` against `code_challenge`.
#[must_use]
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    let valid_len = (43..=128).contains(&verifier.len());
    let valid_chars = verifier
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    if !valid_len || !valid_chars || challenge.is_empty() {
        return false;
    }
    let hash = digest::digest(&digest::SHA256, verifier.as_bytes());
    let computed = URL_SAFE_NO_PAD.encode(hash.as_ref());
    constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

/// Extracts the target resource identifier from a v2 `scope` string (`<resource>/.default`).
#[must_use]
pub fn extract_resource_from_scope(scope: &str) -> Option<&str> {
    let first = scope.split_whitespace().next()?;
    let trimmed = first.strip_suffix("/.default").unwrap_or(first);
    let trimmed = trimmed.trim_end_matches('/');
    (!trimmed.is_empty()).then_some(trimmed)
}

/// The resource a `scope` or `resource` parameter names, as the client wrote it. Only the
/// `/.default` suffix goes, so `https://redis.azure.com//.default` names `https://redis.azure.com/`.
/// A v1.0 access token's `aud` is this string.
#[must_use]
pub fn requested_resource(scope: &str) -> Option<&str> {
    let first = scope.split_whitespace().next()?;
    let resource = first.strip_suffix("/.default").unwrap_or(first);
    (!resource.trim_end_matches('/').is_empty()).then_some(resource)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_scopes_and_compares_secrets_constant_time() {
        assert_eq!(
            extract_resource_from_scope("4b747966-149a-46f6-9002-10d31530f106/.default"),
            Some("4b747966-149a-46f6-9002-10d31530f106")
        );
        assert_eq!(
            extract_resource_from_scope("api://4b747966-149a-46f6-9002-10d31530f106/.default"),
            Some("api://4b747966-149a-46f6-9002-10d31530f106")
        );
        assert_eq!(
            extract_resource_from_scope("https://storage.azure.com/.default"),
            Some("https://storage.azure.com")
        );
        assert_eq!(
            requested_resource("https://redis.azure.com//.default"),
            Some("https://redis.azure.com/")
        );
        assert_eq!(
            requested_resource("https://redis.azure.com/"),
            Some("https://redis.azure.com/")
        );
        assert_eq!(requested_resource("//.default"), None);
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret-123", b"short"));
    }

    #[test]
    fn formats_aadsts_error_payload() {
        let err = OAuthErrorBody::invalid_client_secret("2026-12-18T00:00:00Z".to_owned());
        assert_eq!(err.error, "invalid_client");
        assert_eq!(err.error_codes, vec![7_000_215]);
        assert!(err.error_description.starts_with("AADSTS7000215:"));
    }

    #[test]
    fn verifies_pkce_s256_and_hashes_grants() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert!(verify_pkce_s256(verifier, challenge));
        assert!(!verify_pkce_s256(
            "wrong-verifier-with-enough-length-0123456789012",
            challenge
        ));
        assert!(!verify_pkce_s256("too-short", challenge));
        assert_eq!(sha256_hex("abc").len(), 64);
    }
}
