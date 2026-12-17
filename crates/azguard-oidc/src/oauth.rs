//! Entra OAuth 2.0 responses, App Service Managed Identity payloads, and `AADSTS*` errors.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// App Service Managed Identity API version accepted by Azure SDKs (`DefaultAzureCredential`).
pub const MANAGED_IDENTITY_API_VERSION: &str = "2019-08-01";
/// App Service Managed Identity path (`IDENTITY_ENDPOINT`).
pub const MANAGED_IDENTITY_PATH: &str = "/metadata/identity/oauth2/token";
/// Standard client-assertion type for `private_key_jwt` / federated workload identity.
pub const JWT_BEARER_CLIENT_ASSERTION_TYPE: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Standard Entra OAuth 2.0 token response (`POST /{tenant}/oauth2/v2.0/token`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenResponse {
    pub token_type: String,
    pub expires_in: i64,
    pub ext_expires_in: i64,
    pub access_token: String,
}

/// App Service Managed Identity response (`GET /metadata/identity/oauth2/token`).
///
/// Azure SDKs expect `expires_on` as a stringified Unix timestamp in seconds.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedIdentityResponse {
    pub access_token: String,
    pub expires_on: String,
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

    /// `AADSTS700016`: Application not found in directory.
    #[must_use]
    pub fn invalid_client(detail: &str, timestamp: String) -> Self {
        Self::aadsts("invalid_client", 700_016, detail, timestamp)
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
}

/// Constant-time byte comparison for client secrets and managed-identity headers.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    bool::from(a.ct_eq(b))
}

/// Extracts the target resource identifier from a v2 `scope` string (`<resource>/.default`).
#[must_use]
pub fn extract_resource_from_scope(scope: &str) -> Option<&str> {
    let first = scope.split_whitespace().next()?;
    let trimmed = first.strip_suffix("/.default").unwrap_or(first);
    let trimmed = trimmed.trim_end_matches('/');
    (!trimmed.is_empty()).then_some(trimmed)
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
}
