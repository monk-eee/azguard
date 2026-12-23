//! Entra ID v2.0/v1.0 OpenID Connect discovery, MSAL instance discovery and WS-Federation
//! metadata documents.

use serde::{Deserialize, Serialize};

/// Entra-compatible OpenID Connect provider metadata (`/.well-known/openid-configuration`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpenIdConfiguration {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub device_authorization_endpoint: String,
    pub jwks_uri: String,
    pub end_session_endpoint: String,
    pub userinfo_endpoint: String,
    pub token_endpoint_auth_methods_supported: Vec<String>,
    pub response_modes_supported: Vec<String>,
    pub response_types_supported: Vec<String>,
    pub subject_types_supported: Vec<String>,
    pub id_token_signing_alg_values_supported: Vec<String>,
    pub scopes_supported: Vec<String>,
    pub claims_supported: Vec<String>,
    pub request_uri_parameter_supported: bool,
    pub http_logout_supported: bool,
    pub frontchannel_logout_supported: bool,
    pub tenant_region_scope: String,
    pub cloud_instance_name: String,
    pub cloud_graph_host_name: String,
    pub msgraph_host: String,
}

impl OpenIdConfiguration {
    /// Builds an Entra v2.0 OpenID configuration document for `tenant_id`.
    #[must_use]
    pub fn v2(base_url: &str, tenant_id: &str) -> Self {
        let base = base_url.trim_end_matches('/');
        Self {
            issuer: format!("{base}/{tenant_id}/v2.0"),
            authorization_endpoint: format!("{base}/{tenant_id}/oauth2/v2.0/authorize"),
            token_endpoint: format!("{base}/{tenant_id}/oauth2/v2.0/token"),
            device_authorization_endpoint: format!("{base}/{tenant_id}/oauth2/v2.0/devicecode"),
            jwks_uri: format!("{base}/{tenant_id}/discovery/v2.0/keys"),
            end_session_endpoint: format!("{base}/{tenant_id}/oauth2/v2.0/logout"),
            userinfo_endpoint: format!("{base}/{tenant_id}/oidc/userinfo"),
            token_endpoint_auth_methods_supported: vec![
                "client_secret_post".to_owned(),
                "private_key_jwt".to_owned(),
                "client_secret_basic".to_owned(),
            ],
            response_modes_supported: vec![
                "query".to_owned(),
                "fragment".to_owned(),
                "form_post".to_owned(),
            ],
            response_types_supported: vec![
                "code".to_owned(),
                "id_token".to_owned(),
                "code id_token".to_owned(),
                "id_token token".to_owned(),
            ],
            subject_types_supported: vec!["pairwise".to_owned()],
            id_token_signing_alg_values_supported: vec!["RS256".to_owned()],
            scopes_supported: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "offline_access".to_owned(),
            ],
            claims_supported: vec![
                "sub",
                "iss",
                "aud",
                "exp",
                "iat",
                "nbf",
                "tid",
                "oid",
                "azp",
                "appid",
                "idtyp",
                "roles",
                "scp",
                "upn",
                "name",
                "preferred_username",
                "email",
                "ver",
                "uti",
                "rh",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            request_uri_parameter_supported: false,
            http_logout_supported: true,
            frontchannel_logout_supported: true,
            tenant_region_scope: "WW".to_owned(),
            cloud_instance_name: "azguard.local".to_owned(),
            cloud_graph_host_name: "graph.azguard.local".to_owned(),
            msgraph_host: "graph.azguard.local".to_owned(),
        }
    }

    /// Builds an Entra v1.0 OpenID configuration document for `tenant_id`.
    #[must_use]
    pub fn v1(base_url: &str, tenant_id: &str) -> Self {
        let base = base_url.trim_end_matches('/');
        let mut doc = Self::v2(base, tenant_id);
        doc.issuer = format!("{base}/{tenant_id}/");
        doc.authorization_endpoint = format!("{base}/{tenant_id}/oauth2/authorize");
        doc.token_endpoint = format!("{base}/{tenant_id}/oauth2/token");
        doc.device_authorization_endpoint = format!("{base}/{tenant_id}/oauth2/devicecode");
        doc.jwks_uri = format!("{base}/{tenant_id}/discovery/keys");
        doc.end_session_endpoint = format!("{base}/{tenant_id}/oauth2/logout");
        doc
    }
}

/// MSAL instance discovery metadata (`/common/discovery/instance`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstanceDiscoveryResponse {
    pub tenant_discovery_endpoint: String,
    #[serde(rename = "api-version")]
    pub api_version: String,
    pub metadata: Vec<InstanceMetadataEntry>,
}

/// One cloud alias entry in MSAL instance discovery metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstanceMetadataEntry {
    pub preferred_network: String,
    pub preferred_cache: String,
    pub aliases: Vec<String>,
}

impl InstanceDiscoveryResponse {
    /// Builds an instance discovery payload pointing at `host` and `tenant_id`.
    #[must_use]
    pub fn for_host(scheme: &str, host: &str, tenant_id: &str) -> Self {
        Self {
            tenant_discovery_endpoint: format!(
                "{scheme}://{host}/{tenant_id}/v2.0/.well-known/openid-configuration"
            ),
            api_version: "1.1".to_owned(),
            metadata: vec![InstanceMetadataEntry {
                preferred_network: host.to_owned(),
                preferred_cache: host.to_owned(),
                aliases: vec![host.to_owned()],
            }],
        }
    }
}

/// Builds the WS-Federation metadata document, the older format in which the Azure SQL engine
/// reads token-signing certificates. `certificates` are base64 DER, as in a JWK's `x5c`.
#[must_use]
pub fn federation_metadata(issuer: &str, certificates: &[String]) -> String {
    let issuer = issuer
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;");
    let keys: String = certificates
        .iter()
        .map(|certificate| {
            format!(
                "<KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
                 <X509Data><X509Certificate>{certificate}</X509Certificate></X509Data></KeyInfo></KeyDescriptor>"
            )
        })
        .collect();
    let role = |kind: &str| {
        format!(
            "<RoleDescriptor xsi:type=\"fed:{kind}\" \
             protocolSupportEnumeration=\"http://docs.oasis-open.org/wsfed/federation/200706\" \
             xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" \
             xmlns:fed=\"http://docs.oasis-open.org/wsfed/federation/200706\">{keys}</RoleDescriptor>"
        )
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><EntityDescriptor ID=\"_azguard\" entityID=\"{issuer}\" \
         xmlns=\"urn:oasis:names:tc:SAML:2.0:metadata\">{}{}<IDPSSODescriptor \
         protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">{keys}</IDPSSODescriptor></EntityDescriptor>",
        role("SecurityTokenServiceType"),
        role("ApplicationServiceType"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn federation_metadata_lists_every_certificate_and_escapes_the_issuer() {
        let certificates = ["AAAA".to_owned(), "BBBB".to_owned()];
        let xml = federation_metadata("https://a\"><x/>&/{tenantid}/", &certificates);
        for certificate in &certificates {
            let element = format!("<X509Certificate>{certificate}</X509Certificate>");
            assert_eq!(xml.matches(&element).count(), 3);
        }
        assert!(xml.contains("entityID=\"https://a&quot;>&lt;x/>&amp;/{tenantid}/\""));
        assert!(!xml.contains("  "));
    }

    #[test]
    fn discovery_includes_tenant_scoped_userinfo_endpoint() {
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let v2 = OpenIdConfiguration::v2("http://127.0.0.1:10050/", tid);
        assert_eq!(
            v2.userinfo_endpoint,
            format!("http://127.0.0.1:10050/{tid}/oidc/userinfo")
        );
        assert_eq!(v2.issuer, format!("http://127.0.0.1:10050/{tid}/v2.0"));

        let v1 = OpenIdConfiguration::v1("http://127.0.0.1:10050", tid);
        assert_eq!(
            v1.userinfo_endpoint,
            format!("http://127.0.0.1:10050/{tid}/oidc/userinfo")
        );
        assert_eq!(v1.issuer, format!("http://127.0.0.1:10050/{tid}/"));
    }
}
