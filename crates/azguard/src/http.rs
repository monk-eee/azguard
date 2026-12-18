//! Entra ID OIDC discovery, RS256 JWKS, OAuth 2.0 token, and App Service Managed Identity HTTP router.

use crate::faults::maybe_inject_http_fault;
use crate::graph_shim::{graph_me, graph_user_member_of};
use crate::http_grants::{
    device_code_post, handle_authorization_code_grant, handle_device_code_grant,
    handle_refresh_token_grant,
};
use crate::http_obo::handle_obo_grant;
use crate::login_ui::{
    authorize_get, authorize_post, device_page_get, device_page_post, logout_get,
};
use crate::store::{ApplicationRecord, GuardStore, TenantRecord};
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::routing::{get, post};
use azguard_oidc::claims::{EntraClaims, IdentityType, TokenVersion, mint_rs256_jwt};
use azguard_oidc::discovery::{InstanceDiscoveryResponse, OpenIdConfiguration};
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{
    DEVICE_CODE_GRANT_TYPE, JWT_BEARER_CLIENT_ASSERTION_TYPE, MANAGED_IDENTITY_API_VERSION,
    MANAGED_IDENTITY_PATH, ManagedIdentityResponse, OAuthErrorBody, OBO_GRANT_TYPE, TokenResponse,
    constant_time_eq, extract_resource_from_scope,
};
use azuniverse_clock::Clock;
use azuniverse_faults::Faults;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use uuid::Uuid;

/// Hard cap on OAuth 2.0 token form bodies (64 KiB).
const MAX_TOKEN_BODY_BYTES: usize = 64 * 1024;
const CONTENT_TYPE_JSON: &str = "application/json; charset=utf-8";

/// Shared HTTP router state for port `10050` (or `--port 443` in FSTOP containers).
#[derive(Clone)]
pub struct HttpState {
    pub store: GuardStore,
    pub clock: Arc<dyn Clock>,
    pub default_base_url: String,
    pub managed_identity_secret: Option<String>,
    pub managed_identity_roles: Vec<String>,
    pub graph_shim: bool,
    pub faults: Option<Arc<Faults>>,
}

/// Builds the Axum router serving Entra OIDC, JWKS, OAuth 2.0 token, and Managed Identity routes.
pub fn build_http_router(state: HttpState) -> Router {
    let graph_enabled = state.graph_shim;
    let mut router = Router::new()
        .route("/common/discovery/instance", get(instance_discovery))
        .route(
            "/{tenant}/v2.0/.well-known/openid-configuration",
            get(openid_config_v2),
        )
        .route(
            "/{tenant}/.well-known/openid-configuration",
            get(openid_config_v1),
        )
        .route("/{tenant}/discovery/v2.0/keys", get(jwks_v2))
        .route("/{tenant}/discovery/keys", get(jwks_v1))
        .route(
            "/{tenant}/oauth2/v2.0/authorize",
            get(authorize_get).post(authorize_post),
        )
        .route(
            "/{tenant}/oauth2/authorize",
            get(authorize_get).post(authorize_post),
        )
        .route("/{tenant}/oauth2/v2.0/token", post(token_v2))
        .route("/{tenant}/oauth2/token", post(token_v1))
        .route("/{tenant}/oauth2/v2.0/devicecode", post(device_code_post))
        .route("/{tenant}/oauth2/devicecode", post(device_code_post))
        .route("/{tenant}/oauth2/v2.0/logout", get(logout_get))
        .route("/{tenant}/oauth2/logout", get(logout_get))
        .route("/device", get(device_page_get).post(device_page_post))
        .route(MANAGED_IDENTITY_PATH, get(managed_identity_token));
    if graph_enabled {
        router = router
            .route("/v1.0/me", get(graph_me))
            .route("/v1.0/users/{id}/memberOf", get(graph_user_member_of))
            .route(
                "/v1.0/users/{id}/transitiveMemberOf",
                get(graph_user_member_of),
            );
    }
    router.with_state(state)
}

pub(crate) fn resolve_base_url(state: &HttpState, headers: &HeaderMap) -> String {
    let scheme = if state.default_base_url.starts_with("https://") {
        "https"
    } else {
        "http"
    };
    if let Some(host) = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .filter(|h| !h.is_empty() && !h.chars().any(char::is_whitespace))
    {
        return format!("{scheme}://{host}");
    }
    state.default_base_url.clone()
}

pub(crate) fn now_iso(clock: &dyn Clock) -> String {
    format!("{}Z", clock.now_millis() / 1000)
}

pub(crate) fn now_secs(clock: &dyn Clock) -> i64 {
    clock.now_millis() / 1000
}

async fn instance_discovery(State(state): State<HttpState>, headers: HeaderMap) -> Response<Body> {
    if let Some(fault) =
        maybe_inject_http_fault(state.faults.as_ref(), "GET", "/common/discovery/instance").await
    {
        return fault;
    }
    let base = resolve_base_url(&state, &headers);
    let (scheme, host) = base
        .split_once("://")
        .unwrap_or(("http", "127.0.0.1:10050"));
    let tenant_id = match state.store.resolve_tenant("common").await {
        Ok(Some(t)) => t.tenant_id,
        _ => crate::store::DEFAULT_TENANT_ID.to_owned(),
    };
    json_response(
        StatusCode::OK,
        &InstanceDiscoveryResponse::for_host(scheme, host, &tenant_id),
    )
}

async fn openid_config_v2(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    openid_config(state, tenant, headers, TokenVersion::V2).await
}

async fn openid_config_v1(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    openid_config(state, tenant, headers, TokenVersion::V1).await
}

async fn openid_config(
    state: HttpState,
    tenant: String,
    headers: HeaderMap,
    version: TokenVersion,
) -> Response<Body> {
    let path = match version {
        TokenVersion::V2 => format!("/{tenant}/v2.0/.well-known/openid-configuration"),
        TokenVersion::V1 => format!("/{tenant}/.well-known/openid-configuration"),
    };
    if let Some(fault) = maybe_inject_http_fault(state.faults.as_ref(), "GET", &path).await {
        return fault;
    }
    let resolved = match state.store.resolve_tenant(&tenant).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::tenant_not_found(&tenant, now_iso(state.clock.as_ref())),
            );
        }
        Err(_) => return internal_error(),
    };
    let base = resolve_base_url(&state, &headers);
    let doc = match version {
        TokenVersion::V2 => OpenIdConfiguration::v2(&base, &resolved.tenant_id),
        TokenVersion::V1 => OpenIdConfiguration::v1(&base, &resolved.tenant_id),
    };
    json_response(StatusCode::OK, &doc)
}

async fn jwks_v2(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    serve_jwks(state, tenant, headers, TokenVersion::V2).await
}

async fn jwks_v1(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    serve_jwks(state, tenant, headers, TokenVersion::V1).await
}

async fn serve_jwks(
    state: HttpState,
    tenant: String,
    headers: HeaderMap,
    version: TokenVersion,
) -> Response<Body> {
    let path = match version {
        TokenVersion::V2 => format!("/{tenant}/discovery/v2.0/keys"),
        TokenVersion::V1 => format!("/{tenant}/discovery/keys"),
    };
    if let Some(fault) = maybe_inject_http_fault(state.faults.as_ref(), "GET", &path).await {
        return fault;
    }
    let resolved_tenant = match state.store.resolve_tenant(&tenant).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::tenant_not_found(&tenant, now_iso(state.clock.as_ref())),
            );
        }
        Err(_) => return internal_error(),
    };
    let Ok(entries) = state.store.load_keys().await else {
        return internal_error();
    };
    let base = resolve_base_url(&state, &headers);
    let issuer = match version {
        TokenVersion::V2 => format!("{base}/{}/v2.0", resolved_tenant.tenant_id),
        TokenVersion::V1 => format!("{base}/{}/", resolved_tenant.tenant_id),
    };
    let keys = entries
        .into_iter()
        .map(|entry| entry.key.to_jwk(Some(issuer.clone())))
        .collect();
    json_response(StatusCode::OK, &JwksDocument { keys })
}

async fn token_v2(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    handle_token(state, tenant, headers, body, TokenVersion::V2).await
}

async fn token_v1(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    handle_token(state, tenant, headers, body, TokenVersion::V1).await
}

async fn handle_token(
    state: HttpState,
    tenant_seg: String,
    headers: HeaderMap,
    body: Body,
    endpoint_version: TokenVersion,
) -> Response<Body> {
    let path = match endpoint_version {
        TokenVersion::V2 => format!("/{tenant_seg}/oauth2/v2.0/token"),
        TokenVersion::V1 => format!("/{tenant_seg}/oauth2/token"),
    };
    if let Some(fault) = maybe_inject_http_fault(state.faults.as_ref(), "POST", &path).await {
        return fault;
    }

    let Ok(bytes) = to_bytes(body, MAX_TOKEN_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &OAuthErrorBody::aadsts(
                "invalid_request",
                900_144,
                "Request body exceeds 64 KiB limit.",
                now_iso(state.clock.as_ref()),
            ),
        );
    };
    let form = parse_form_urlencoded(&bytes);

    let tenant = match state.store.resolve_tenant(&tenant_seg).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::tenant_not_found(&tenant_seg, now_iso(state.clock.as_ref())),
            );
        }
        Err(_) => return internal_error(),
    };

    let Some(grant_type) = form.get("grant_type").map(String::as_str) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("grant_type", now_iso(state.clock.as_ref())),
        );
    };
    let (basic_id, basic_secret) = extract_basic_auth(&headers);
    match grant_type {
        "client_credentials" => {}
        "authorization_code" => {
            return handle_authorization_code_grant(
                &state,
                &tenant,
                &headers,
                &form,
                basic_id.as_deref(),
                basic_secret.as_deref(),
            )
            .await;
        }
        "refresh_token" => {
            return handle_refresh_token_grant(
                &state,
                &tenant,
                &headers,
                &form,
                basic_id.as_deref(),
            )
            .await;
        }
        DEVICE_CODE_GRANT_TYPE => {
            return handle_device_code_grant(&state, &tenant, &headers, &form).await;
        }
        OBO_GRANT_TYPE => {
            return handle_obo_grant(
                &state,
                &tenant,
                &headers,
                &form,
                basic_id.as_deref(),
                basic_secret.as_deref(),
            )
            .await;
        }
        other => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::unsupported_grant_type(other, now_iso(state.clock.as_ref())),
            );
        }
    }
    let client_id = form
        .get("client_id")
        .map(String::as_str)
        .or(basic_id.as_deref());
    let Some(client_id) = client_id.filter(|c| !c.is_empty()) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("client_id", now_iso(state.clock.as_ref())),
        );
    };

    let has_assertion = form.get("client_assertion").is_some_and(|a| !a.is_empty());
    let has_secret = form
        .get("client_secret")
        .map(String::as_str)
        .or(basic_secret.as_deref())
        .is_some_and(|s| !s.is_empty());
    if !has_assertion && !has_secret {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::missing_client_credential(now_iso(state.clock.as_ref())),
        );
    }

    let caller = match state
        .store
        .find_application(&tenant.tenant_id, client_id)
        .await
    {
        Ok(Some(app)) => app,
        Ok(None) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::invalid_client(
                    &format!(
                        "Application with identifier '{client_id}' was not found in the directory."
                    ),
                    now_iso(state.clock.as_ref()),
                ),
            );
        }
        Err(_) => return internal_error(),
    };

    if let Some(assertion) = form.get("client_assertion").filter(|a| !a.is_empty()) {
        let assertion_type = form
            .get("client_assertion_type")
            .map(String::as_str)
            .unwrap_or_default();
        if assertion_type != JWT_BEARER_CLIENT_ASSERTION_TYPE {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::invalid_client_assertion(
                    "Invalid client_assertion_type.",
                    now_iso(state.clock.as_ref()),
                ),
            );
        }
        if let Err(err_body) = verify_client_assertion(&state, &caller, assertion).await {
            return json_response(StatusCode::UNAUTHORIZED, err_body.as_ref());
        }
    } else {
        let provided_secret = form
            .get("client_secret")
            .map(String::as_str)
            .or(basic_secret.as_deref());
        let Some(expected_secret) = caller.client_secret.as_deref() else {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::invalid_client_secret(now_iso(state.clock.as_ref())),
            );
        };
        let Some(provided_secret) = provided_secret else {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::missing_parameter("client_secret", now_iso(state.clock.as_ref())),
            );
        };
        if !constant_time_eq(provided_secret.as_bytes(), expected_secret.as_bytes()) {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::invalid_client_secret(now_iso(state.clock.as_ref())),
            );
        }
    }

    let raw_target = match endpoint_version {
        TokenVersion::V2 => form
            .get("scope")
            .and_then(|s| extract_resource_from_scope(s))
            .map(str::to_owned),
        TokenVersion::V1 => form
            .get("resource")
            .or_else(|| form.get("scope"))
            .and_then(|s| extract_resource_from_scope(s))
            .map(str::to_owned),
    };
    let Some(target) = raw_target else {
        let missing = if endpoint_version == TokenVersion::V2 {
            "scope"
        } else {
            "resource"
        };
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter(missing, now_iso(state.clock.as_ref())),
        );
    };

    let resource_app = match state
        .store
        .find_application(&tenant.tenant_id, &target)
        .await
    {
        Ok(app) => app,
        Err(_) => return internal_error(),
    };
    let (aud, token_version, roles) = match resource_app {
        Some(res_app) => {
            let (roles, _) = match state
                .store
                .roles_and_scopes_for(&tenant.tenant_id, &res_app.client_id, &caller.object_id)
                .await
            {
                Ok(pair) => pair,
                Err(_) => return internal_error(),
            };
            let aud = if target.starts_with("api://") {
                target.clone()
            } else {
                res_app.client_id
            };
            (aud, res_app.access_token_version, roles)
        }
        None => (target.clone(), endpoint_version, Vec::new()),
    };

    let base = resolve_base_url(&state, &headers);
    let claims = build_app_claims(
        &base,
        &tenant,
        &caller,
        aud,
        token_version,
        roles,
        now_secs(state.clock.as_ref()),
    );
    let Ok(Some(signing_key)) = state.store.active_signing_key().await else {
        return internal_error();
    };
    let Ok(minted) = mint_rs256_jwt(&signing_key, &claims) else {
        return internal_error();
    };
    tracing::info!(
        token_hash = %minted.audit().sha256,
        kid = %minted.audit().kid,
        tid = %minted.audit().tid,
        aud = %minted.audit().aud,
        "issued client_credentials RS256 token"
    );
    json_response(
        StatusCode::OK,
        &TokenResponse {
            token_type: "Bearer".to_owned(),
            expires_in: tenant.access_token_ttl_secs,
            ext_expires_in: tenant.access_token_ttl_secs,
            access_token: minted.into_string(),
            scope: None,
            id_token: None,
            refresh_token: None,
        },
    )
}

async fn verify_client_assertion(
    state: &HttpState,
    caller: &ApplicationRecord,
    assertion: &str,
) -> Result<(), Box<OAuthErrorBody>> {
    let entries = state.store.load_keys().await.map_err(|_| {
        Box::new(OAuthErrorBody::invalid_client_assertion(
            "Key store unavailable.",
            now_iso(state.clock.as_ref()),
        ))
    })?;
    let jwks: Vec<_> = entries.iter().map(|e| e.key.to_jwk(None)).collect();
    let jwk_refs: Vec<_> = jwks.iter().collect();
    let (_hdr, claims) =
        azguard_oidc::claims::verify_rs256_jwt(assertion, &jwk_refs).map_err(|_| {
            Box::new(OAuthErrorBody::invalid_client_assertion(
                "Client assertion signature or format is invalid.",
                now_iso(state.clock.as_ref()),
            ))
        })?;
    let now = now_secs(state.clock.as_ref());
    if now > claims.exp || now < claims.nbf {
        return Err(Box::new(OAuthErrorBody::invalid_client_assertion(
            "Client assertion has expired or is not yet valid.",
            now_iso(state.clock.as_ref()),
        )));
    }
    if !claims.sub.eq_ignore_ascii_case(&caller.client_id)
        && !claims.iss.eq_ignore_ascii_case(&caller.client_id)
    {
        return Err(Box::new(OAuthErrorBody::invalid_client_assertion(
            "Client assertion subject does not match client_id.",
            now_iso(state.clock.as_ref()),
        )));
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
struct ManagedIdentityQuery {
    #[serde(rename = "api-version")]
    api_version: Option<String>,
    resource: Option<String>,
    client_id: Option<String>,
}

async fn managed_identity_token(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<ManagedIdentityQuery>,
) -> Response<Body> {
    if let Some(fault) =
        maybe_inject_http_fault(state.faults.as_ref(), "GET", MANAGED_IDENTITY_PATH).await
    {
        return fault;
    }

    let Some(expected_header) = state.managed_identity_secret.as_deref() else {
        return json_response(
            StatusCode::NOT_FOUND,
            &OAuthErrorBody::aadsts(
                "not_found",
                900_144,
                "Managed identity endpoint is not enabled.",
                now_iso(state.clock.as_ref()),
            ),
        );
    };

    let Some(provided_header) = headers
        .get("x-identity-header")
        .and_then(|v| v.to_str().ok())
    else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::aadsts(
                "unauthorized",
                900_144,
                "Missing X-IDENTITY-HEADER.",
                now_iso(state.clock.as_ref()),
            ),
        );
    };
    if !constant_time_eq(provided_header.as_bytes(), expected_header.as_bytes()) {
        return json_response(
            StatusCode::FORBIDDEN,
            &OAuthErrorBody::aadsts(
                "forbidden",
                700_0215,
                "Invalid X-IDENTITY-HEADER.",
                now_iso(state.clock.as_ref()),
            ),
        );
    }

    if query.api_version.as_deref() != Some(MANAGED_IDENTITY_API_VERSION) {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter(
                "api-version=2019-08-01",
                now_iso(state.clock.as_ref()),
            ),
        );
    }
    let Some(resource) = query
        .resource
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("resource", now_iso(state.clock.as_ref())),
        );
    };

    let mi_app = match state
        .store
        .find_managed_identity(query.client_id.as_deref())
        .await
    {
        Ok(app) => app,
        Err(_) => return internal_error(),
    };

    let tenant = match mi_app.as_ref() {
        Some(app) => match state.store.resolve_tenant(&app.tenant_id).await {
            Ok(Some(t)) => t,
            _ => return internal_error(),
        },
        None => match state.store.resolve_tenant("common").await {
            Ok(Some(t)) => t,
            _ => return internal_error(),
        },
    };

    let clean_resource = extract_resource_from_scope(resource).unwrap_or(resource);
    let (caller_client_id, caller_oid, mut roles) = match mi_app {
        Some(app) => {
            let resource_app = state
                .store
                .find_application(&tenant.tenant_id, clean_resource)
                .await
                .ok()
                .flatten();
            let assigned = match resource_app {
                Some(ref res) => state
                    .store
                    .roles_and_scopes_for(&tenant.tenant_id, &res.client_id, &app.object_id)
                    .await
                    .map(|(r, _)| r)
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            (app.client_id, app.object_id, assigned)
        }
        None => (
            query
                .client_id
                .clone()
                .unwrap_or_else(|| "00000000-0000-4000-8000-000000000001".to_owned()),
            "00000000-0000-4000-8000-000000000002".to_owned(),
            Vec::new(),
        ),
    };
    for extra in &state.managed_identity_roles {
        if !roles.contains(extra) {
            roles.push(extra.clone());
        }
    }

    let now = now_secs(state.clock.as_ref());
    let exp = now + tenant.access_token_ttl_secs;
    let base = resolve_base_url(&state, &headers);
    let claims = EntraClaims {
        aud: clean_resource.to_owned(),
        iss: format!("{}/{}/v2.0", base.trim_end_matches('/'), tenant.tenant_id),
        iat: now,
        nbf: now,
        exp,
        tid: tenant.tenant_id.clone(),
        oid: caller_oid.clone(),
        sub: caller_oid,
        azp: Some(caller_client_id.clone()),
        azpacr: Some("1".to_owned()),
        appid: Some(caller_client_id.clone()),
        idtyp: Some(IdentityType::App.as_claim().to_owned()),
        ver: TokenVersion::V2.as_claim().to_owned(),
        roles,
        scp: None,
        upn: None,
        name: None,
        preferred_username: None,
        email: None,
        groups: Vec::new(),
        claim_names: std::collections::BTreeMap::new(),
        claim_sources: std::collections::BTreeMap::new(),
        xms_cc: Vec::new(),
        uti: Uuid::new_v4().simple().to_string(),
        rh: "0.AZGUARD".to_owned(),
    };
    let Ok(Some(signing_key)) = state.store.active_signing_key().await else {
        return internal_error();
    };
    let Ok(minted) = mint_rs256_jwt(&signing_key, &claims) else {
        return internal_error();
    };
    json_response(
        StatusCode::OK,
        &ManagedIdentityResponse {
            access_token: minted.into_string(),
            expires_on: exp.to_string(),
            resource: resource.to_owned(),
            token_type: "Bearer".to_owned(),
            client_id: Some(caller_client_id),
        },
    )
}

fn build_app_claims(
    base_url: &str,
    tenant: &TenantRecord,
    caller: &ApplicationRecord,
    aud: String,
    version: TokenVersion,
    roles: Vec<String>,
    now: i64,
) -> EntraClaims {
    let base = base_url.trim_end_matches('/');
    let iss = match version {
        TokenVersion::V2 => format!("{base}/{}/v2.0", tenant.tenant_id),
        TokenVersion::V1 => format!("{base}/{}/", tenant.tenant_id),
    };
    EntraClaims {
        aud,
        iss,
        iat: now,
        nbf: now,
        exp: now + tenant.access_token_ttl_secs,
        tid: tenant.tenant_id.clone(),
        oid: caller.object_id.clone(),
        sub: caller.object_id.clone(),
        azp: Some(caller.client_id.clone()),
        azpacr: Some("1".to_owned()),
        appid: Some(caller.client_id.clone()),
        idtyp: Some(IdentityType::App.as_claim().to_owned()),
        ver: version.as_claim().to_owned(),
        roles,
        scp: None,
        upn: None,
        name: None,
        preferred_username: None,
        email: None,
        groups: Vec::new(),
        claim_names: std::collections::BTreeMap::new(),
        claim_sources: std::collections::BTreeMap::new(),
        xms_cc: Vec::new(),
        uti: Uuid::new_v4().simple().to_string(),
        rh: "0.AZGUARD".to_owned(),
    }
}

fn extract_basic_auth(headers: &HeaderMap) -> (Option<String>, Option<String>) {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return (None, None);
    };
    let Some((scheme, encoded)) = raw.split_once(' ') else {
        return (None, None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return (None, None);
    }
    let Ok(decoded) = STANDARD.decode(encoded.trim()) else {
        return (None, None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let Some((id, secret)) = text.split_once(':') else {
        return (None, None);
    };
    (Some(percent_decode(id)), Some(percent_decode(secret)))
}

pub(crate) fn parse_form_urlencoded(bytes: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(text) = std::str::from_utf8(bytes) else {
        return map;
    };
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn json_response<T: serde::Serialize>(
    status: StatusCode,
    payload: &T,
) -> Response<Body> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_JSON),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub(crate) fn internal_error() -> Response<Body> {
    json_response(
        StatusCode::INTERNAL_SERVER_ERROR,
        &serde_json::json!({
            "error": "server_error",
            "error_description": "Azguard internal error"
        }),
    )
}
