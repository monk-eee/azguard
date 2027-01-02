//! Entra ID OIDC discovery, RS256 JWKS, OAuth 2.0 token, and App Service Managed Identity HTTP router.

use crate::client_auth::{check_client_assertion, prove_client};
use crate::faults::maybe_inject_http_fault;
use crate::graph_directory::{
    graph_directory_object, graph_object_check_member_groups, graph_object_get_member_groups,
    graph_user_get_member_groups,
};
use crate::graph_shim::{
    Collection, graph_check_member_groups, graph_collection, graph_get_group, graph_get_user,
    graph_group_members, graph_me, graph_organization, graph_user_member_of,
};
use crate::http_grants::{
    device_code_post, handle_authorization_code_grant, handle_device_code_grant,
    handle_refresh_token_grant,
};
use crate::http_guard::OwnAddress;
use crate::http_identity::{managed_identity_token, userinfo_root, userinfo_tenant};
use crate::http_obo::handle_obo_grant;
use crate::login_ui::{
    authorize_get, authorize_post, device_page_get, device_page_post, logout_get,
};
use crate::store::{ApplicationRecord, GuardStore, TenantRecord};
use crate::store_enterprise::Issued;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::routing::{get, post};
use azguard_oidc::claims::{EntraClaims, IdentityType, TokenVersion, mint_rs256_jwt};
use azguard_oidc::discovery::{
    InstanceDiscoveryResponse, OpenIdConfiguration, federation_metadata,
};
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{
    AZURE_SQL_AUDIENCE, DEVICE_CODE_GRANT_TYPE, MANAGED_IDENTITY_PATH, OAuthErrorBody,
    OBO_GRANT_TYPE, TokenResponse, V1TokenResponse, constant_time_eq, extract_resource_from_scope,
    first_party_v1_app_id, is_azure_sql, requested_resource,
};
use azuniverse_clock::Clock;
use azuniverse_faults::Faults;
use base64::{Engine as _, engine::general_purpose::STANDARD};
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
    /// Which addresses the Graph routes treat as Azguard's own audience.
    pub own_address: OwnAddress,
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
            "/{tenant}/FederationMetadata/2007-06/FederationMetadata.xml",
            get(serve_federation_metadata),
        )
        .route(
            "/{tenant}/federationmetadata/2007-06/federationmetadata.xml",
            get(serve_federation_metadata),
        )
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
        .route(
            "/{tenant}/oidc/userinfo",
            get(userinfo_tenant).post(userinfo_tenant),
        )
        .route("/oidc/userinfo", get(userinfo_root).post(userinfo_root))
        .route("/device", get(device_page_get).post(device_page_post))
        .route(MANAGED_IDENTITY_PATH, get(managed_identity_token));
    if graph_enabled {
        router = router
            .route("/v1.0/me", get(graph_me))
            .route("/v1.0/users/{id}", get(graph_get_user))
            .route("/v1.0/users/{id}/memberOf", get(graph_user_member_of))
            .route(
                "/v1.0/users/{id}/transitiveMemberOf",
                get(graph_user_member_of),
            )
            .route(
                "/v1.0/users/{id}/checkMemberGroups",
                post(graph_check_member_groups),
            )
            .route(
                "/v1.0/users/{id}/getMemberGroups",
                post(graph_user_get_member_groups),
            )
            .route("/v1.0/directoryObjects/{id}", get(graph_directory_object))
            .route(
                "/v1.0/directoryObjects/{id}/checkMemberGroups",
                post(graph_object_check_member_groups),
            )
            .route(
                "/v1.0/directoryObjects/{id}/getMemberGroups",
                post(graph_object_get_member_groups),
            )
            .route("/v1.0/groups/{id}", get(graph_get_group))
            .route("/v1.0/groups/{id}/members", get(graph_group_members))
            .route("/v1.0/organization", get(graph_organization));
        for kind in Collection::ALL {
            let name = kind.name();
            for path in [
                format!("/v1.0/{name}"),
                format!("/v1.0/{{tenant}}/{name}"),
                format!("/v1.0/{{tenant}}/{name}/"),
            ] {
                router = router.route(&path, graph_collection(kind));
            }
        }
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

/// The `iss` claim for a tenant, and the only place its two shapes are written.
pub(crate) fn token_issuer(base_url: &str, tenant_id: &str, version: TokenVersion) -> String {
    let base = base_url.trim_end_matches('/');
    match version {
        TokenVersion::V2 => format!("{base}/{tenant_id}/v2.0"),
        TokenVersion::V1 => format!("{base}/{tenant_id}/"),
    }
}

/// Applies the audience and version Entra gives a requested resource. Azure SQL Database always
/// gets `https://database.windows.net/`. Other first-party Azure resources, registered or not, and
/// apps that accept v1.0 tokens get a v1.0 token whose audience is `requested` as the client wrote
/// it, trailing slash and all. Everything else keeps the audience and version it was given.
pub(crate) fn resource_token_shape(
    requested: &str,
    aud: String,
    version: TokenVersion,
) -> (String, TokenVersion) {
    if is_azure_sql(requested) {
        (AZURE_SQL_AUDIENCE.to_owned(), TokenVersion::V1)
    } else if version == TokenVersion::V1 || first_party_v1_app_id(requested).is_some() {
        (requested.to_owned(), TokenVersion::V1)
    } else {
        (aud, version)
    }
}

/// Leaves out the claims Entra only puts in the other version's access tokens. A v1.0 token
/// names its client in `appid`, not `azp` or `azpacr`, and its user in `upn`, not
/// `preferred_username`.
pub(crate) fn fit_claims_to_version(claims: &mut EntraClaims, version: TokenVersion) {
    if version == TokenVersion::V1 {
        claims.appid = claims.appid.take().or_else(|| claims.azp.clone());
        claims.azp = None;
        claims.azpacr = None;
        claims.upn = claims
            .upn
            .take()
            .or_else(|| claims.preferred_username.clone());
        claims.preferred_username = None;
    }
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
    let issuer = token_issuer(&base, &resolved_tenant.tenant_id, version);
    let keys = entries
        .into_iter()
        .map(|entry| entry.key.to_jwk(Some(issuer.clone())))
        .collect();
    json_response(StatusCode::OK, &JwksDocument { keys })
}

/// Serves the signing certificates in the WS-Federation format the Azure SQL engine reads.
async fn serve_federation_metadata(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let path = format!("/{tenant}/FederationMetadata/2007-06/FederationMetadata.xml");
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
    let Ok(entries) = state.store.load_keys().await else {
        return internal_error();
    };
    // Entra leaves this placeholder in the tenant-independent document.
    let issuer_tenant = if ["common", "organizations"]
        .iter()
        .any(|name| tenant.eq_ignore_ascii_case(name))
    {
        "{tenantid}"
    } else {
        &resolved.tenant_id
    };
    let issuer = token_issuer(
        &resolve_base_url(&state, &headers),
        issuer_tenant,
        TokenVersion::V1,
    );
    let certificates: Vec<String> = entries
        .iter()
        .flat_map(|entry| entry.key.to_jwk(None).x5c)
        .collect();
    let mut response = Response::new(Body::from(federation_metadata(&issuer, &certificates)));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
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
    let client_id = form
        .get("client_id")
        .map(String::as_str)
        .or(basic_id.as_deref())
        .filter(|id| !id.is_empty());
    let has_assertion = form.get("client_assertion").is_some_and(|a| !a.is_empty());
    let endpoints = token_endpoints(&resolve_base_url(&state, &headers), &tenant, &tenant_seg);
    // Checked before a grant uses up its code or token.
    let proven = if has_assertion
        && matches!(
            grant_type,
            "authorization_code" | "refresh_token" | DEVICE_CODE_GRANT_TYPE | OBO_GRANT_TYPE
        ) {
        match prove_client(&state, &tenant, client_id, &form, &endpoints).await {
            Ok(client) => Some(client.client_id),
            Err(refusal) => return refusal,
        }
    } else {
        None
    };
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
            return handle_device_code_grant(&state, &tenant, &headers, &form, proven.as_deref())
                .await;
        }
        OBO_GRANT_TYPE => {
            return handle_obo_grant(
                &state,
                &tenant,
                &headers,
                &form,
                basic_id.as_deref(),
                basic_secret.as_deref(),
                proven.is_some(),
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
    let Some(client_id) = client_id else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("client_id", now_iso(state.clock.as_ref())),
        );
    };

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

    let proven = match check_client_assertion(&state, &caller, &form, &endpoints).await {
        Ok(proven) => proven,
        Err(refusal) => return json_response(StatusCode::UNAUTHORIZED, refusal.as_ref()),
    };
    if !proven {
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
        TokenVersion::V2 => form.get("scope"),
        TokenVersion::V1 => form.get("resource").or_else(|| form.get("scope")),
    };
    let Some((target, requested)) = raw_target.and_then(|raw| {
        Some((
            extract_resource_from_scope(raw)?.to_owned(),
            requested_resource(raw)?.to_owned(),
        ))
    }) else {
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
    let (aud, token_version) = resource_token_shape(&requested, aud, token_version);

    let base = resolve_base_url(&state, &headers);
    let Ok(issued) = state.store.issued_now().await else {
        return internal_error();
    };
    let claims = build_app_claims(&base, &tenant, &caller, aud, token_version, roles, issued);
    let Ok(Some(signing_key)) = state.store.signing_key_until(claims.exp).await else {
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
    if endpoint_version == TokenVersion::V1 {
        let ttl = tenant.access_token_ttl_secs.to_string();
        return json_response(
            StatusCode::OK,
            &V1TokenResponse {
                token_type: "Bearer".to_owned(),
                expires_in: ttl.clone(),
                ext_expires_in: ttl,
                expires_on: claims.exp.to_string(),
                not_before: claims.nbf.to_string(),
                resource: form.get("resource").cloned().unwrap_or(target),
                access_token: minted.into_string(),
            },
        );
    }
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

/// This server's token URLs for `tenant`, as clients write them in an assertion's `aud`:
/// with the tenant's ID, name or domain, or the segment this request used, such as
/// `common`, and with the v2.0 or v1.0 path.
fn token_endpoints(base: &str, tenant: &TenantRecord, requested: &str) -> Vec<String> {
    let base = base.trim_end_matches('/');
    [
        tenant.tenant_id.as_str(),
        &tenant.name,
        &tenant.domain,
        requested,
    ]
    .into_iter()
    .flat_map(|name| {
        ["oauth2/v2.0/token", "oauth2/token"].map(|path| format!("{base}/{name}/{path}"))
    })
    .collect()
}

fn build_app_claims(
    base_url: &str,
    tenant: &TenantRecord,
    caller: &ApplicationRecord,
    aud: String,
    version: TokenVersion,
    roles: Vec<String>,
    issued: Issued,
) -> EntraClaims {
    let now = issued.at_secs;
    let mut claims = EntraClaims {
        aud,
        iss: token_issuer(base_url, &tenant.tenant_id, version),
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
        rh: issued.rh(),
    };
    fit_claims_to_version(&mut claims, version);
    claims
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
