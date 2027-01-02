//! OIDC UserInfo (`/{tenant}/oidc/userinfo`, `/oidc/userinfo`), Bearer RS256 + CAE
//! authentication helper, and App Service + IMDS Managed Identity token issuance.

use crate::faults::maybe_inject_http_fault;
use crate::http::{
    HttpState, fit_claims_to_version, internal_error, json_response, now_iso, now_secs,
    resolve_base_url, resource_token_shape, token_issuer,
};
use crate::store_enterprise::Issued;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use azguard_oidc::claims::{
    EntraClaims, IdentityType, TokenVersion, UserInfoResponse, mint_rs256_jwt, verify_rs256_jwt,
};
use azguard_oidc::oauth::{
    IMDS_API_VERSION, MANAGED_IDENTITY_API_VERSION, MANAGED_IDENTITY_PATH, ManagedIdentityResponse,
    OAuthErrorBody, cae_www_authenticate_header, constant_time_eq, extract_resource_from_scope,
    requested_resource,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

/// Validates a Bearer RS256 access token against live JWKS, `TestClock` `exp`/`nbf`, and
/// live Continuous Access Evaluation (CAE) revocations.
pub(crate) async fn authenticate_bearer(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<EntraClaims, Response<Body>> {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(unauthorized_bearer("Missing Bearer token."));
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return Err(unauthorized_bearer("Malformed Authorization header."));
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.trim().is_empty() {
        return Err(unauthorized_bearer("Expected Bearer token."));
    }
    authenticate_token(state, headers, token.trim()).await
}

/// Validates an access token already taken out of the `Authorization` header. Any audience
/// passes, so callers that belong to one service must check `aud` themselves.
pub(crate) async fn authenticate_token(
    state: &HttpState,
    headers: &HeaderMap,
    token: &str,
) -> Result<EntraClaims, Response<Body>> {
    let entries = state
        .store
        .load_keys()
        .await
        .map_err(|_| internal_error())?;
    let jwks: Vec<_> = entries.iter().map(|e| e.key.to_jwk(None)).collect();
    let jwk_refs: Vec<_> = jwks.iter().collect();
    let (_hdr, claims) = verify_rs256_jwt(token, &jwk_refs)
        .map_err(|_| unauthorized_bearer("Invalid JWT signature."))?;

    let now = now_secs(state.clock.as_ref());
    if now > claims.exp || now < claims.nbf {
        return Err(unauthorized_bearer(
            "Access token has expired or is not yet valid.",
        ));
    }

    if let Ok(Some(nbf)) = state
        .store
        .revocation_not_before(
            &claims.tid,
            &claims.oid,
            claims.azp.as_deref().or(claims.appid.as_deref()),
            &claims.uti,
            Issued::of_token(claims.iat, &claims.rh),
        )
        .await
    {
        let base = resolve_base_url(state, headers);
        let auth_uri = format!("{base}/{}/oauth2/v2.0/authorize", claims.tid);
        let www = cae_www_authenticate_header(&auth_uri, nbf);
        let mut resp = json_response(
            StatusCode::UNAUTHORIZED,
            &json!({
                "error": {
                    "code": "InvalidAuthenticationToken",
                    "message": "Continuous access evaluation resulted in claims challenge."
                }
            }),
        );
        if let Ok(hv) = HeaderValue::from_str(&www) {
            resp.headers_mut().insert(header::WWW_AUTHENTICATE, hv);
        }
        return Err(resp);
    }

    Ok(claims)
}

pub(crate) fn unauthorized_bearer(message: &str) -> Response<Body> {
    let mut resp = json_response(
        StatusCode::UNAUTHORIZED,
        &json!({
            "error": {
                "code": "InvalidAuthenticationToken",
                "message": message
            }
        }),
    );
    resp.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer error=\"invalid_token\""),
    );
    resp
}

/// `GET` / `POST /{tenant}/oidc/userinfo` — tenant-scoped OIDC UserInfo endpoint.
pub async fn userinfo_tenant(
    State(state): State<HttpState>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    serve_userinfo(state, Some(tenant), headers).await
}

/// `GET` / `POST /oidc/userinfo` — tenant-agnostic OIDC UserInfo endpoint.
pub async fn userinfo_root(State(state): State<HttpState>, headers: HeaderMap) -> Response<Body> {
    serve_userinfo(state, None, headers).await
}

async fn serve_userinfo(
    state: HttpState,
    tenant_seg: Option<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let path = match &tenant_seg {
        Some(t) => format!("/{t}/oidc/userinfo"),
        None => "/oidc/userinfo".to_owned(),
    };
    if let Some(fault) = maybe_inject_http_fault(state.faults.as_ref(), "GET", &path).await {
        return fault;
    }

    let expected_tid = if let Some(ref seg) = tenant_seg {
        match state.store.resolve_tenant(seg).await {
            Ok(Some(t)) => {
                if seg.eq_ignore_ascii_case("common") || seg.eq_ignore_ascii_case("organizations") {
                    None
                } else {
                    Some(t.tenant_id)
                }
            }
            Ok(None) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &OAuthErrorBody::tenant_not_found(seg, now_iso(state.clock.as_ref())),
                );
            }
            Err(_) => return internal_error(),
        }
    } else {
        None
    };

    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if let Some(ref tid) = expected_tid
        && !claims.tid.eq_ignore_ascii_case(tid)
    {
        return unauthorized_bearer("Token tenant does not match requested tenant.");
    }

    let user = state
        .store
        .find_user(&claims.tid, &claims.oid)
        .await
        .ok()
        .flatten();

    let (name, preferred_username, email, upn) = match user {
        Some(u) => (
            Some(u.display_name),
            Some(u.upn.clone()),
            u.email.or(claims.email),
            Some(u.upn),
        ),
        None => (
            claims.name,
            claims.preferred_username.or_else(|| claims.upn.clone()),
            claims.email,
            claims.upn,
        ),
    };

    json_response(
        StatusCode::OK,
        &UserInfoResponse {
            sub: claims.sub,
            oid: claims.oid,
            tid: claims.tid,
            name,
            preferred_username,
            email,
            upn,
        },
    )
}

#[derive(Debug, Deserialize)]
pub struct ManagedIdentityQuery {
    #[serde(rename = "api-version")]
    pub api_version: Option<String>,
    pub resource: Option<String>,
    pub client_id: Option<String>,
    pub object_id: Option<String>,
    pub mi_res_id: Option<String>,
}

/// `GET /metadata/identity/oauth2/token` — serves both App Service Managed Identity
/// (`X-IDENTITY-HEADER` + `api-version=2019-08-01`) and Azure VM / AKS / Container Apps IMDS
/// Managed Identity (`Metadata: true` + `api-version=2018-02-01` or `2019-08-01`).
pub async fn managed_identity_token(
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

    let x_identity_header = headers
        .get("x-identity-header")
        .and_then(|v| v.to_str().ok());
    let is_imds = x_identity_header.is_none()
        && headers
            .get("metadata")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

    if let Some(provided_header) = x_identity_header {
        if !constant_time_eq(provided_header.as_bytes(), expected_header.as_bytes()) {
            return json_response(
                StatusCode::FORBIDDEN,
                &OAuthErrorBody::aadsts(
                    "forbidden",
                    7_000_215,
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
    } else if is_imds {
        if !matches!(
            query.api_version.as_deref(),
            Some(IMDS_API_VERSION | MANAGED_IDENTITY_API_VERSION)
        ) {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::missing_parameter(
                    "api-version=2018-02-01",
                    now_iso(state.clock.as_ref()),
                ),
            );
        }
    } else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::aadsts(
                "unauthorized",
                900_144,
                "Missing X-IDENTITY-HEADER or Metadata: true header.",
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
        .find_managed_identity_by_selector(
            query.client_id.as_deref(),
            query.object_id.as_deref(),
            query.mi_res_id.as_deref(),
        )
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
    let requested = requested_resource(resource).unwrap_or(resource);
    let resource_app = state
        .store
        .find_application(&tenant.tenant_id, clean_resource)
        .await
        .ok()
        .flatten();
    let version = resource_app
        .as_ref()
        .map_or(TokenVersion::V2, |app| app.access_token_version);
    let (aud, version) = resource_token_shape(requested, clean_resource.to_owned(), version);
    let (caller_client_id, caller_oid, mut roles) = match mi_app {
        Some(app) => {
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
            query
                .object_id
                .clone()
                .unwrap_or_else(|| "00000000-0000-4000-8000-000000000002".to_owned()),
            Vec::new(),
        ),
    };
    for extra in &state.managed_identity_roles {
        if !roles.contains(extra) {
            roles.push(extra.clone());
        }
    }

    let Ok(issued) = state.store.issued_now().await else {
        return internal_error();
    };
    let now = issued.at_secs;
    let exp = now + tenant.access_token_ttl_secs;
    let base = resolve_base_url(&state, &headers);
    let mut claims = EntraClaims {
        aud,
        iss: token_issuer(&base, &tenant.tenant_id, version),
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
    let Ok(Some(signing_key)) = state.store.signing_key_until(exp).await else {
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
            expires_in: Some(tenant.access_token_ttl_secs.to_string()),
            not_before: Some(now.to_string()),
            resource: resource.to_owned(),
            token_type: "Bearer".to_owned(),
            client_id: Some(caller_client_id),
        },
    )
}
