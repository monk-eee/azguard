//! Azguard admin extensions mounted on port `10051` via `Admin::with_routes`:
//!
//! - `POST /admin/keys/rotate` — zero-downtime RSA-2048 signing key rotation.
//! - `POST /admin/tokens/mint` — loopback-only typed token minting for Smokey / FSTOP tests.
//! - `POST /clock/set`, `/clock/advance`, `/clock/freeze`, `/clock/resume` — when `--test-clock`
//!   is enabled.

use crate::store::GuardStore;
use crate::store_enterprise::RevocationSubject;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::routing::{get, post};
use azguard_oidc::claims::{EntraClaims, IdentityType, TokenVersion, mint_rs256_jwt};
use azuniverse_clock::{Clock, TestClock, parse_duration, parse_instant};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

const MAX_ADMIN_BODY_BYTES: usize = 32 * 1024;
const CONTENT_TYPE_JSON: &str = "application/json";

/// Shared state for Azguard admin extension routes.
#[derive(Clone)]
pub struct AdminExtState {
    pub store: GuardStore,
    pub clock: Arc<dyn Clock>,
    pub test_clock: Option<Arc<TestClock>>,
    pub issuer_base_url: String,
    pub entra_port: u16,
    pub is_tls: bool,
    pub allow_token_mint: bool,
}

/// Request body for `POST /admin/tokens/mint`.
#[derive(Debug, Clone, Deserialize)]
pub struct AdminMintRequest {
    #[serde(default)]
    pub tenant: Option<String>,
    pub audience: String,
    #[serde(default)]
    pub issuer_base_url: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub idtyp: Option<IdentityType>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub scp: Option<String>,
    #[serde(default)]
    pub upn: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub version: Option<u8>,
}

/// Response body for `POST /admin/tokens/mint`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminMintResponse {
    pub access_token: String,
    pub token_type: String,
    pub kid: String,
    pub iss: String,
    pub aud: String,
    pub tid: String,
    pub oid: String,
    pub exp: i64,
}

/// Builds Azguard's admin extension router (`/admin/keys/rotate`, `/admin/tokens/mint`,
/// `/admin/device/approve`, `/admin/device/deny`, `/clock/*`).
pub fn admin_ext_router(state: AdminExtState) -> Router {
    let mut router = Router::new()
        .route("/admin/keys/rotate", post(rotate_key))
        .route("/admin/tokens/mint", post(admin_mint_token))
        .route("/admin/tokens/revoke", post(admin_revoke_token))
        .route("/admin/tokens/revocations", get(admin_list_revocations))
        .route("/admin/device/approve", post(admin_device_approve))
        .route("/admin/device/deny", post(admin_device_deny));
    if state.test_clock.is_some() {
        router = router
            .route("/clock/set", post(clock_set))
            .route("/clock/advance", post(clock_advance))
            .route("/clock/freeze", post(clock_freeze))
            .route("/clock/resume", post(clock_resume));
    }
    router.with_state(state)
}

#[derive(Deserialize)]
struct AdminRevokeRequest {
    #[serde(default)]
    tenant: Option<String>,
    subject_kind: RevocationSubject,
    subject_id: String,
    #[serde(default)]
    not_before_secs: Option<i64>,
    #[serde(default)]
    reason: Option<String>,
}

async fn admin_revoke_token(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_ADMIN_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "request body exceeds 32 KiB limit" }),
        );
    };
    let req: AdminRevokeRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid revoke request JSON: {err}") }),
            );
        }
    };
    if req.subject_id.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "subject_id must not be empty" }),
        );
    }
    let tenant_sel = req.tenant.as_deref().unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };
    let nbf = req
        .not_before_secs
        .unwrap_or_else(|| state.clock.now_millis() / 1000);
    match state
        .store
        .record_revocation(
            &tenant.tenant_id,
            req.subject_kind,
            &req.subject_id,
            nbf,
            req.reason,
        )
        .await
    {
        Ok(record) => json_response(StatusCode::CREATED, &record),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn admin_list_revocations(State(state): State<AdminExtState>) -> Response<Body> {
    match state.store.list_revocations().await {
        Ok(revocations) => json_response(StatusCode::OK, &json!({ "revocations": revocations })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Deserialize)]
struct AdminDeviceApproveRequest {
    user_code: String,
    #[serde(default)]
    tenant: Option<String>,
    user: String,
}

#[derive(Deserialize)]
struct AdminDeviceDenyRequest {
    user_code: String,
}

async fn admin_device_approve(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_ADMIN_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "request body exceeds 32 KiB limit" }),
        );
    };
    let req: AdminDeviceApproveRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid request JSON: {err}") }),
            );
        }
    };
    let tenant_sel = req.tenant.as_deref().unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };
    let Ok(Some(user)) = state.store.find_user(&tenant.tenant_id, &req.user).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("user '{}' not found", req.user) }),
        );
    };
    match state
        .store
        .resolve_device_code(&req.user_code, Some(&user.oid))
        .await
    {
        Ok(true) => json_response(
            StatusCode::OK,
            &json!({ "approved": true, "user_oid": user.oid }),
        ),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": "pending device code not found or expired" }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn admin_device_deny(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_ADMIN_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "request body exceeds 32 KiB limit" }),
        );
    };
    let req: AdminDeviceDenyRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid request JSON: {err}") }),
            );
        }
    };
    match state.store.resolve_device_code(&req.user_code, None).await {
        Ok(true) => json_response(StatusCode::OK, &json!({ "denied": true })),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": "pending device code not found or expired" }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn rotate_key(State(state): State<AdminExtState>) -> Response<Body> {
    match state.store.rotate_signing_key().await {
        Ok(new_key) => {
            let count = state.store.load_keys().await.map_or(1, |k| k.len());
            json_response(
                StatusCode::OK,
                &json!({
                    "kid": new_key.kid(),
                    "x5t": new_key.x5t(),
                    "active_verification_keys": count
                }),
            )
        }
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn admin_mint_token(
    State(state): State<AdminExtState>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    if !state.allow_token_mint {
        return json_response(
            StatusCode::FORBIDDEN,
            &json!({
                "error": "forbidden",
                "error_description": "admin token minting is disabled on non-loopback binds"
            }),
        );
    }

    let Ok(bytes) = to_bytes(body, MAX_ADMIN_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "request body exceeds 32 KiB limit" }),
        );
    };
    let req: AdminMintRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid mint request JSON: {err}") }),
            );
        }
    };
    if req.audience.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "audience must not be empty" }),
        );
    }

    let tenant_selector = req.tenant.as_deref().unwrap_or("common");
    let tenant = match state.store.resolve_tenant(tenant_selector).await {
        Ok(Some(t)) => t,
        Ok(None) => {
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("tenant '{tenant_selector}' not found") }),
            );
        }
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err.to_string() }),
            );
        }
    };

    let version = if req.version == Some(1) {
        TokenVersion::V1
    } else {
        TokenVersion::V2
    };
    let resolved_base = resolve_mint_issuer_base(&state, &headers, req.issuer_base_url.as_deref());
    let base = resolved_base.trim_end_matches('/');
    let iss = match version {
        TokenVersion::V2 => format!("{base}/{}/v2.0", tenant.tenant_id),
        TokenVersion::V1 => format!("{base}/{}/", tenant.tenant_id),
    };
    let now = state.clock.now_millis() / 1000;
    let ttl = req.ttl_secs.unwrap_or(tenant.access_token_ttl_secs).max(1);
    let exp = now + ttl;
    let oid = req.oid.unwrap_or_else(|| Uuid::new_v4().to_string());
    let caller_id = req.client_id.unwrap_or_else(|| Uuid::new_v4().to_string());
    let idtyp = req.idtyp.unwrap_or_else(|| {
        if req.upn.is_some() || req.scp.is_some() {
            IdentityType::User
        } else {
            IdentityType::App
        }
    });

    let claims = EntraClaims {
        aud: req.audience.clone(),
        iss: iss.clone(),
        iat: now,
        nbf: now,
        exp,
        tid: tenant.tenant_id.clone(),
        oid: oid.clone(),
        sub: oid.clone(),
        azp: Some(caller_id.clone()),
        azpacr: Some("1".to_owned()),
        appid: Some(caller_id),
        idtyp: Some(idtyp.as_claim().to_owned()),
        ver: version.as_claim().to_owned(),
        roles: req.roles,
        scp: req.scp,
        upn: req.upn.clone(),
        name: req.name,
        preferred_username: req.upn,
        email: None,
        groups: req.groups,
        claim_names: std::collections::BTreeMap::new(),
        claim_sources: std::collections::BTreeMap::new(),
        xms_cc: Vec::new(),
        uti: Uuid::new_v4().simple().to_string(),
        rh: "0.AZGUARD".to_owned(),
    };

    let Ok(Some(signing_key)) = state.store.active_signing_key().await else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "no active signing key" }),
        );
    };
    let Ok(minted) = mint_rs256_jwt(&signing_key, &claims) else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": "RS256 signing failed" }),
        );
    };

    json_response(
        StatusCode::OK,
        &AdminMintResponse {
            access_token: minted.into_string(),
            token_type: "Bearer".to_owned(),
            kid: signing_key.kid().to_owned(),
            iss,
            aud: req.audience,
            tid: tenant.tenant_id,
            oid,
            exp,
        },
    )
}

#[derive(Deserialize)]
struct ClockSetQuery {
    to: String,
}

#[derive(Deserialize)]
struct ClockAdvanceQuery {
    by: String,
}

async fn clock_set(
    State(state): State<AdminExtState>,
    Query(q): Query<ClockSetQuery>,
) -> Response<Body> {
    let Some(tc) = &state.test_clock else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "test clock is not enabled" }),
        );
    };
    match parse_instant(&q.to) {
        Ok(instant) => {
            tc.set(instant);
            json_response(StatusCode::OK, &json!({ "clock_unix_ms": tc.now_millis() }))
        }
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn clock_advance(
    State(state): State<AdminExtState>,
    Query(q): Query<ClockAdvanceQuery>,
) -> Response<Body> {
    let Some(tc) = &state.test_clock else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "test clock is not enabled" }),
        );
    };
    match parse_duration(&q.by) {
        Ok(dur) => {
            tc.advance(dur);
            json_response(StatusCode::OK, &json!({ "clock_unix_ms": tc.now_millis() }))
        }
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn clock_freeze(State(state): State<AdminExtState>) -> Response<Body> {
    let Some(tc) = &state.test_clock else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "test clock is not enabled" }),
        );
    };
    tc.freeze();
    json_response(StatusCode::OK, &json!({ "clock_unix_ms": tc.now_millis() }))
}

async fn clock_resume(State(state): State<AdminExtState>) -> Response<Body> {
    let Some(tc) = &state.test_clock else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "test clock is not enabled" }),
        );
    };
    tc.resume();
    json_response(StatusCode::OK, &json!({ "clock_unix_ms": tc.now_millis() }))
}

fn resolve_mint_issuer_base(
    state: &AdminExtState,
    headers: &HeaderMap,
    override_url: Option<&str>,
) -> String {
    if let Some(url) = override_url.map(str::trim).filter(|u| !u.is_empty()) {
        return url.to_owned();
    }
    let is_wildcard =
        state.issuer_base_url.contains("://0.0.0.0") || state.issuer_base_url.contains("://[::]");
    if is_wildcard
        && let Some(host_hdr) = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .filter(|h| !h.is_empty() && !h.chars().any(char::is_whitespace))
    {
        let host_only = strip_port(host_hdr);
        let scheme = if state.is_tls { "https" } else { "http" };
        let default_port = if state.is_tls { 443 } else { 80 };
        if state.entra_port == default_port {
            return format!("{scheme}://{host_only}");
        }
        return format!("{scheme}://{host_only}:{}", state.entra_port);
    }
    state.issuer_base_url.clone()
}

fn strip_port(host_header: &str) -> &str {
    if let Some(rest) = host_header.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &host_header[..=end + 1];
        }
        return host_header;
    }
    host_header
        .rsplit_once(':')
        .map_or(host_header, |(host, _)| host)
}

fn json_response<T: serde::Serialize>(status: StatusCode, payload: &T) -> Response<Body> {
    let bytes = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static(CONTENT_TYPE_JSON),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
