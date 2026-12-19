//! Admin directory CRUD, signing key lifecycle, and pending device code inspection mounted
//! on port `10051` (`admin_ext_router`).
//!
//! Security boundary:
//! - Application read/create views use [`AdminAppView`], which NEVER exposes `client_secret`
//!   and surfaces only `has_client_secret: bool`.
//! - `DELETE /admin/keys/{kid}` refuses deleting the active signing key (`409 Conflict`).
//! - Mutating endpoints respect `AdminExtState::allow_token_mint` (loopback-only unless opted in).

use crate::admin_ext::{AdminExtState, MAX_ADMIN_BODY_BYTES, json_response};
use crate::store::{
    ApplicationRecord, AssignmentRecord, DEFAULT_ACCESS_TOKEN_TTL_SECS,
    DEFAULT_GROUP_OVERAGE_THRESHOLD, DEFAULT_REFRESH_TOKEN_TTL_SECS, TenantRecord, UserRecord,
};
use crate::store_directory::DeleteKeyOutcome;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{Response, StatusCode};
use axum::routing::{delete, get};
use azguard_oidc::TokenVersion;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Redacted admin view of an [`ApplicationRecord`] — structurally omits `client_secret`.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AdminAppView {
    pub tenant_id: String,
    pub client_id: String,
    pub object_id: String,
    pub display_name: String,
    pub identifier_uris: Vec<String>,
    pub redirect_uris: Vec<String>,
    pub access_token_version: u8,
    pub has_client_secret: bool,
    pub managed_identity: bool,
    pub app_roles: Vec<String>,
    pub scopes: Vec<String>,
    pub federated_subjects: Vec<String>,
    pub federated_issuers: Vec<String>,
}

impl From<ApplicationRecord> for AdminAppView {
    fn from(app: ApplicationRecord) -> Self {
        Self {
            tenant_id: app.tenant_id,
            client_id: app.client_id,
            object_id: app.object_id,
            display_name: app.display_name,
            identifier_uris: app.identifier_uris,
            redirect_uris: app.redirect_uris,
            access_token_version: match app.access_token_version {
                TokenVersion::V1 => 1,
                TokenVersion::V2 => 2,
            },
            has_client_secret: app.client_secret.as_deref().is_some_and(|s| !s.is_empty()),
            managed_identity: app.managed_identity,
            app_roles: app.app_roles,
            scopes: app.scopes,
            federated_subjects: app.federated_subjects,
            federated_issuers: app.federated_issuers,
        }
    }
}

/// Builds the directory, key-management, and pending-device-code admin router.
pub fn admin_directory_router(state: AdminExtState) -> Router {
    Router::new()
        .route("/admin/keys", get(list_keys))
        .route("/admin/keys/{kid}", delete(delete_key))
        .route("/admin/directory", get(get_directory))
        .route("/admin/personas", get(get_directory))
        .route("/admin/tenants", get(list_tenants).post(create_tenant))
        .route("/admin/apps", get(list_apps).post(create_app))
        .route("/admin/apps/{client_id}", delete(delete_app))
        .route("/admin/users", get(list_users).post(create_user))
        .route("/admin/users/{oid}", delete(delete_user))
        .route(
            "/admin/assignments",
            get(list_assignments)
                .post(create_assignment)
                .delete(delete_assignment),
        )
        .route("/admin/device/pending", get(list_pending_device_codes))
        .with_state(state)
}

fn require_mutation_allowed(state: &AdminExtState) -> Option<Response<Body>> {
    if state.allow_token_mint {
        return None;
    }
    Some(json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "error": "forbidden",
            "error_description": "admin directory/key mutations are disabled on non-loopback binds"
        }),
    ))
}

async fn list_keys(State(state): State<AdminExtState>) -> Response<Body> {
    match state.store.list_key_summaries().await {
        Ok(keys) => json_response(StatusCode::OK, &json!({ "keys": keys })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn delete_key(State(state): State<AdminExtState>, Path(kid): Path<String>) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    match state.store.delete_key(&kid).await {
        Ok(DeleteKeyOutcome::Deleted) => {
            json_response(StatusCode::OK, &json!({ "deleted": true, "kid": kid }))
        }
        Ok(DeleteKeyOutcome::ActiveKeyRefused) => json_response(
            StatusCode::CONFLICT,
            &json!({
                "error": "cannot delete the active signing key; rotate keys first",
                "kid": kid
            }),
        ),
        Ok(DeleteKeyOutcome::NotFound) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("signing key '{kid}' not found") }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn get_directory(State(state): State<AdminExtState>) -> Response<Body> {
    let Ok(tenants) = state.store.list_tenants().await else {
        return internal_err("failed to list tenants");
    };
    let Ok(raw_apps) = state.store.list_all_applications().await else {
        return internal_err("failed to list applications");
    };
    let apps: Vec<AdminAppView> = raw_apps.into_iter().map(AdminAppView::from).collect();
    let Ok(users) = state.store.list_all_users().await else {
        return internal_err("failed to list users");
    };
    let Ok(assignments) = state.store.list_assignments(None).await else {
        return internal_err("failed to list assignments");
    };
    let Ok(keys) = state.store.list_key_summaries().await else {
        return internal_err("failed to list signing keys");
    };
    let Ok(revocations) = state.store.list_revocations().await else {
        return internal_err("failed to list revocations");
    };
    let Ok(pending_device_codes) = state.store.list_pending_device_codes().await else {
        return internal_err("failed to list pending device codes");
    };

    json_response(
        StatusCode::OK,
        &json!({
            "tenants": tenants,
            "apps": apps,
            "users": users,
            "assignments": assignments,
            "keys": keys,
            "revocations": revocations,
            "pending_device_codes": pending_device_codes,
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
struct TenantFilterQuery {
    tenant: Option<String>,
}

async fn list_tenants(State(state): State<AdminExtState>) -> Response<Body> {
    match state.store.list_tenants().await {
        Ok(tenants) => json_response(StatusCode::OK, &json!({ "tenants": tenants })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct CreateTenantRequest {
    #[serde(default, alias = "id")]
    tenant_id: Option<String>,
    name: String,
    domain: String,
    #[serde(default)]
    access_token_ttl_secs: Option<i64>,
    #[serde(default)]
    refresh_token_ttl_secs: Option<i64>,
    #[serde(default)]
    group_overage_threshold: Option<usize>,
}

async fn create_tenant(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let req: CreateTenantRequest = match read_json_body(body).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.name.trim().is_empty() || req.domain.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "name and domain must not be empty" }),
        );
    }
    let tenant_id = match req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if Uuid::parse_str(raw).is_err() {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("tenant_id '{raw}' is not a valid UUID") }),
                );
            }
            raw.to_owned()
        }
        None => Uuid::new_v4().to_string(),
    };
    let record = TenantRecord {
        tenant_id,
        name: req.name.trim().to_owned(),
        domain: req.domain.trim().to_owned(),
        access_token_ttl_secs: req
            .access_token_ttl_secs
            .unwrap_or(DEFAULT_ACCESS_TOKEN_TTL_SECS)
            .max(1),
        refresh_token_ttl_secs: req
            .refresh_token_ttl_secs
            .unwrap_or(DEFAULT_REFRESH_TOKEN_TTL_SECS)
            .max(1),
        group_overage_threshold: req
            .group_overage_threshold
            .unwrap_or(DEFAULT_GROUP_OVERAGE_THRESHOLD),
    };
    match state.store.upsert_tenant(&record).await {
        Ok(()) => json_response(StatusCode::CREATED, &record),
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn list_apps(
    State(state): State<AdminExtState>,
    Query(query): Query<TenantFilterQuery>,
) -> Response<Body> {
    let raw_apps = match query.tenant.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(sel) => match state.store.resolve_tenant(sel).await {
            Ok(Some(t)) => state.store.list_applications(&t.tenant_id).await,
            Ok(None) => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("tenant '{sel}' not found") }),
                );
            }
            Err(err) => Err(err),
        },
        None => state.store.list_all_applications().await,
    };
    match raw_apps {
        Ok(apps) => {
            let views: Vec<AdminAppView> = apps.into_iter().map(AdminAppView::from).collect();
            json_response(StatusCode::OK, &json!({ "apps": views }))
        }
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct CreateAppRequest {
    #[serde(default, alias = "tenant_id")]
    tenant: Option<String>,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    object_id: Option<String>,
    display_name: String,
    #[serde(default)]
    identifier_uris: Vec<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    access_token_version: Option<u8>,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    managed_identity: bool,
    #[serde(default)]
    app_roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    federated_subjects: Vec<String>,
    #[serde(default)]
    federated_issuers: Vec<String>,
}

async fn create_app(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let req: CreateAppRequest = match read_json_body(body).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.display_name.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "display_name must not be empty" }),
        );
    }
    let tenant_sel = req.tenant.as_deref().unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };
    let client_id = match req
        .client_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if Uuid::parse_str(raw).is_err() {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("client_id '{raw}' is not a valid UUID") }),
                );
            }
            raw.to_owned()
        }
        None => Uuid::new_v4().to_string(),
    };
    let object_id = match req
        .object_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            if Uuid::parse_str(raw).is_err() {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("object_id '{raw}' is not a valid UUID") }),
                );
            }
            raw.to_owned()
        }
        None => client_id.clone(),
    };
    let version = match req.access_token_version.unwrap_or(2) {
        1 => TokenVersion::V1,
        2 => TokenVersion::V2,
        other => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &json!({ "error": format!("invalid access_token_version {other} (expected 1 or 2)") }),
            );
        }
    };
    let record = ApplicationRecord {
        tenant_id: tenant.tenant_id,
        client_id,
        object_id,
        display_name: req.display_name.trim().to_owned(),
        identifier_uris: req.identifier_uris,
        redirect_uris: req.redirect_uris,
        access_token_version: version,
        client_secret: req.client_secret.filter(|s| !s.is_empty()),
        managed_identity: req.managed_identity,
        app_roles: req.app_roles,
        scopes: req.scopes,
        federated_subjects: req.federated_subjects,
        federated_issuers: req.federated_issuers,
    };
    match state.store.upsert_application(&record).await {
        Ok(()) => json_response(StatusCode::CREATED, &AdminAppView::from(record)),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn delete_app(
    State(state): State<AdminExtState>,
    Path(client_id): Path<String>,
    Query(query): Query<TenantFilterQuery>,
) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let tenant_id = match query.tenant.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(sel) => match state.store.resolve_tenant(sel).await {
            Ok(Some(t)) => Some(t.tenant_id),
            Ok(None) => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("tenant '{sel}' not found") }),
                );
            }
            Err(err) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err.to_string() }),
                );
            }
        },
        None => None,
    };
    match state
        .store
        .delete_application(tenant_id.as_deref(), &client_id)
        .await
    {
        Ok(true) => json_response(
            StatusCode::OK,
            &json!({ "deleted": true, "client_id": client_id }),
        ),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("application '{client_id}' not found") }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn list_users(
    State(state): State<AdminExtState>,
    Query(query): Query<TenantFilterQuery>,
) -> Response<Body> {
    let users = match query.tenant.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(sel) => match state.store.resolve_tenant(sel).await {
            Ok(Some(t)) => state.store.list_users(&t.tenant_id).await,
            Ok(None) => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("tenant '{sel}' not found") }),
                );
            }
            Err(err) => Err(err),
        },
        None => state.store.list_all_users().await,
    };
    match users {
        Ok(users) => json_response(StatusCode::OK, &json!({ "users": users })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct CreateUserRequest {
    #[serde(default, alias = "tenant_id")]
    tenant: Option<String>,
    #[serde(default)]
    oid: Option<String>,
    upn: String,
    #[serde(alias = "name")]
    display_name: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

async fn create_user(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let req: CreateUserRequest = match read_json_body(body).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.upn.trim().is_empty() || req.display_name.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "upn and display_name must not be empty" }),
        );
    }
    let tenant_sel = req.tenant.as_deref().unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };
    let oid = match req.oid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => {
            if Uuid::parse_str(raw).is_err() {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": format!("oid '{raw}' is not a valid UUID") }),
                );
            }
            raw.to_owned()
        }
        None => Uuid::new_v4().to_string(),
    };
    let record = UserRecord {
        tenant_id: tenant.tenant_id,
        oid,
        upn: req.upn.trim().to_owned(),
        display_name: req.display_name.trim().to_owned(),
        email: req.email.filter(|e| !e.trim().is_empty()),
        groups: req.groups,
    };
    match state.store.upsert_user(&record).await {
        Ok(()) => json_response(StatusCode::CREATED, &record),
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn delete_user(
    State(state): State<AdminExtState>,
    Path(oid): Path<String>,
    Query(query): Query<TenantFilterQuery>,
) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let tenant_id = match query.tenant.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(sel) => match state.store.resolve_tenant(sel).await {
            Ok(Some(t)) => Some(t.tenant_id),
            Ok(None) => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("tenant '{sel}' not found") }),
                );
            }
            Err(err) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err.to_string() }),
                );
            }
        },
        None => None,
    };
    match state.store.delete_user(tenant_id.as_deref(), &oid).await {
        Ok(true) => json_response(StatusCode::OK, &json!({ "deleted": true, "oid": oid })),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("user '{oid}' not found") }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn list_assignments(
    State(state): State<AdminExtState>,
    Query(query): Query<TenantFilterQuery>,
) -> Response<Body> {
    let tenant_id = match query.tenant.as_deref().filter(|t| !t.trim().is_empty()) {
        Some(sel) => match state.store.resolve_tenant(sel).await {
            Ok(Some(t)) => Some(t.tenant_id),
            Ok(None) => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": format!("tenant '{sel}' not found") }),
                );
            }
            Err(err) => {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": err.to_string() }),
                );
            }
        },
        None => None,
    };
    match state.store.list_assignments(tenant_id.as_deref()).await {
        Ok(assignments) => json_response(StatusCode::OK, &json!({ "assignments": assignments })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct CreateAssignmentRequest {
    #[serde(default, alias = "tenant_id")]
    tenant: Option<String>,
    #[serde(alias = "resource_client_id")]
    resource: String,
    #[serde(alias = "principal_oid")]
    principal: String,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    scopes: Vec<String>,
}

async fn create_assignment(State(state): State<AdminExtState>, body: Body) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let req: CreateAssignmentRequest = match read_json_body(body).await {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    if req.resource.trim().is_empty() || req.principal.trim().is_empty() {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "resource and principal must not be empty" }),
        );
    }
    let tenant_sel = req.tenant.as_deref().unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };
    let resource_client_id = match state
        .store
        .find_application(&tenant.tenant_id, req.resource.trim())
        .await
    {
        Ok(Some(app)) => app.client_id,
        Ok(None) if Uuid::parse_str(req.resource.trim()).is_ok() => req.resource.trim().to_owned(),
        Ok(None) => {
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({ "error": format!("resource '{}' not found", req.resource) }),
            );
        }
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                &json!({ "error": err.to_string() }),
            );
        }
    };
    let principal_oid = if let Ok(Some(user)) = state
        .store
        .find_user(&tenant.tenant_id, req.principal.trim())
        .await
    {
        user.oid
    } else if let Ok(Some(app)) = state
        .store
        .find_application(&tenant.tenant_id, req.principal.trim())
        .await
    {
        app.object_id
    } else if Uuid::parse_str(req.principal.trim()).is_ok() {
        req.principal.trim().to_owned()
    } else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("principal '{}' not found", req.principal) }),
        );
    };

    let record = AssignmentRecord {
        tenant_id: tenant.tenant_id,
        resource_client_id,
        principal_oid,
        roles: req.roles,
        scopes: req.scopes,
    };
    match state.store.upsert_assignment(&record).await {
        Ok(()) => json_response(StatusCode::CREATED, &record),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

#[derive(Debug, Default, Deserialize)]
struct DeleteAssignmentQuery {
    tenant: Option<String>,
    resource: Option<String>,
    principal: Option<String>,
}

async fn delete_assignment(
    State(state): State<AdminExtState>,
    Query(query): Query<DeleteAssignmentQuery>,
) -> Response<Body> {
    if let Some(resp) = require_mutation_allowed(&state) {
        return resp;
    }
    let Some(resource) = query
        .resource
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "query parameter 'resource' is required" }),
        );
    };
    let Some(principal) = query
        .principal
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": "query parameter 'principal' is required" }),
        );
    };
    let tenant_sel = query
        .tenant
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("common");
    let Ok(Some(tenant)) = state.store.resolve_tenant(tenant_sel).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": format!("tenant '{tenant_sel}' not found") }),
        );
    };

    let resource_id = state
        .store
        .find_application(&tenant.tenant_id, resource)
        .await
        .ok()
        .flatten()
        .map_or_else(|| resource.to_owned(), |a| a.client_id);
    let principal_oid =
        if let Ok(Some(u)) = state.store.find_user(&tenant.tenant_id, principal).await {
            u.oid
        } else if let Ok(Some(a)) = state
            .store
            .find_application(&tenant.tenant_id, principal)
            .await
        {
            a.object_id
        } else {
            principal.to_owned()
        };

    match state
        .store
        .delete_assignment(&tenant.tenant_id, &resource_id, &principal_oid)
        .await
    {
        Ok(true) => json_response(StatusCode::OK, &json!({ "deleted": true })),
        Ok(false) => json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": "assignment not found" }),
        ),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn list_pending_device_codes(State(state): State<AdminExtState>) -> Response<Body> {
    match state.store.list_pending_device_codes().await {
        Ok(pending) => json_response(StatusCode::OK, &json!({ "pending_device_codes": pending })),
        Err(err) => json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            &json!({ "error": err.to_string() }),
        ),
    }
}

async fn read_json_body<T: serde::de::DeserializeOwned>(body: Body) -> Result<T, Response<Body>> {
    let Ok(bytes) = to_bytes(body, MAX_ADMIN_BODY_BYTES).await else {
        return Err(json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &json!({ "error": "request body exceeds 32 KiB limit" }),
        ));
    };
    serde_json::from_slice(&bytes).map_err(|err| {
        json_response(
            StatusCode::BAD_REQUEST,
            &json!({ "error": format!("invalid request JSON: {err}") }),
        )
    })
}

fn internal_err(msg: &str) -> Response<Body> {
    json_response(StatusCode::INTERNAL_SERVER_ERROR, &json!({ "error": msg }))
}
