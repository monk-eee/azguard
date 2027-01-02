//! The Microsoft Graph directory-object calls other products use to resolve a caller against
//! Azguard's directory (`--graph-shim`): `GET /v1.0/directoryObjects/{id}`, and
//! `checkMemberGroups` and `getMemberGroups` on `/v1.0/users/{id}` and
//! `/v1.0/directoryObjects/{id}`.
//!
//! A directory object is a user (matched by object ID only), an application's service
//! principal, or a group, always in the tenant of the token. Service principals hold no group
//! memberships in Azguard's model, so their member-group calls return an empty collection.

use crate::graph_shim::{
    authenticate, bad_request_graph, graph_app_value, member_groups_response, not_found_graph,
    read_check_member_groups,
};
use crate::http::{HttpState, internal_error, json_response, resolve_base_url};
use crate::store::UserRecord;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Response, StatusCode};
use serde::Deserialize;
use serde_json::json;

/// `getMemberGroups` bodies are one small object.
const MAX_GET_MEMBER_GROUPS_BODY_BYTES: usize = 1024;

/// A directory object in one tenant.
enum DirectoryObject {
    User(UserRecord),
    /// An application's service principal (its object ID).
    ServicePrincipal(Box<crate::store::ApplicationRecord>),
    Group {
        id: String,
        members: usize,
    },
}

impl DirectoryObject {
    /// The groups the object is a direct member of.
    fn groups(&self) -> &[String] {
        match self {
            Self::User(user) => &user.groups,
            Self::ServicePrincipal(_) | Self::Group { .. } => &[],
        }
    }
}

async fn find_object(
    state: &HttpState,
    tenant_id: &str,
    id: &str,
) -> Result<Option<DirectoryObject>, Response<Body>> {
    let users = state
        .store
        .list_users(tenant_id)
        .await
        .map_err(|_| internal_error())?;
    if let Some(user) = users.iter().find(|user| user.oid.eq_ignore_ascii_case(id)) {
        return Ok(Some(DirectoryObject::User(user.clone())));
    }
    let apps = state
        .store
        .list_applications(tenant_id)
        .await
        .map_err(|_| internal_error())?;
    if let Some(app) = apps
        .into_iter()
        .find(|app| app.object_id.eq_ignore_ascii_case(id))
    {
        return Ok(Some(DirectoryObject::ServicePrincipal(Box::new(app))));
    }
    let mut group = None;
    let mut members = 0usize;
    for found in users
        .iter()
        .filter_map(|user| user.groups.iter().find(|g| g.eq_ignore_ascii_case(id)))
    {
        group.get_or_insert_with(|| found.clone());
        members += 1;
    }
    Ok(group.map(|id| DirectoryObject::Group { id, members }))
}

/// Finds a user by object ID or UPN, or any other directory object by object ID.
async fn find_member(
    state: &HttpState,
    tenant_id: &str,
    id: &str,
    users_only: bool,
) -> Result<DirectoryObject, Response<Body>> {
    let missing = || not_found_graph(&format!("Resource '{id}' does not exist."));
    if users_only {
        return match state.store.find_user(tenant_id, id).await {
            Ok(Some(user)) => Ok(DirectoryObject::User(user)),
            Ok(None) => Err(missing()),
            Err(_) => Err(internal_error()),
        };
    }
    find_object(state, tenant_id, id).await?.ok_or_else(missing)
}

/// `GET /v1.0/directoryObjects/{id}` — a user, service principal or group in the token's
/// tenant, with its `@odata.type`.
pub async fn graph_directory_object(
    State(state): State<HttpState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
        Ok(claims) => claims,
        Err(resp) => return resp,
    };
    let object = match find_object(&state, &claims.tid, &id).await {
        Ok(Some(object)) => object,
        Ok(None) => return not_found_graph(&format!("Resource '{id}' does not exist.")),
        Err(resp) => return resp,
    };
    let base = resolve_base_url(&state, &headers);
    let mut value = match &object {
        DirectoryObject::User(user) => json!({
            "@odata.type": "#microsoft.graph.user",
            "id": user.oid,
            "displayName": user.display_name,
            "userPrincipalName": user.upn,
            "mail": user.email,
        }),
        DirectoryObject::ServicePrincipal(app) => graph_app_value(app, true),
        DirectoryObject::Group { id, members } => json!({
            "@odata.type": "#microsoft.graph.group",
            "id": id,
            "displayName": format!("group-{id}"),
            "securityEnabled": true,
            "memberCount": members,
        }),
    };
    if let Some(fields) = value.as_object_mut() {
        fields.insert(
            "@odata.context".to_owned(),
            json!(format!("{base}/v1.0/$metadata#directoryObjects/$entity")),
        );
    }
    json_response(StatusCode::OK, &value)
}

/// `POST /v1.0/directoryObjects/{id}/checkMemberGroups`.
pub async fn graph_object_check_member_groups(
    State(state): State<HttpState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
        Ok(claims) => claims,
        Err(resp) => return resp,
    };
    let group_ids = match read_check_member_groups(body).await {
        Ok(ids) => ids,
        Err(resp) => return resp,
    };
    match find_member(&state, &claims.tid, &id, false).await {
        Ok(object) => member_groups_response(&state, &headers, object.groups(), Some(group_ids)),
        Err(resp) => resp,
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GetMemberGroupsRequest {
    #[serde(rename = "securityEnabledOnly")]
    _security_enabled_only: bool,
}

async fn get_member_groups(
    state: &HttpState,
    id: &str,
    headers: &HeaderMap,
    body: Body,
    users_only: bool,
) -> Response<Body> {
    let claims = match authenticate(state, headers).await {
        Ok(claims) => claims,
        Err(resp) => return resp,
    };
    let Ok(bytes) = to_bytes(body, MAX_GET_MEMBER_GROUPS_BODY_BYTES).await else {
        return bad_request_graph("Request body exceeds 1 KiB limit.");
    };
    // Every seeded group is security-enabled, so both values of the flag return every group.
    if let Err(err) = serde_json::from_slice::<GetMemberGroupsRequest>(&bytes) {
        return bad_request_graph(&format!("Invalid getMemberGroups body: {err}"));
    }
    match find_member(state, &claims.tid, id, users_only).await {
        Ok(object) => member_groups_response(state, headers, object.groups(), None),
        Err(resp) => resp,
    }
}

/// `POST /v1.0/users/{id}/getMemberGroups` — every group the user is a member of.
pub async fn graph_user_get_member_groups(
    State(state): State<HttpState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    get_member_groups(&state, &id, &headers, body, true).await
}

/// `POST /v1.0/directoryObjects/{id}/getMemberGroups`.
pub async fn graph_object_get_member_groups(
    State(state): State<HttpState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    get_member_groups(&state, &id, &headers, body, false).await
}
