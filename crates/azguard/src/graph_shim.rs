//! Opt-in Microsoft Graph shim (`--graph-shim`) for resolving group overage, user profiles,
//! groups, applications, service principals, and tenant organization metadata offline.
//!
//! Every route enforces Bearer RS256 verification against live JWKS, `TestClock` `exp`/`nbf`
//! checks, and live CAE revocation challenges via [`authenticate_bearer`].

use crate::http::{HttpState, internal_error, json_response, resolve_base_url};
use crate::http_identity::authenticate_bearer;
use crate::store::{ApplicationRecord, UserRecord};
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Response, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MAX_GRAPH_BODY_BYTES: usize = 32 * 1024;

/// `GET /v1.0/me` — returns the authenticated seeded persona in Microsoft Graph user shape.
pub async fn graph_me(State(state): State<HttpState>, headers: HeaderMap) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &claims.oid).await else {
        return not_found_graph("Resource does not exist.");
    };
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#users/$entity"),
            "id": user.oid,
            "displayName": user.display_name,
            "userPrincipalName": user.upn,
            "mail": user.email,
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct GraphUsersQuery {
    #[serde(rename = "$top")]
    pub top: Option<usize>,
    #[serde(rename = "$search")]
    pub search: Option<String>,
    #[serde(rename = "$filter")]
    pub filter: Option<String>,
}

/// `GET /v1.0/users` — lists users in the token's tenant with optional `$top`, `$search`, `$filter`.
pub async fn graph_list_users(
    State(state): State<HttpState>,
    headers: HeaderMap,
    Query(query): Query<GraphUsersQuery>,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(users) = state.store.list_users(&claims.tid).await else {
        return internal_error();
    };

    let search_needle = query.search.as_deref().and_then(extract_search_needle);
    let filter_needle = query.filter.as_deref().and_then(extract_filter_needle);

    let mut filtered: Vec<Value> = users
        .into_iter()
        .filter(|u| {
            let ok_search = search_needle
                .as_deref()
                .is_none_or(|n| user_matches_needle(u, n));
            let ok_filter = filter_needle
                .as_deref()
                .is_none_or(|n| user_matches_needle(u, n));
            ok_search && ok_filter
        })
        .map(graph_user_value)
        .collect();

    if let Some(top) = query.top {
        filtered.truncate(top);
    }

    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#users"),
            "value": filtered,
        }),
    )
}

/// `GET /v1.0/users/{id}` — looks up a user in the token's tenant by `oid` or `upn`.
pub async fn graph_get_user(
    State(state): State<HttpState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &user_id).await else {
        return not_found_graph(&format!("User '{user_id}' does not exist."));
    };
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#users/$entity"),
            "id": user.oid,
            "displayName": user.display_name,
            "userPrincipalName": user.upn,
            "mail": user.email,
        }),
    )
}

/// `GET /v1.0/users/{id}/memberOf` and `/transitiveMemberOf` — returns the user's seeded groups
/// so apps resolving Entra JWT group overage (`_claim_names`/`_claim_sources`) work offline.
pub async fn graph_user_member_of(
    State(state): State<HttpState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &user_id).await else {
        return not_found_graph(&format!("User '{user_id}' does not exist."));
    };
    let base = resolve_base_url(&state, &headers);
    let value: Vec<_> = user
        .groups
        .iter()
        .map(|gid| {
            json!({
                "@odata.type": "#microsoft.graph.group",
                "id": gid,
                "displayName": format!("group-{gid}"),
                "securityEnabled": true
            })
        })
        .collect();
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#directoryObjects"),
            "value": value
        }),
    )
}

#[derive(Debug, Deserialize)]
struct CheckMemberGroupsRequest {
    #[serde(rename = "groupIds")]
    group_ids: Vec<String>,
}

/// `POST /v1.0/users/{id}/checkMemberGroups` — checks which requested `groupIds` the user holds.
pub async fn graph_check_member_groups(
    State(state): State<HttpState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(bytes) = to_bytes(body, MAX_GRAPH_BODY_BYTES).await else {
        return bad_request_graph("Request body exceeds 32 KiB limit.");
    };
    let req: CheckMemberGroupsRequest = match serde_json::from_slice(&bytes) {
        Ok(r) => r,
        Err(err) => return bad_request_graph(&format!("Invalid checkMemberGroups body: {err}")),
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &user_id).await else {
        return not_found_graph(&format!("User '{user_id}' does not exist."));
    };

    let matched: Vec<String> = req
        .group_ids
        .into_iter()
        .filter(|gid| user.groups.iter().any(|ug| ug.eq_ignore_ascii_case(gid)))
        .collect();
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#Collection(Edm.String)"),
            "value": matched,
        }),
    )
}

/// `GET /v1.0/groups` — aggregates unique groups across tenant users with member counts.
pub async fn graph_list_groups(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(users) = state.store.list_users(&claims.tid).await else {
        return internal_error();
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for user in &users {
        for gid in &user.groups {
            *counts.entry(gid.clone()).or_insert(0) += 1;
        }
    }
    let value: Vec<Value> = counts
        .into_iter()
        .map(|(gid, count)| {
            json!({
                "@odata.type": "#microsoft.graph.group",
                "id": gid,
                "displayName": format!("group-{gid}"),
                "securityEnabled": true,
                "memberCount": count,
            })
        })
        .collect();
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#groups"),
            "value": value,
        }),
    )
}

/// `GET /v1.0/groups/{id}` — returns metadata and member count for one aggregated group.
pub async fn graph_get_group(
    State(state): State<HttpState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(users) = state.store.list_users(&claims.tid).await else {
        return internal_error();
    };
    let mut canonical_id: Option<String> = None;
    let mut count = 0usize;
    for user in &users {
        if let Some(found) = user
            .groups
            .iter()
            .find(|g| g.eq_ignore_ascii_case(&group_id))
        {
            if canonical_id.is_none() {
                canonical_id = Some(found.clone());
            }
            count += 1;
        }
    }
    let Some(gid) = canonical_id else {
        return not_found_graph(&format!("Group '{group_id}' does not exist."));
    };
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#groups/$entity"),
            "@odata.type": "#microsoft.graph.group",
            "id": gid,
            "displayName": format!("group-{gid}"),
            "securityEnabled": true,
            "memberCount": count,
        }),
    )
}

/// `GET /v1.0/groups/{id}/members` — returns all tenant users belonging to `group_id`.
pub async fn graph_group_members(
    State(state): State<HttpState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(users) = state.store.list_users(&claims.tid).await else {
        return internal_error();
    };
    let members: Vec<Value> = users
        .into_iter()
        .filter(|u| u.groups.iter().any(|g| g.eq_ignore_ascii_case(&group_id)))
        .map(|u| {
            json!({
                "@odata.type": "#microsoft.graph.user",
                "id": u.oid,
                "displayName": u.display_name,
                "userPrincipalName": u.upn,
                "mail": u.email,
            })
        })
        .collect();
    if members.is_empty() {
        return not_found_graph(&format!("Group '{group_id}' does not exist."));
    }
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#directoryObjects"),
            "value": members,
        }),
    )
}

/// `GET /v1.0/applications` — lists tenant applications (NEVER exposes `client_secret`).
pub async fn graph_list_applications(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(apps) = state.store.list_applications(&claims.tid).await else {
        return internal_error();
    };
    let value: Vec<Value> = apps
        .into_iter()
        .map(|app| graph_app_value(&app, false))
        .collect();
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#applications"),
            "value": value,
        }),
    )
}

/// `GET /v1.0/servicePrincipals` — lists tenant service principals (NEVER exposes `client_secret`).
pub async fn graph_list_service_principals(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(apps) = state.store.list_applications(&claims.tid).await else {
        return internal_error();
    };
    let value: Vec<Value> = apps
        .into_iter()
        .map(|app| graph_app_value(&app, true))
        .collect();
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#servicePrincipals"),
            "value": value,
        }),
    )
}

/// `GET /v1.0/organization` — returns tenant organization metadata (`id`, `displayName`, `verifiedDomains`).
pub async fn graph_organization(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(tenant)) = state.store.resolve_tenant(&claims.tid).await else {
        return not_found_graph("Organization does not exist.");
    };
    let base = resolve_base_url(&state, &headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#organization"),
            "value": [{
                "id": tenant.tenant_id,
                "displayName": tenant.name,
                "verifiedDomains": [{
                    "name": tenant.domain,
                    "isDefault": true,
                    "isInitial": true,
                }],
            }],
        }),
    )
}

fn graph_user_value(user: UserRecord) -> Value {
    json!({
        "id": user.oid,
        "displayName": user.display_name,
        "userPrincipalName": user.upn,
        "mail": user.email,
    })
}

fn graph_app_value(app: &ApplicationRecord, service_principal: bool) -> Value {
    let app_roles: Vec<Value> = app
        .app_roles
        .iter()
        .map(|role| {
            json!({
                "value": role,
                "displayName": role,
                "isEnabled": true,
                "allowedMemberTypes": ["Application", "User"],
            })
        })
        .collect();
    if service_principal {
        json!({
            "@odata.type": "#microsoft.graph.servicePrincipal",
            "id": app.object_id,
            "appId": app.client_id,
            "displayName": app.display_name,
            "identifierUris": app.identifier_uris,
            "appRoles": app_roles,
            "servicePrincipalType": if app.managed_identity { "ManagedIdentity" } else { "Application" },
        })
    } else {
        json!({
            "@odata.type": "#microsoft.graph.application",
            "id": app.object_id,
            "appId": app.client_id,
            "displayName": app.display_name,
            "identifierUris": app.identifier_uris,
            "appRoles": app_roles,
        })
    }
}

fn extract_search_needle(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let needle = trimmed
        .split_once(':')
        .map_or(trimmed, |(_, rhs)| rhs.trim())
        .trim_matches('"')
        .trim_matches('\'');
    (!needle.is_empty()).then(|| needle.to_ascii_lowercase())
}

fn extract_filter_needle(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Extract single-quoted literal from OData filters like `startswith(displayName,'Alice')`
    // or `userPrincipalName eq 'alice@contoso.local'`, falling back to plain substring matching.
    if let Some(start) = trimmed.find('\'')
        && let Some(end_rel) = trimmed[start + 1..].find('\'')
    {
        let literal = &trimmed[start + 1..start + 1 + end_rel];
        if !literal.is_empty() {
            return Some(literal.to_ascii_lowercase());
        }
    }
    Some(trimmed.to_ascii_lowercase())
}

fn user_matches_needle(user: &UserRecord, needle_lower: &str) -> bool {
    user.display_name
        .to_ascii_lowercase()
        .contains(needle_lower)
        || user.upn.to_ascii_lowercase().contains(needle_lower)
        || user.oid.to_ascii_lowercase().contains(needle_lower)
        || user
            .email
            .as_deref()
            .is_some_and(|e| e.to_ascii_lowercase().contains(needle_lower))
}

fn not_found_graph(message: &str) -> Response<Body> {
    json_response(
        StatusCode::NOT_FOUND,
        &json!({
            "error": {
                "code": "Request_ResourceNotFound",
                "message": message,
            }
        }),
    )
}

fn bad_request_graph(message: &str) -> Response<Body> {
    json_response(
        StatusCode::BAD_REQUEST,
        &json!({
            "error": {
                "code": "Request_BadRequest",
                "message": message,
            }
        }),
    )
}
