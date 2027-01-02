//! Opt-in Microsoft Graph shim (`--graph-shim`) for resolving group overage, user profiles,
//! groups, applications, service principals, and tenant organization metadata offline.
//!
//! Every route enforces RS256 verification against live JWKS, `TestClock` `exp`/`nbf`
//! checks, and live CAE revocation challenges via [`authenticate_token`], and accepts only
//! tokens issued for Microsoft Graph or for Azguard itself.

use crate::http::{HttpState, internal_error, json_response, resolve_base_url};
use crate::http_identity::{authenticate_bearer, authenticate_token, unauthorized_bearer};
use crate::store::{ApplicationRecord, UserRecord};
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Response, StatusCode, header};
use axum::routing::{MethodRouter, get};
use azguard_oidc::claims::EntraClaims;
use azguard_oidc::oauth::{GRAPH_APP_ID, GRAPH_AUDIENCE};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const MAX_GRAPH_BODY_BYTES: usize = 32 * 1024;

/// The most `groupIds` one `checkMemberGroups` call may name, as in Microsoft Graph.
pub(crate) const MAX_CHECK_GROUP_IDS: usize = 20;

/// Accepts `Bearer <token>`, and a bare token with no scheme, which is what the Azure SQL
/// engine sends to Graph. The token's `tid` must name a tenant this directory holds.
pub(crate) async fn authenticate(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<EntraClaims, Response<Body>> {
    let claims = match headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
    {
        Some(token) if !token.is_empty() && !token.contains(' ') => {
            authenticate_token(state, headers, token).await
        }
        _ => authenticate_bearer(state, headers).await,
    }?;
    if !is_for_graph(state, headers, &claims).await? {
        return Err(unauthorized_bearer(
            "Access token validation failure. Invalid audience. \
             Request a token for https://graph.microsoft.com.",
        ));
    }
    match state.store.resolve_tenant(&claims.tid).await {
        Ok(Some(tenant)) if tenant.tenant_id.eq_ignore_ascii_case(&claims.tid) => Ok(claims),
        Ok(_) => Err(unauthorized_bearer(
            "Access token validation failure. The token's tenant is not a tenant this \
             directory holds.",
        )),
        Err(_) => Err(internal_error()),
    }
}

/// Whether the token's audience is Microsoft Graph or Azguard's own address, which is what the
/// Azure SQL engine asks for. Azguard's address is its configured URL or names, or the name in
/// `Host` on the port it listens on.
async fn is_for_graph(
    state: &HttpState,
    headers: &HeaderMap,
    claims: &EntraClaims,
) -> Result<bool, Response<Body>> {
    let host = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok());
    let names_graph = |uri: &str| {
        let trimmed = uri.trim_end_matches('/');
        [GRAPH_AUDIENCE, state.default_base_url.as_str()]
            .iter()
            .any(|known| trimmed.eq_ignore_ascii_case(known.trim_end_matches('/')))
            || state.own_address.is_own(uri, host)
    };
    if claims.aud.eq_ignore_ascii_case(GRAPH_APP_ID) || names_graph(&claims.aud) {
        return Ok(true);
    }
    // An app registered with one of those URIs gets its own client ID as the audience.
    let apps = state
        .store
        .list_applications(&claims.tid)
        .await
        .map_err(|_| internal_error())?;
    Ok(apps.iter().any(|app| {
        app.client_id.eq_ignore_ascii_case(&claims.aud)
            && app.identifier_uris.iter().any(|uri| names_graph(uri))
    }))
}

/// `GET /v1.0/me` — returns the authenticated seeded persona in Microsoft Graph user shape.
pub async fn graph_me(State(state): State<HttpState>, headers: HeaderMap) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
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

/// Directory collections served at `/v1.0/{name}` and `/v1.0/{tenant}/{name}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collection {
    Users,
    Groups,
    Applications,
    ServicePrincipals,
}

impl Collection {
    pub const ALL: [Self; 4] = [
        Self::Users,
        Self::Groups,
        Self::Applications,
        Self::ServicePrincipals,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Groups => "groups",
            Self::Applications => "applications",
            Self::ServicePrincipals => "servicePrincipals",
        }
    }

    /// Text fields that `eq` can compare.
    const fn filter_fields(self) -> &'static [&'static str] {
        match self {
            Self::Users => &["id", "displayName", "userPrincipalName", "mail"],
            Self::Groups => &["id", "displayName"],
            Self::Applications => &["id", "appId", "displayName"],
            Self::ServicePrincipals => &["id", "appId", "displayName", "servicePrincipalType"],
        }
    }
}

#[derive(Debug, Default, Deserialize)]
pub struct GraphListQuery {
    #[serde(rename = "$top")]
    pub top: Option<usize>,
    #[serde(rename = "$search")]
    pub search: Option<String>,
    #[serde(rename = "$filter")]
    pub filter: Option<String>,
    #[serde(rename = "$select")]
    pub select: Option<String>,
}

/// Route handler listing one [`Collection`].
pub fn graph_collection(kind: Collection) -> MethodRouter<HttpState> {
    get(
        move |State(state): State<HttpState>,
              tenant: Option<Path<String>>,
              headers: HeaderMap,
              Query(query): Query<GraphListQuery>| async move {
            graph_list(kind, &state, tenant.map(|Path(t)| t), &headers, &query).await
        },
    )
}

/// Lists a collection in the token's tenant. Application views NEVER expose `client_secret`.
async fn graph_list(
    kind: Collection,
    state: &HttpState,
    tenant: Option<String>,
    headers: &HeaderMap,
    query: &GraphListQuery,
) -> Response<Body> {
    let claims = match authenticate(state, headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    if let Some(selector) = tenant {
        match state.store.resolve_tenant(&selector).await {
            Ok(Some(t)) if t.tenant_id.eq_ignore_ascii_case(&claims.tid) => {}
            Ok(_) => return forbidden_graph("The token was issued for a different tenant."),
            Err(_) => return internal_error(),
        }
    }

    let filter = query
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|f| !f.is_empty());
    let known = kind.filter_fields();
    if let Some(field) = filter
        .into_iter()
        .flat_map(eq_filter_fields)
        .find(|field| !known.contains(field))
    {
        return bad_request_graph(&format!(
            "Azguard can't filter {} by '{field}'. Use one of: {}.",
            kind.name(),
            known.join(", ")
        ));
    }
    let exact = filter.and_then(parse_eq_filter);
    let mut rows: Vec<Value> = match kind {
        Collection::Users => {
            let Ok(users) = state.store.list_users(&claims.tid).await else {
                return internal_error();
            };
            let search = query.search.as_deref().and_then(extract_search_needle);
            let loose = match exact {
                Some(_) => None,
                None => filter.and_then(extract_filter_needle),
            };
            users
                .into_iter()
                .filter(|u| {
                    [&search, &loose]
                        .into_iter()
                        .flatten()
                        .all(|needle| user_matches_needle(u, needle))
                })
                .map(graph_user_value)
                .collect()
        }
        _ if filter.is_some() && exact.is_none() => {
            return bad_request_graph("Only `field eq 'value'` filters are supported here.");
        }
        Collection::Groups => {
            let Ok(users) = state.store.list_users(&claims.tid).await else {
                return internal_error();
            };
            graph_group_values(&users)
        }
        Collection::Applications | Collection::ServicePrincipals => {
            let Ok(apps) = state.store.list_applications(&claims.tid).await else {
                return internal_error();
            };
            apps.iter()
                .map(|app| graph_app_value(app, kind == Collection::ServicePrincipals))
                .collect()
        }
    };
    if let Some((field, wanted)) = &exact {
        rows.retain(|row| {
            row.get(field)
                .and_then(Value::as_str)
                .is_some_and(|value| value.eq_ignore_ascii_case(wanted))
        });
    }
    if let Some(top) = query.top {
        rows.truncate(top);
    }

    let base = resolve_base_url(state, headers);
    let context = format!("{base}/v1.0/$metadata#{}", kind.name());
    let fields: Vec<&str> = query
        .select
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|field| !field.is_empty())
        .collect();
    if fields.is_empty() {
        return json_response(
            StatusCode::OK,
            &json!({ "@odata.context": context, "value": rows }),
        );
    }
    json_response(
        StatusCode::OK,
        &SelectedPage {
            context: format!("{context}({})", fields.join(",")),
            value: rows
                .iter()
                .map(|row| SelectedRow {
                    row,
                    fields: &fields,
                })
                .collect(),
        },
    )
}

#[derive(Serialize)]
struct SelectedPage<'a> {
    #[serde(rename = "@odata.context")]
    context: String,
    value: Vec<SelectedRow<'a>>,
}

/// One row limited to `$select`, in the order requested. The Azure SQL engine was only seen to
/// accept replies in that order, and `serde_json` maps sort their keys.
struct SelectedRow<'a> {
    row: &'a Value,
    fields: &'a [&'a str],
}

impl Serialize for SelectedRow<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(self.fields.len()))?;
        for field in self.fields {
            map.serialize_entry(field, self.row.get(field).unwrap_or(&Value::Null))?;
        }
        map.end()
    }
}

/// Parses `field eq 'value'`, with or without parentheses. A quote inside the value is doubled.
fn parse_eq_filter(raw: &str) -> Option<(String, String)> {
    let mut text = raw.trim();
    while let Some(inner) = text.strip_prefix('(').and_then(|t| t.strip_suffix(')')) {
        text = inner.trim();
    }
    let (field, rest) = text.split_once(' ')?;
    let quoted = rest.trim_start().strip_prefix("eq ")?.trim();
    let value = quoted.strip_prefix('\'')?.strip_suffix('\'')?;
    let unescaped = value.replace("''", "\u{0}");
    let named = !field.is_empty() && field.bytes().all(|b| b.is_ascii_alphanumeric());
    (named && !unescaped.contains('\''))
        .then(|| (field.to_owned(), unescaped.replace('\u{0}', "'")))
}

/// Names every field an OData filter compares with `eq`, ignoring text inside quotes.
fn eq_filter_fields(raw: &str) -> Vec<&str> {
    raw.split('\'')
        .step_by(2)
        .flat_map(|text| {
            let words: Vec<&str> = text.split_whitespace().collect();
            words
                .windows(2)
                .filter(|pair| pair[1].eq_ignore_ascii_case("eq"))
                .filter_map(|pair| pair[0].trim_end_matches(')').rsplit('(').next())
                .filter(|field| !field.is_empty())
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Unique groups across the tenant's users, with member counts.
fn graph_group_values(users: &[UserRecord]) -> Vec<Value> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for gid in users.iter().flat_map(|user| &user.groups) {
        *counts.entry(gid).or_insert(0) += 1;
    }
    counts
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
        .collect()
}

/// `GET /v1.0/users/{id}` — looks up a user in the token's tenant by `oid` or `upn`.
pub async fn graph_get_user(
    State(state): State<HttpState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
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
    let claims = match authenticate(&state, &headers).await {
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

/// Reads a bounded `checkMemberGroups` body naming at most [`MAX_CHECK_GROUP_IDS`] group IDs.
pub(crate) async fn read_check_member_groups(body: Body) -> Result<Vec<String>, Response<Body>> {
    let Ok(bytes) = to_bytes(body, MAX_GRAPH_BODY_BYTES).await else {
        return Err(bad_request_graph("Request body exceeds 32 KiB limit."));
    };
    let req: CheckMemberGroupsRequest = serde_json::from_slice(&bytes)
        .map_err(|err| bad_request_graph(&format!("Invalid checkMemberGroups body: {err}")))?;
    if req.group_ids.len() > MAX_CHECK_GROUP_IDS {
        return Err(bad_request_graph(&format!(
            "groupIds can name at most {MAX_CHECK_GROUP_IDS} groups."
        )));
    }
    Ok(req.group_ids)
}

/// The requested IDs the member holds, in request order, as Graph's string collection.
pub(crate) fn member_groups_response(
    state: &HttpState,
    headers: &HeaderMap,
    held: &[String],
    requested: Option<Vec<String>>,
) -> Response<Body> {
    let value: Vec<String> = match requested {
        Some(ids) => ids
            .into_iter()
            .filter(|gid| held.iter().any(|ug| ug.eq_ignore_ascii_case(gid)))
            .collect(),
        None => held.to_vec(),
    };
    let base = resolve_base_url(state, headers);
    json_response(
        StatusCode::OK,
        &json!({
            "@odata.context": format!("{base}/v1.0/$metadata#Collection(Edm.String)"),
            "value": value,
        }),
    )
}

/// `POST /v1.0/users/{id}/checkMemberGroups` — checks which requested `groupIds` the user holds.
pub async fn graph_check_member_groups(
    State(state): State<HttpState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let group_ids = match read_check_member_groups(body).await {
        Ok(ids) => ids,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &user_id).await else {
        return not_found_graph(&format!("User '{user_id}' does not exist."));
    };
    member_groups_response(&state, &headers, &user.groups, Some(group_ids))
}

/// `GET /v1.0/groups/{id}` — returns metadata and member count for one aggregated group.
pub async fn graph_get_group(
    State(state): State<HttpState>,
    Path(group_id): Path<String>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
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
    let claims = match authenticate(&state, &headers).await {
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

/// `GET /v1.0/organization` — returns tenant organization metadata (`id`, `displayName`, `verifiedDomains`).
pub async fn graph_organization(
    State(state): State<HttpState>,
    headers: HeaderMap,
) -> Response<Body> {
    let claims = match authenticate(&state, &headers).await {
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

pub(crate) fn graph_user_value(user: UserRecord) -> Value {
    json!({
        "id": user.oid,
        "displayName": user.display_name,
        "userPrincipalName": user.upn,
        "mail": user.email,
    })
}

pub(crate) fn graph_app_value(app: &ApplicationRecord, service_principal: bool) -> Value {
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

pub(crate) fn not_found_graph(message: &str) -> Response<Body> {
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

fn forbidden_graph(message: &str) -> Response<Body> {
    json_response(
        StatusCode::FORBIDDEN,
        &json!({
            "error": {
                "code": "Authorization_RequestDenied",
                "message": message,
            }
        }),
    )
}

pub(crate) fn bad_request_graph(message: &str) -> Response<Body> {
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
