//! Opt-in minimal Microsoft Graph shim (`--graph-shim`) for resolving group overage and user
//! profile metadata offline (`/v1.0/me`, `/v1.0/users/{id}/memberOf`, `/transitiveMemberOf`).

use crate::http::{HttpState, internal_error, json_response, now_secs, resolve_base_url};
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use azguard_oidc::claims::{EntraClaims, verify_rs256_jwt};
use azguard_oidc::oauth::cae_www_authenticate_header;
use serde_json::json;

/// `GET /v1.0/me` — returns the authenticated seeded persona in Microsoft Graph user shape.
pub async fn graph_me(State(state): State<HttpState>, headers: HeaderMap) -> Response<Body> {
    let claims = match authenticate_graph_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &claims.oid).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({
                "error": {
                    "code": "Request_ResourceNotFound",
                    "message": "Resource does not exist."
                }
            }),
        );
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
    let claims = match authenticate_graph_bearer(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let Ok(Some(user)) = state.store.find_user(&claims.tid, &user_id).await else {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({
                "error": {
                    "code": "Request_ResourceNotFound",
                    "message": format!("User '{user_id}' does not exist.")
                }
            }),
        );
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

async fn authenticate_graph_bearer(
    state: &HttpState,
    headers: &HeaderMap,
) -> Result<EntraClaims, Response<Body>> {
    let Some(raw) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return Err(unauthorized_graph("Missing Bearer token."));
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return Err(unauthorized_graph("Malformed Authorization header."));
    };
    if !scheme.eq_ignore_ascii_case("bearer") || token.trim().is_empty() {
        return Err(unauthorized_graph("Expected Bearer token."));
    }

    let entries = state
        .store
        .load_keys()
        .await
        .map_err(|_| internal_error())?;
    let jwks: Vec<_> = entries.iter().map(|e| e.key.to_jwk(None)).collect();
    let jwk_refs: Vec<_> = jwks.iter().collect();
    let (_hdr, claims) = verify_rs256_jwt(token.trim(), &jwk_refs)
        .map_err(|_| unauthorized_graph("Invalid JWT signature."))?;

    let now = now_secs(state.clock.as_ref());
    if now > claims.exp || now < claims.nbf {
        return Err(unauthorized_graph(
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
            claims.iat,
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

fn unauthorized_graph(message: &str) -> Response<Body> {
    json_response(
        StatusCode::UNAUTHORIZED,
        &json!({
            "error": {
                "code": "InvalidAuthenticationToken",
                "message": message
            }
        }),
    )
}
