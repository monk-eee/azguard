//! On-Behalf-Of (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`) handler for Azguard
//! `v0.3.0`: exchanges a validated incoming user RS256 assertion for a downstream API token.

use crate::http::{
    HttpState, fit_claims_to_version, internal_error, json_response, now_iso, now_secs,
    resolve_base_url, resource_token_shape, token_issuer,
};
use crate::store::TenantRecord;
use crate::store_enterprise::Issued;
use axum::body::Body;
use axum::http::{HeaderMap, Response, StatusCode};
use azguard_oidc::claims::{
    EntraClaims, IdentityType, TokenVersion, apply_group_overage, mint_rs256_jwt, verify_rs256_jwt,
};
use azguard_oidc::oauth::{
    OAuthErrorBody, TokenResponse, constant_time_eq, extract_resource_from_scope,
};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

/// Handles Entra On-Behalf-Of (`jwt-bearer` with `requested_token_use=on_behalf_of`). The
/// client needs its secret, unless a `client_assertion` already proved who it is.
pub async fn handle_obo_grant(
    state: &HttpState,
    tenant: &TenantRecord,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    basic_id: Option<&str>,
    basic_secret: Option<&str>,
    client_is_proven: bool,
) -> Response<Body> {
    let requested_use = form
        .get("requested_token_use")
        .map(String::as_str)
        .unwrap_or_default();
    if requested_use != "on_behalf_of" {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter(
                "requested_token_use=on_behalf_of",
                now_iso(state.clock.as_ref()),
            ),
        );
    }

    let Some(client_id) = form
        .get("client_id")
        .map(String::as_str)
        .or(basic_id)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("client_id", now_iso(state.clock.as_ref())),
        );
    };
    let Some(assertion) = form
        .get("assertion")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("assertion", now_iso(state.clock.as_ref())),
        );
    };
    let Some(scope) = form
        .get("scope")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("scope", now_iso(state.clock.as_ref())),
        );
    };

    // 1. Authenticate middle-tier confidential client.
    let Ok(Some(middle_tier)) = state
        .store
        .find_application(&tenant.tenant_id, client_id)
        .await
    else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::invalid_client(
                &format!("Application '{client_id}' was not found."),
                now_iso(state.clock.as_ref()),
            ),
        );
    };
    if !client_is_proven {
        let provided_secret = form
            .get("client_secret")
            .map(String::as_str)
            .or(basic_secret)
            .filter(|s| !s.is_empty());
        let Some(expected_secret) = middle_tier.client_secret.as_deref() else {
            return json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::invalid_client_secret(now_iso(state.clock.as_ref())),
            );
        };
        let Some(provided_secret) = provided_secret else {
            return json_response(
                StatusCode::BAD_REQUEST,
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

    // 2. Verify incoming user assertion signature, lifetime, audience, and CAE revocations.
    let Ok(entries) = state.store.load_keys().await else {
        return internal_error();
    };
    let jwks: Vec<_> = entries.iter().map(|e| e.key.to_jwk(None)).collect();
    let jwk_refs: Vec<_> = jwks.iter().collect();
    let (_hdr, user_claims) = match verify_rs256_jwt(assertion, &jwk_refs) {
        Ok(pair) => pair,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::invalid_obo_assertion(
                    "Assertion failed RS256 signature verification.",
                    now_iso(state.clock.as_ref()),
                ),
            );
        }
    };

    let now = now_secs(state.clock.as_ref());
    if now > user_claims.exp || now < user_claims.nbf {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::invalid_obo_assertion(
                "Assertion has expired or is not yet valid.",
                now_iso(state.clock.as_ref()),
            ),
        );
    }

    let aud_matches = user_claims.aud.eq_ignore_ascii_case(&middle_tier.client_id)
        || middle_tier.identifier_uris.iter().any(|u| {
            u.trim_end_matches('/')
                .eq_ignore_ascii_case(user_claims.aud.trim_end_matches('/'))
        });
    if !aud_matches {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::invalid_obo_assertion(
                "Assertion audience does not match the middle-tier client_id.",
                now_iso(state.clock.as_ref()),
            ),
        );
    }

    // Read before the check, so that a revocation after the check stops the new token too.
    let Ok(issued) = state.store.issued_now().await else {
        return internal_error();
    };
    if let Ok(Some(_nbf)) = state
        .store
        .revocation_not_before(
            &tenant.tenant_id,
            &user_claims.oid,
            user_claims.azp.as_deref().or(user_claims.appid.as_deref()),
            &user_claims.uti,
            Issued::of_token(user_claims.iat, &user_claims.rh),
        )
        .await
    {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::interaction_required_cae(
                "Incoming assertion was revoked by Continuous Access Evaluation.",
                now_iso(state.clock.as_ref()),
            ),
        );
    }

    // 3. Resolve downstream target resource and user roles/scopes/groups.
    let first_scope = scope.split_whitespace().next().unwrap_or(scope);
    let target = first_scope
        .rsplit_once('/')
        .map(|(prefix, _)| prefix)
        .filter(|prefix| !prefix.is_empty() && !prefix.ends_with(":/"))
        .or_else(|| extract_resource_from_scope(scope))
        .unwrap_or(first_scope);
    let downstream_app = state
        .store
        .find_application(&tenant.tenant_id, target)
        .await
        .ok()
        .flatten();
    let (aud, version, roles, assigned_scopes) = match downstream_app {
        Some(ref app) => {
            let (roles, scopes) = state
                .store
                .roles_and_scopes_for(&tenant.tenant_id, &app.client_id, &user_claims.oid)
                .await
                .unwrap_or_default();
            let aud = if target.starts_with("api://") {
                target.to_owned()
            } else {
                app.client_id.clone()
            };
            (aud, app.access_token_version, roles, scopes)
        }
        None => (target.to_owned(), TokenVersion::V2, Vec::new(), Vec::new()),
    };
    let (aud, version) = resource_token_shape(target, aud, version);

    let mut delegated = Vec::new();
    for part in scope.split_whitespace() {
        if let Some((_, perm)) = part.rsplit_once('/')
            && perm != ".default"
            && !perm.is_empty()
        {
            delegated.push(perm.to_owned());
        }
    }
    for s in assigned_scopes {
        if !delegated.contains(&s) {
            delegated.push(s);
        }
    }

    let base = resolve_base_url(state, headers);
    let base_trimmed = base.trim_end_matches('/');
    let iss = token_issuer(&base, &tenant.tenant_id, version);

    let user_record = state
        .store
        .find_user(&tenant.tenant_id, &user_claims.oid)
        .await
        .ok()
        .flatten();
    let groups = user_record
        .as_ref()
        .map_or_else(|| user_claims.groups.clone(), |u| u.groups.clone());

    let mut downstream_claims = EntraClaims {
        aud,
        iss,
        iat: issued.at_secs,
        nbf: issued.at_secs,
        exp: issued.at_secs + tenant.access_token_ttl_secs,
        tid: tenant.tenant_id.clone(),
        oid: user_claims.oid.clone(),
        sub: user_claims.sub.clone(),
        azp: Some(middle_tier.client_id.clone()),
        azpacr: Some("1".to_owned()),
        appid: Some(middle_tier.client_id.clone()),
        idtyp: Some(IdentityType::User.as_claim().to_owned()),
        ver: version.as_claim().to_owned(),
        roles,
        scp: (!delegated.is_empty()).then(|| delegated.join(" ")),
        upn: user_claims.upn.clone(),
        name: user_claims.name.clone(),
        preferred_username: user_claims.preferred_username.clone(),
        email: user_claims.email.clone(),
        groups: Vec::new(),
        claim_names: BTreeMap::new(),
        claim_sources: BTreeMap::new(),
        xms_cc: vec!["CP1".to_owned()],
        uti: Uuid::new_v4().simple().to_string(),
        rh: issued.rh(),
    };
    fit_claims_to_version(&mut downstream_claims, version);

    let member_of_url = format!("{base_trimmed}/v1.0/users/{}/memberOf", user_claims.oid);
    apply_group_overage(
        &mut downstream_claims,
        groups,
        tenant.group_overage_threshold,
        &member_of_url,
    );

    let Ok(Some(signing_key)) = state.store.signing_key_until(downstream_claims.exp).await else {
        return internal_error();
    };
    let Ok(minted) = mint_rs256_jwt(&signing_key, &downstream_claims) else {
        return internal_error();
    };
    json_response(
        StatusCode::OK,
        &TokenResponse {
            token_type: "Bearer".to_owned(),
            expires_in: tenant.access_token_ttl_secs,
            ext_expires_in: tenant.access_token_ttl_secs,
            access_token: minted.into_string(),
            scope: Some(scope.to_owned()),
            id_token: None,
            refresh_token: None,
        },
    )
}
