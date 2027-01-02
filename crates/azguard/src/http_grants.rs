//! OAuth 2.0 interactive & delegated grant handlers (`authorization_code`, `refresh_token`,
//! `device_code`) for Azguard `v0.2.0`.

use crate::faults::maybe_inject_http_fault;
use crate::http::{
    HttpState, fit_claims_to_version, internal_error, json_response, now_iso,
    parse_form_urlencoded, resolve_base_url, resource_token_shape, token_issuer,
};
use crate::store::{ApplicationRecord, TenantRecord, UserRecord};
use crate::store_grants::{AuthCodeOutcome, DevicePollOutcome, RefreshOutcome};
use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Response, StatusCode};
use azguard_oidc::claims::{
    EntraClaims, IdTokenClaims, IdentityType, TokenVersion, apply_group_overage, compute_at_hash,
    mint_rs256_id_token, mint_rs256_jwt,
};
use azguard_oidc::oauth::{
    DeviceAuthorizationResponse, OAuthErrorBody, TokenResponse, constant_time_eq,
    first_party_v1_app_id, verify_pkce_s256,
};
use std::collections::HashMap;
use uuid::Uuid;

const MAX_FORM_BODY_BYTES: usize = 64 * 1024;

/// `POST /{tenant}/oauth2/v2.0/devicecode` — issues a device code and user verification code.
pub async fn device_code_post(
    State(state): State<HttpState>,
    Path(tenant_seg): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response<Body> {
    let path = format!("/{tenant_seg}/oauth2/v2.0/devicecode");
    if let Some(fault) = maybe_inject_http_fault(state.faults.as_ref(), "POST", &path).await {
        return fault;
    }
    let Ok(bytes) = to_bytes(body, MAX_FORM_BODY_BYTES).await else {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            &OAuthErrorBody::missing_parameter("body <= 64 KiB", now_iso(state.clock.as_ref())),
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
    let Some(client_id) = form
        .get("client_id")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("client_id", now_iso(state.clock.as_ref())),
        );
    };
    let Ok(Some(app)) = state
        .store
        .find_application(&tenant.tenant_id, client_id)
        .await
    else {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::invalid_client(
                &format!("Application '{client_id}' was not found in the directory."),
                now_iso(state.clock.as_ref()),
            ),
        );
    };

    let scope = form
        .get("scope")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "openid profile offline_access".to_owned());
    let Ok(issued) = state
        .store
        .create_device_code(&tenant.tenant_id, &app.client_id, &scope)
        .await
    else {
        return internal_error();
    };
    let base = resolve_base_url(&state, &headers);
    let verification_uri = format!("{}/device", base.trim_end_matches('/'));
    let message = format!(
        "To sign in, use a web browser to open the page {verification_uri} and enter the code {} to authenticate.",
        issued.user_code
    );
    json_response(
        StatusCode::OK,
        &DeviceAuthorizationResponse {
            user_code: issued.user_code,
            device_code: issued.device_code,
            verification_uri,
            expires_in: issued.expires_in,
            interval: 5,
            message,
        },
    )
}

/// Handles `grant_type=authorization_code` with single-use consumption and PKCE `S256` verification.
pub async fn handle_authorization_code_grant(
    state: &HttpState,
    tenant: &TenantRecord,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    basic_id: Option<&str>,
    basic_secret: Option<&str>,
) -> Response<Body> {
    let Some(code) = form
        .get("code")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("code", now_iso(state.clock.as_ref())),
        );
    };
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
    let Some(redirect_uri) = form
        .get("redirect_uri")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("redirect_uri", now_iso(state.clock.as_ref())),
        );
    };

    let Ok(Some(caller)) = state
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

    // If a confidential client supplies client_secret, verify it in constant time.
    let provided_secret = form
        .get("client_secret")
        .map(String::as_str)
        .or(basic_secret)
        .filter(|s| !s.is_empty());
    if let (Some(expected), Some(provided)) = (caller.client_secret.as_deref(), provided_secret)
        && !constant_time_eq(provided.as_bytes(), expected.as_bytes())
    {
        return json_response(
            StatusCode::UNAUTHORIZED,
            &OAuthErrorBody::invalid_client_secret(now_iso(state.clock.as_ref())),
        );
    }

    let ticket = Ticket::AuthCode(code);
    let record = match state.store.find_auth_code(code).await {
        Ok(Some(record)) => record,
        Ok(None) => {
            return use_up(state, ticket, tenant)
                .await
                .err()
                .unwrap_or_else(internal_error);
        }
        Err(_) => return internal_error(),
    };
    if record.tenant_id != tenant.tenant_id
        || !record.client_id.eq_ignore_ascii_case(&caller.client_id)
        || record.redirect_uri != redirect_uri
    {
        return refuse(
            state,
            ticket,
            tenant,
            "Authorization code does not match client_id or redirect_uri.",
        )
        .await;
    }

    if let Some(challenge) = record.code_challenge.as_deref() {
        let Some(verifier) = form
            .get("code_verifier")
            .map(String::as_str)
            .filter(|s| !s.is_empty())
        else {
            let _ = use_up(state, ticket, tenant).await;
            return json_response(
                StatusCode::BAD_REQUEST,
                &OAuthErrorBody::missing_parameter("code_verifier", now_iso(state.clock.as_ref())),
            );
        };
        if !verify_pkce_s256(verifier, challenge) {
            return refuse(
                state,
                ticket,
                tenant,
                "PKCE code_verifier does not match code_challenge.",
            )
            .await;
        }
    }

    let user = match state
        .store
        .find_user(&tenant.tenant_id, &record.user_oid)
        .await
    {
        Ok(Some(user)) => user,
        Ok(None) => return refuse(state, ticket, tenant, "The user no longer exists.").await,
        Err(_) => return internal_error(),
    };
    issue_user_token_response(
        state,
        tenant,
        &caller,
        &user,
        &record.scope,
        record.nonce,
        ticket,
        headers,
    )
    .await
}

/// Handles `grant_type=refresh_token` with atomic rotation and family revocation on replay.
pub async fn handle_refresh_token_grant(
    state: &HttpState,
    tenant: &TenantRecord,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    basic_id: Option<&str>,
) -> Response<Body> {
    let Some(refresh_token) = form
        .get("refresh_token")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("refresh_token", now_iso(state.clock.as_ref())),
        );
    };
    let client_id = form
        .get("client_id")
        .map(String::as_str)
        .or(basic_id)
        .filter(|s| !s.is_empty());

    let ticket = Ticket::RefreshToken(refresh_token);
    let grant = match state.store.find_refresh_token(refresh_token).await {
        Ok(Some(grant)) => grant,
        Ok(None) => {
            return use_up(state, ticket, tenant)
                .await
                .err()
                .unwrap_or_else(internal_error);
        }
        Err(_) => return internal_error(),
    };
    if grant.tenant_id != tenant.tenant_id
        || client_id.is_some_and(|cid| !cid.eq_ignore_ascii_case(&grant.client_id))
    {
        return refuse(
            state,
            ticket,
            tenant,
            "Refresh token does not match tenant or client_id.",
        )
        .await;
    }

    let caller = match state
        .store
        .find_application(&tenant.tenant_id, &grant.client_id)
        .await
    {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return refuse(state, ticket, tenant, "The application no longer exists.").await;
        }
        Err(_) => return internal_error(),
    };
    let user = match state
        .store
        .find_user(&tenant.tenant_id, &grant.user_oid)
        .await
    {
        Ok(Some(user)) => user,
        Ok(None) => return refuse(state, ticket, tenant, "The user no longer exists.").await,
        Err(_) => return internal_error(),
    };

    let scope = form
        .get("scope")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or(grant.scope);
    issue_user_token_response(state, tenant, &caller, &user, &scope, None, ticket, headers).await
}

/// Handles `grant_type=urn:ietf:params:oauth:grant-type:device_code`. A client that proved who
/// it is, `proven_client`, can only use its own codes.
pub async fn handle_device_code_grant(
    state: &HttpState,
    tenant: &TenantRecord,
    headers: &HeaderMap,
    form: &HashMap<String, String>,
    proven_client: Option<&str>,
) -> Response<Body> {
    let Some(device_code) = form
        .get("device_code")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("device_code", now_iso(state.clock.as_ref())),
        );
    };

    let ticket = Ticket::DeviceCode(device_code);
    let (tenant_id, client_id, user_oid, scope) =
        match state.store.find_device_code(device_code).await {
            Ok(DevicePollOutcome::Approved {
                tenant_id,
                client_id,
                user_oid,
                scope,
            }) => (tenant_id, client_id, user_oid, scope),
            Ok(refused) => {
                if matches!(refused, DevicePollOutcome::Denied) {
                    let _ = use_up(state, ticket, tenant).await;
                }
                return device_code_refusal(state, &refused);
            }
            Err(_) => return internal_error(),
        };
    let refusal = if tenant_id != tenant.tenant_id {
        Some("Device code belongs to another tenant.")
    } else if proven_client.is_some_and(|proven| !proven.eq_ignore_ascii_case(&client_id)) {
        Some("Device code does not match client_id.")
    } else {
        None
    };
    if let Some(refusal) = refusal {
        return refuse(state, ticket, tenant, refusal).await;
    }
    let caller = match state.store.find_application(&tenant_id, &client_id).await {
        Ok(Some(caller)) => caller,
        Ok(None) => {
            return refuse(state, ticket, tenant, "The application no longer exists.").await;
        }
        Err(_) => return internal_error(),
    };
    let user = match state.store.find_user(&tenant_id, &user_oid).await {
        Ok(Some(user)) => user,
        Ok(None) => return refuse(state, ticket, tenant, "The user no longer exists.").await,
        Err(_) => return internal_error(),
    };
    issue_user_token_response(state, tenant, &caller, &user, &scope, None, ticket, headers).await
}

/// What a client redeems for tokens. Each works once.
#[derive(Clone, Copy)]
enum Ticket<'a> {
    AuthCode(&'a str),
    RefreshToken(&'a str),
    DeviceCode(&'a str),
}

/// Uses `ticket` up and returns the refresh token that replaces it, if it was one. Otherwise
/// returns why it can't be used.
///
/// Call this last. If a request stops after it, or its answer never arrives, the client has
/// nothing left to retry with, and a second try with an old refresh token signs the person out.
async fn use_up(
    state: &HttpState,
    ticket: Ticket<'_>,
    tenant: &TenantRecord,
) -> Result<Option<String>, Response<Body>> {
    let refusal = match ticket {
        Ticket::AuthCode(code) => match state.store.consume_auth_code(code).await {
            Ok(AuthCodeOutcome::Consumed(_)) => return Ok(None),
            Ok(AuthCodeOutcome::NotFound) => "Authorization code was not found.",
            Ok(AuthCodeOutcome::AlreadyUsed) => "Authorization code has already been redeemed.",
            Ok(AuthCodeOutcome::Expired) => "Authorization code has expired.",
            Ok(AuthCodeOutcome::Revoked) => return Err(revoked(state, "Authorization code")),
            Err(_) => return Err(internal_error()),
        },
        Ticket::RefreshToken(token) => match state
            .store
            .rotate_refresh_token(token, tenant.refresh_token_ttl_secs)
            .await
        {
            Ok(RefreshOutcome::Rotated(record)) => return Ok(Some(record.new_refresh_token)),
            Ok(RefreshOutcome::NotFound) => "Refresh token was not found.",
            Ok(RefreshOutcome::Expired) => "Refresh token has expired.",
            Ok(RefreshOutcome::SessionRevoked) => return Err(revoked(state, "Refresh token")),
            Ok(RefreshOutcome::ReusedAndFamilyRevoked) => {
                "Refresh token was already used; token family has been revoked."
            }
            Err(_) => return Err(internal_error()),
        },
        Ticket::DeviceCode(code) => match state.store.poll_device_code(code).await {
            Ok(DevicePollOutcome::Approved { .. }) => return Ok(None),
            Ok(refused) => return Err(device_code_refusal(state, &refused)),
            Err(_) => return Err(internal_error()),
        },
    };
    Err(json_response(
        StatusCode::BAD_REQUEST,
        &OAuthErrorBody::invalid_grant(refusal, now_iso(state.clock.as_ref())),
    ))
}

fn revoked(state: &HttpState, what: &str) -> Response<Body> {
    json_response(
        StatusCode::BAD_REQUEST,
        &OAuthErrorBody::interaction_required_cae(
            &format!("{what} blocked by Continuous Access Evaluation revocation."),
            now_iso(state.clock.as_ref()),
        ),
    )
}

/// Uses `ticket` up without giving tokens for it, and answers `invalid_grant`.
async fn refuse(
    state: &HttpState,
    ticket: Ticket<'_>,
    tenant: &TenantRecord,
    why: &str,
) -> Response<Body> {
    let _ = use_up(state, ticket, tenant).await;
    json_response(
        StatusCode::BAD_REQUEST,
        &OAuthErrorBody::invalid_grant(why, now_iso(state.clock.as_ref())),
    )
}

fn device_code_refusal(state: &HttpState, outcome: &DevicePollOutcome) -> Response<Body> {
    let now = now_iso(state.clock.as_ref());
    let error = match outcome {
        DevicePollOutcome::Pending => OAuthErrorBody::authorization_pending(now),
        DevicePollOutcome::Expired => OAuthErrorBody::expired_token(now),
        DevicePollOutcome::Denied => {
            OAuthErrorBody::access_denied("User declined device-code authorization.", now)
        }
        DevicePollOutcome::Revoked => return revoked(state, "Device code"),
        DevicePollOutcome::NotFound | DevicePollOutcome::Approved { .. } => {
            OAuthErrorBody::invalid_grant("Device code is invalid or already consumed.", now)
        }
    };
    json_response(StatusCode::BAD_REQUEST, &error)
}

#[allow(clippy::too_many_arguments)]
async fn issue_user_token_response(
    state: &HttpState,
    tenant: &TenantRecord,
    caller: &ApplicationRecord,
    user: &UserRecord,
    scope: &str,
    nonce: Option<String>,
    ticket: Ticket<'_>,
    headers: &HeaderMap,
) -> Response<Body> {
    let scopes: Vec<&str> = scope.split_whitespace().collect();
    let wants_openid = scopes.contains(&"openid");
    let wants_offline = scopes.contains(&"offline_access");

    // Resolve target API resource if a non-OIDC scope carries `<resource>/<perm>`, else target caller.
    let (aud, version, scp_value, roles) =
        resolve_user_target(state, tenant, caller, user, &scopes).await;

    let base = resolve_base_url(state, headers);
    let base_trimmed = base.trim_end_matches('/');
    let Ok(issued) = state.store.issued_now().await else {
        return internal_error();
    };
    let now = issued.at_secs;
    let exp = now + tenant.access_token_ttl_secs;

    let mut access_claims = EntraClaims {
        aud,
        iss: token_issuer(&base, &tenant.tenant_id, version),
        iat: now,
        nbf: now,
        exp,
        tid: tenant.tenant_id.clone(),
        oid: user.oid.clone(),
        sub: user.oid.clone(),
        azp: Some(caller.client_id.clone()),
        azpacr: Some("0".to_owned()),
        appid: Some(caller.client_id.clone()),
        idtyp: Some(IdentityType::User.as_claim().to_owned()),
        ver: version.as_claim().to_owned(),
        roles: roles.clone(),
        scp: scp_value,
        upn: Some(user.upn.clone()),
        name: Some(user.display_name.clone()),
        preferred_username: Some(user.upn.clone()),
        email: user.email.clone(),
        groups: Vec::new(),
        claim_names: std::collections::BTreeMap::new(),
        claim_sources: std::collections::BTreeMap::new(),
        xms_cc: vec!["CP1".to_owned()],
        uti: Uuid::new_v4().simple().to_string(),
        rh: issued.rh(),
    };
    fit_claims_to_version(&mut access_claims, version);
    let member_of_url = format!("{base_trimmed}/v1.0/users/{}/memberOf", user.oid);
    apply_group_overage(
        &mut access_claims,
        user.groups.clone(),
        tenant.group_overage_threshold,
        &member_of_url,
    );

    let Ok(Some(signing_key)) = state.store.signing_key_until(exp).await else {
        return internal_error();
    };
    let Ok(minted_at) = mint_rs256_jwt(&signing_key, &access_claims) else {
        return internal_error();
    };
    let at_string = minted_at.into_string();

    let id_token = if wants_openid {
        let id_claims = IdTokenClaims {
            aud: caller.client_id.clone(),
            iss: token_issuer(&base, &tenant.tenant_id, TokenVersion::V2),
            iat: now,
            nbf: now,
            exp,
            tid: tenant.tenant_id.clone(),
            oid: user.oid.clone(),
            sub: user.oid.clone(),
            ver: TokenVersion::V2.as_claim().to_owned(),
            preferred_username: Some(user.upn.clone()),
            name: Some(user.display_name.clone()),
            email: user.email.clone(),
            nonce,
            at_hash: Some(compute_at_hash(&at_string)),
            roles,
            groups: user.groups.clone(),
            uti: Uuid::new_v4().simple().to_string(),
            rh: issued.rh(),
        };
        match mint_rs256_id_token(&signing_key, &id_claims) {
            Ok(jwt) => Some(jwt.into_string()),
            Err(_) => return internal_error(),
        }
    } else {
        None
    };

    let first_refresh_token = if wants_offline && !matches!(ticket, Ticket::RefreshToken(_)) {
        let created = state
            .store
            .create_refresh_token(
                &tenant.tenant_id,
                &caller.client_id,
                &user.oid,
                scope,
                tenant.refresh_token_ttl_secs,
            )
            .await;
        match created {
            Ok(token) => Some(token),
            Err(_) => return internal_error(),
        }
    } else {
        None
    };
    // If another request was faster, nobody ever sees the tokens made here.
    let refresh_token = match use_up(state, ticket, tenant).await {
        Ok(rotated) => rotated.or(first_refresh_token),
        Err(refusal) => return refusal,
    };
    json_response(
        StatusCode::OK,
        &TokenResponse {
            token_type: "Bearer".to_owned(),
            expires_in: tenant.access_token_ttl_secs,
            ext_expires_in: tenant.access_token_ttl_secs,
            access_token: at_string,
            scope: Some(scope.to_owned()),
            id_token,
            refresh_token,
        },
    )
}

async fn resolve_user_target(
    state: &HttpState,
    tenant: &TenantRecord,
    caller: &ApplicationRecord,
    user: &UserRecord,
    scopes: &[&str],
) -> (String, TokenVersion, Option<String>, Vec<String>) {
    let mut resource_client_id = caller.client_id.clone();
    let mut aud = caller.client_id.clone();
    let mut version = TokenVersion::V2;
    let mut api_selected = false;
    let mut first_party: Option<&str> = None;
    let mut delegated = Vec::new();

    for &sc in scopes {
        if matches!(sc, "openid" | "profile" | "email" | "offline_access") {
            continue;
        }
        if let Some((prefix, perm)) = sc.rsplit_once('/') {
            let registered = state
                .store
                .find_application(&tenant.tenant_id, prefix)
                .await
                .ok()
                .flatten();
            if let Some(app_id) = first_party_v1_app_id(prefix) {
                // A token has one audience, and another requested API keeps it.
                if api_selected || first_party.is_some_and(|id| id != app_id) {
                    continue;
                }
                first_party = Some(app_id);
                resource_client_id =
                    registered.map_or_else(|| app_id.to_owned(), |app| app.client_id);
                (aud, version) = resource_token_shape(prefix, aud, TokenVersion::V1);
            } else if let Some(res_app) = registered {
                if first_party.take().is_some() {
                    // A first-party resource came first: drop its permissions.
                    delegated.clear();
                }
                api_selected = true;
                resource_client_id = res_app.client_id.clone();
                let registered_aud = if prefix.starts_with("api://") {
                    prefix.to_owned()
                } else {
                    res_app.client_id
                };
                (aud, version) =
                    resource_token_shape(prefix, registered_aud, res_app.access_token_version);
            }
            if perm != ".default" && !perm.is_empty() {
                delegated.push(perm.to_owned());
            }
        } else {
            delegated.push(sc.to_owned());
        }
    }

    let (roles, assigned_scopes) = state
        .store
        .roles_and_scopes_for(&tenant.tenant_id, &resource_client_id, &user.oid)
        .await
        .unwrap_or_default();
    for s in assigned_scopes {
        if !delegated.contains(&s) {
            delegated.push(s);
        }
    }
    let scp = (!delegated.is_empty()).then(|| delegated.join(" "));
    (aud, version, scp, roles)
}
