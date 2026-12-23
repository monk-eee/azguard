//! Client assertions: proof that a confidential client holds a private key, sent instead of a
//! client secret (`client_assertion_type=...:jwt-bearer`).

use crate::http::{HttpState, internal_error, json_response, now_iso, now_secs};
use crate::store::{ApplicationRecord, TenantRecord};
use axum::body::Body;
use axum::http::{Response, StatusCode};
use azguard_oidc::certificate::verify_certificate_assertion;
use azguard_oidc::claims::verify_rs256_raw;
use azguard_oidc::oauth::{
    JWT_BEARER_CLIENT_ASSERTION_TYPE, OAuthErrorBody, WORKLOAD_IDENTITY_AUDIENCE,
};
use serde_json::Value;
use std::collections::HashMap;

/// Clock difference allowed for assertions signed with an app's own certificate, as in Entra.
const CLOCK_SKEW_SECS: i64 = 300;

/// Finds the client that the request's `client_assertion` proves, or returns the refusal.
pub(crate) async fn prove_client(
    state: &HttpState,
    tenant: &TenantRecord,
    client_id: Option<&str>,
    form: &HashMap<String, String>,
    token_endpoints: &[String],
) -> Result<ApplicationRecord, Response<Body>> {
    let now = || now_iso(state.clock.as_ref());
    let Some(client_id) = client_id else {
        return Err(json_response(
            StatusCode::BAD_REQUEST,
            &OAuthErrorBody::missing_parameter("client_id", now()),
        ));
    };
    let client = state
        .store
        .find_application(&tenant.tenant_id, client_id)
        .await
        .map_err(|_| internal_error())?
        .ok_or_else(|| {
            json_response(
                StatusCode::UNAUTHORIZED,
                &OAuthErrorBody::invalid_client(
                    &format!("Application '{client_id}' was not found."),
                    now(),
                ),
            )
        })?;
    check_client_assertion(state, &client, form, token_endpoints)
        .await
        .map_err(|refusal| json_response(StatusCode::UNAUTHORIZED, refusal.as_ref()))?;
    Ok(client)
}

/// Checks the `client_assertion` in `form` for `caller`. Returns `false` if there is none.
pub(crate) async fn check_client_assertion(
    state: &HttpState,
    caller: &ApplicationRecord,
    form: &HashMap<String, String>,
    token_endpoints: &[String],
) -> Result<bool, Box<OAuthErrorBody>> {
    let Some(assertion) = form.get("client_assertion").filter(|a| !a.is_empty()) else {
        return Ok(false);
    };
    if form.get("client_assertion_type").map(String::as_str)
        != Some(JWT_BEARER_CLIENT_ASSERTION_TYPE)
    {
        return Err(Box::new(OAuthErrorBody::invalid_client_assertion(
            "Invalid client_assertion_type.",
            now_iso(state.clock.as_ref()),
        )));
    }
    verify_client_assertion(state, caller, assertion, token_endpoints).await?;
    Ok(true)
}

/// Accepts an assertion signed by one of the app's registered certificates, by Azguard's own
/// key (`private_key_jwt`), or by a federated workload identity.
///
/// `token_endpoints` are the URLs the assertion's audience may name for this request. Only a
/// federated workload identity may name `api://AzureADTokenExchange` instead.
async fn verify_client_assertion(
    state: &HttpState,
    caller: &ApplicationRecord,
    assertion: &str,
    token_endpoints: &[String],
) -> Result<(), Box<OAuthErrorBody>> {
    let reject = |reason: &str| {
        Box::new(OAuthErrorBody::invalid_client_assertion(
            reason,
            now_iso(state.clock.as_ref()),
        ))
    };
    let now = now_secs(state.clock.as_ref());
    if let Ok(claims) = verify_certificate_assertion(assertion, &caller.certificates) {
        return check_certificate_claims(&claims, &caller.client_id, token_endpoints, now)
            .map_err(reject);
    }

    let entries = state
        .store
        .load_keys()
        .await
        .map_err(|_| reject("Key store unavailable."))?;
    let jwks: Vec<_> = entries.iter().map(|e| e.key.to_jwk(None)).collect();
    let jwk_refs: Vec<_> = jwks.iter().collect();
    let (_hdr, claims) = verify_rs256_raw(assertion, &jwk_refs)
        .map_err(|_| {
            reject(
                "Client assertion signature or format is invalid. If this app uses a certificate, register it under `certificates`.",
            )
        })?;
    let Some(exp) = claims.get("exp").and_then(Value::as_i64) else {
        return Err(reject("Client assertion is missing exp claim."));
    };
    let nbf = claims.get("nbf").and_then(Value::as_i64);
    if now > exp || nbf.is_some_and(|n| now < n) {
        return Err(reject("Client assertion has expired or is not yet valid."));
    }

    let sub = text(&claims, "sub");
    let iss = text(&claims, "iss");

    let for_token_endpoint = has_audience(&claims, |aud| names_endpoint(aud, token_endpoints));

    // 1. Standard private_key_jwt (iss == client_id || sub == client_id).
    if for_token_endpoint
        && (sub.eq_ignore_ascii_case(&caller.client_id)
            || iss.eq_ignore_ascii_case(&caller.client_id))
    {
        return Ok(());
    }

    // 2. AKS / Azure Workload Identity Federation (`api://AzureADTokenExchange` or token endpoint).
    if !caller.federated_subjects.is_empty() {
        let aud_matches = for_token_endpoint
            || has_audience(&claims, |aud| {
                aud.eq_ignore_ascii_case(WORKLOAD_IDENTITY_AUDIENCE)
            });
        let sub_matches = caller.federated_subjects.iter().any(|s| s == sub);
        let iss_matches = caller.federated_issuers.is_empty()
            || caller.federated_issuers.iter().any(|allowed| {
                allowed
                    .trim_end_matches('/')
                    .eq_ignore_ascii_case(iss.trim_end_matches('/'))
            });
        if aud_matches && sub_matches && iss_matches {
            return Ok(());
        }
    }

    Err(reject(
        "Client assertion subject, issuer, or audience does not match client_id or configured federated identity credentials.",
    ))
}

fn check_certificate_claims(
    claims: &Value,
    client_id: &str,
    token_endpoints: &[String],
    now: i64,
) -> Result<(), &'static str> {
    if !text(claims, "iss").eq_ignore_ascii_case(client_id)
        || !text(claims, "sub").eq_ignore_ascii_case(client_id)
    {
        return Err("Client assertion issuer and subject must both be the client_id.");
    }
    if !has_audience(claims, |aud| names_endpoint(aud, token_endpoints)) {
        return Err("Client assertion audience is not this token endpoint.");
    }
    let Some(exp) = seconds(claims, "exp") else {
        return Err("Client assertion is missing exp claim.");
    };
    let starts = match claims.get("nbf") {
        None => now,
        Some(_) => seconds(claims, "nbf").ok_or("Client assertion has an invalid nbf claim.")?,
    };
    if now > exp.saturating_add(CLOCK_SKEW_SECS) || now < starts.saturating_sub(CLOCK_SKEW_SECS) {
        return Err("Client assertion has expired or is not yet valid.");
    }
    Ok(())
}

fn text<'a>(claims: &'a Value, name: &str) -> &'a str {
    claims.get(name).and_then(Value::as_str).unwrap_or_default()
}

/// Reads a timestamp. The Azure SQL engine sends these as strings, and MSAL for Python with
/// fractions of a second.
fn seconds(claims: &Value, name: &str) -> Option<i64> {
    let value = claims.get(name)?;
    value
        .as_i64()
        .or_else(|| value.as_f64().map(|seconds| seconds as i64))
        .or_else(|| value.as_str()?.parse().ok())
}

fn has_audience(claims: &Value, matches: impl Fn(&str) -> bool) -> bool {
    match claims.get("aud") {
        Some(Value::String(aud)) => matches(aud),
        Some(Value::Array(all)) => all.iter().filter_map(Value::as_str).any(matches),
        _ => false,
    }
}

fn names_endpoint(aud: &str, token_endpoints: &[String]) -> bool {
    token_endpoints.iter().any(|endpoint| {
        aud.trim_end_matches('/')
            .eq_ignore_ascii_case(endpoint.trim_end_matches('/'))
    })
}
