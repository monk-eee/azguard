//! Embedded local HTML persona-picker login, Device Code approval, and Logout handlers.

use crate::http::{HttpState, parse_form_urlencoded};
use crate::store::{ApplicationRecord, TenantRecord, UserRecord};
use crate::store_grants::NewAuthCode;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderValue, Response, StatusCode, header};
use azguard_oidc::OAuthErrorBody;
use serde::Deserialize;
use std::fmt::Write as _;

const MAX_FORM_BODY_BYTES: usize = 32 * 1024;

#[derive(Debug, Deserialize)]
pub struct AuthorizeQuery {
    pub client_id: Option<String>,
    pub response_type: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub prompt: Option<String>,
    pub login_hint: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    pub post_logout_redirect_uri: Option<String>,
}

/// `GET /{tenant}/oauth2/v2.0/authorize` (and v1) — renders local persona picker or performs
/// headless redirect when `prompt=none&login_hint=<upn|oid>` matches a seeded persona.
pub async fn authorize_get(
    State(state): State<HttpState>,
    Path(tenant_seg): Path<String>,
    Query(q): Query<AuthorizeQuery>,
) -> Response<Body> {
    let Some((tenant, app, redirect_uri)) = resolve_authorize_context(
        &state,
        &tenant_seg,
        q.client_id.as_deref(),
        q.redirect_uri.as_deref(),
    )
    .await
    else {
        return bad_request_json(
            &state,
            "Invalid tenant, client_id, or unregistered redirect_uri.",
        );
    };

    if q.response_type.as_deref() != Some("code") {
        return redirect_oauth_error(
            &redirect_uri,
            "unsupported_response_type",
            "Only response_type=code is supported.",
            q.state.as_deref(),
        );
    }

    if let Some(method) = q.code_challenge_method.as_deref()
        && method != "S256"
    {
        return redirect_oauth_error(
            &redirect_uri,
            "invalid_request",
            "Only PKCE code_challenge_method=S256 is supported.",
            q.state.as_deref(),
        );
    }

    let scope = q.scope.unwrap_or_else(|| "openid profile".to_owned());

    // Headless automated fast-path: `prompt=none&login_hint=<upn|oid>`
    if q.prompt.as_deref() == Some("none") {
        let Some(hint) = q.login_hint.as_deref().filter(|s| !s.is_empty()) else {
            return redirect_oauth_error(
                &redirect_uri,
                "login_required",
                "prompt=none requires login_hint matching a seeded persona.",
                q.state.as_deref(),
            );
        };
        let Ok(Some(user)) = state.store.find_user(&tenant.tenant_id, hint).await else {
            return redirect_oauth_error(
                &redirect_uri,
                "login_required",
                "No seeded persona matches login_hint.",
                q.state.as_deref(),
            );
        };
        return issue_code_redirect(
            &state,
            NewAuthCode {
                tenant_id: tenant.tenant_id,
                client_id: app.client_id,
                user_oid: user.oid,
                redirect_uri,
                scope,
                nonce: q.nonce,
                code_challenge: q.code_challenge,
                code_challenge_method: q.code_challenge_method,
            },
            q.state.as_deref(),
        )
        .await;
    }

    let users = state
        .store
        .list_users(&tenant.tenant_id)
        .await
        .unwrap_or_default();
    let html = render_persona_picker(
        &tenant,
        &app,
        &users,
        &redirect_uri,
        &scope,
        q.state.as_deref(),
        q.nonce.as_deref(),
        q.code_challenge.as_deref(),
        q.code_challenge_method.as_deref(),
    );
    html_response(StatusCode::OK, html)
}

/// `POST /{tenant}/oauth2/v2.0/authorize` — accepts persona choice from the embedded login page.
pub async fn authorize_post(
    State(state): State<HttpState>,
    Path(tenant_seg): Path<String>,
    body: Body,
) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_FORM_BODY_BYTES).await else {
        return bad_request_json(&state, "Request body exceeds 32 KiB limit.");
    };
    let form = parse_form_urlencoded(&bytes);
    let client_id = form.get("client_id").map(String::as_str);
    let redirect_uri = form.get("redirect_uri").map(String::as_str);
    let Some((tenant, app, redirect_uri)) =
        resolve_authorize_context(&state, &tenant_seg, client_id, redirect_uri).await
    else {
        return bad_request_json(
            &state,
            "Invalid tenant, client_id, or unregistered redirect_uri.",
        );
    };

    let state_param = form
        .get("state")
        .map(String::as_str)
        .filter(|s| !s.is_empty());
    if form.get("action").map(String::as_str) == Some("deny") {
        return redirect_oauth_error(
            &redirect_uri,
            "access_denied",
            "User cancelled local persona sign-in.",
            state_param,
        );
    }

    let Some(user_sel) = form
        .get("user_oid")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return bad_request_json(&state, "Missing user_oid.");
    };
    let Ok(Some(user)) = state.store.find_user(&tenant.tenant_id, user_sel).await else {
        return bad_request_json(&state, "Selected persona not found.");
    };

    let scope = form
        .get("scope")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "openid profile".to_owned());
    issue_code_redirect(
        &state,
        NewAuthCode {
            tenant_id: tenant.tenant_id,
            client_id: app.client_id,
            user_oid: user.oid,
            redirect_uri,
            scope,
            nonce: form.get("nonce").cloned().filter(|s| !s.is_empty()),
            code_challenge: form
                .get("code_challenge")
                .cloned()
                .filter(|s| !s.is_empty()),
            code_challenge_method: form
                .get("code_challenge_method")
                .cloned()
                .filter(|s| !s.is_empty()),
        },
        state_param,
    )
    .await
}

/// `GET /device` — renders local Device Code approval form.
pub async fn device_page_get(State(state): State<HttpState>) -> Response<Body> {
    let users = match state.store.resolve_tenant("common").await {
        Ok(Some(t)) => state
            .store
            .list_users(&t.tenant_id)
            .await
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut options = String::new();
    for u in &users {
        let _ = writeln!(
            options,
            "<option value=\"{}\">{} ({})</option>",
            escape_html(&u.oid),
            escape_html(&u.display_name),
            escape_html(&u.upn)
        );
    }
    let html = format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Azguard Device Login</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:2rem auto;padding:1rem\">\
         <h1>Azguard Local Device Code</h1>\
         <form method=\"POST\" action=\"/device\">\
         <p><label>User code: <input name=\"user_code\" required placeholder=\"XXXX-XXXX\"></label></p>\
         <p><label>Persona: <select name=\"user_oid\">{options}</select></label></p>\
         <button type=\"submit\" name=\"action\" value=\"approve\">Approve</button> \
         <button type=\"submit\" name=\"action\" value=\"deny\">Deny</button>\
         </form></body></html>"
    );
    html_response(StatusCode::OK, html)
}

/// `POST /device` — approves or denies a pending device code from the browser form.
pub async fn device_page_post(State(state): State<HttpState>, body: Body) -> Response<Body> {
    let Ok(bytes) = to_bytes(body, MAX_FORM_BODY_BYTES).await else {
        return bad_request_json(&state, "Request body exceeds 32 KiB limit.");
    };
    let form = parse_form_urlencoded(&bytes);
    let Some(user_code) = form
        .get("user_code")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
    else {
        return bad_request_json(&state, "Missing user_code.");
    };
    let approve = form.get("action").map(String::as_str) != Some("deny");
    let user_oid = approve
        .then(|| {
            form.get("user_oid")
                .map(String::as_str)
                .filter(|s| !s.is_empty())
        })
        .flatten();
    match state.store.resolve_device_code(user_code, user_oid).await {
        Ok(true) => html_response(
            StatusCode::OK,
            "<!DOCTYPE html><html><body><h1>Device code updated.</h1><p>You may return to your CLI.</p></body></html>".to_owned(),
        ),
        Ok(false) => html_response(
            StatusCode::BAD_REQUEST,
            "<!DOCTYPE html><html><body><h1>Unknown or expired device code.</h1></body></html>".to_owned(),
        ),
        Err(_) => html_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "<!DOCTYPE html><html><body><h1>Internal error.</h1></body></html>".to_owned(),
        ),
    }
}

/// `GET /{tenant}/oauth2/v2.0/logout` — redirects to validated `post_logout_redirect_uri` or
/// renders a local signed-out confirmation page.
pub async fn logout_get(
    State(state): State<HttpState>,
    Path(tenant_seg): Path<String>,
    Query(q): Query<LogoutQuery>,
) -> Response<Body> {
    let Ok(Some(tenant)) = state.store.resolve_tenant(&tenant_seg).await else {
        return bad_request_json(&state, "Unknown tenant.");
    };
    if let Some(target) = q
        .post_logout_redirect_uri
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        let apps = state
            .store
            .list_applications(&tenant.tenant_id)
            .await
            .unwrap_or_default();
        let allowed = is_loopback_redirect(target)
            || apps
                .iter()
                .any(|a| a.redirect_uris.iter().any(|u| u == target));
        if !allowed {
            return bad_request_json(&state, "Unregistered post_logout_redirect_uri.");
        }
        return redirect_302(target);
    }
    html_response(
        StatusCode::OK,
        "<!DOCTYPE html><html><body><h1>Signed out of Azguard local session.</h1></body></html>"
            .to_owned(),
    )
}

async fn resolve_authorize_context(
    state: &HttpState,
    tenant_seg: &str,
    client_id: Option<&str>,
    redirect_uri: Option<&str>,
) -> Option<(TenantRecord, ApplicationRecord, String)> {
    let tenant = state.store.resolve_tenant(tenant_seg).await.ok()??;
    let cid = client_id.filter(|s| !s.is_empty())?;
    let app = state
        .store
        .find_application(&tenant.tenant_id, cid)
        .await
        .ok()??;
    let uri = redirect_uri.filter(|s| !s.is_empty())?;
    if !is_allowed_redirect(&app, uri) {
        return None;
    }
    Some((tenant, app, uri.to_owned()))
}

fn is_allowed_redirect(app: &ApplicationRecord, redirect_uri: &str) -> bool {
    if redirect_uri
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    if !app.redirect_uris.is_empty() {
        return app.redirect_uris.iter().any(|u| u == redirect_uri);
    }
    is_loopback_redirect(redirect_uri)
}

fn is_loopback_redirect(uri: &str) -> bool {
    uri.starts_with("http://127.0.0.1")
        || uri.starts_with("http://localhost")
        || uri.starts_with("https://127.0.0.1")
        || uri.starts_with("https://localhost")
}

async fn issue_code_redirect(
    state: &HttpState,
    new_code: NewAuthCode,
    oauth_state: Option<&str>,
) -> Response<Body> {
    let redirect_uri = new_code.redirect_uri.clone();
    let Ok(code) = state.store.create_auth_code(new_code).await else {
        return redirect_oauth_error(
            &redirect_uri,
            "server_error",
            "Failed to persist authorization code.",
            oauth_state,
        );
    };
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut loc = format!("{redirect_uri}{sep}code={code}");
    if let Some(st) = oauth_state {
        let _ = write!(&mut loc, "&state={}", percent_encode(st));
    }
    redirect_302(&loc)
}

fn redirect_oauth_error(
    redirect_uri: &str,
    error: &str,
    description: &str,
    oauth_state: Option<&str>,
) -> Response<Body> {
    let sep = if redirect_uri.contains('?') { '&' } else { '?' };
    let mut loc = format!(
        "{redirect_uri}{sep}error={}&error_description={}",
        percent_encode(error),
        percent_encode(description)
    );
    if let Some(st) = oauth_state {
        let _ = write!(&mut loc, "&state={}", percent_encode(st));
    }
    redirect_302(&loc)
}

#[allow(clippy::too_many_arguments)]
fn render_persona_picker(
    tenant: &TenantRecord,
    app: &ApplicationRecord,
    users: &[UserRecord],
    redirect_uri: &str,
    scope: &str,
    oauth_state: Option<&str>,
    nonce: Option<&str>,
    code_challenge: Option<&str>,
    code_challenge_method: Option<&str>,
) -> String {
    let mut buttons = String::new();
    for u in users {
        let _ = writeln!(
            buttons,
            "<button type=\"submit\" name=\"user_oid\" value=\"{}\" style=\"display:block;width:100%;margin:0.5rem 0;padding:0.75rem;text-align:left;cursor:pointer\">\
             <strong>{}</strong> &lt;{}&gt;</button>",
            escape_html(&u.oid),
            escape_html(&u.display_name),
            escape_html(&u.upn),
        );
    }
    if buttons.is_empty() {
        buttons.push_str("<p>No seeded users in this tenant. Add <code>[[users]]</code> to <code>azguard.toml</code>.</p>");
    }
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Azguard Sign In</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:520px;margin:2rem auto;padding:1rem\">\
         <h1>Azguard Local Sign In</h1>\
         <p>Tenant: <strong>{}</strong> | App: <strong>{}</strong></p>\
         <p>Requested scopes: <code>{}</code></p>\
         <form method=\"POST\">\
         <input type=\"hidden\" name=\"client_id\" value=\"{}\">\
         <input type=\"hidden\" name=\"redirect_uri\" value=\"{}\">\
         <input type=\"hidden\" name=\"scope\" value=\"{}\">\
         <input type=\"hidden\" name=\"state\" value=\"{}\">\
         <input type=\"hidden\" name=\"nonce\" value=\"{}\">\
         <input type=\"hidden\" name=\"code_challenge\" value=\"{}\">\
         <input type=\"hidden\" name=\"code_challenge_method\" value=\"{}\">\
         {buttons}\
         <button type=\"submit\" name=\"action\" value=\"deny\" style=\"margin-top:1rem\">Cancel</button>\
         </form></body></html>",
        escape_html(&tenant.name),
        escape_html(&app.display_name),
        escape_html(scope),
        escape_html(&app.client_id),
        escape_html(redirect_uri),
        escape_html(scope),
        escape_html(oauth_state.unwrap_or("")),
        escape_html(nonce.unwrap_or("")),
        escape_html(code_challenge.unwrap_or("")),
        escape_html(code_challenge_method.unwrap_or("")),
    )
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn redirect_302(location: &str) -> Response<Body> {
    let mut builder = Response::builder().status(StatusCode::FOUND);
    if let Ok(val) = HeaderValue::from_str(location) {
        builder = builder.header(header::LOCATION, val);
    }
    builder
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn html_response(status: StatusCode, html: String) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        )
        .header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
        .body(Body::from(html))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn bad_request_json(state: &HttpState, detail: &str) -> Response<Body> {
    let ts = format!("{}Z", state.clock.now_millis() / 1000);
    let body = OAuthErrorBody::aadsts("invalid_request", 900_144, detail, ts);
    let bytes = serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        )
        .body(Body::from(bytes))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}
