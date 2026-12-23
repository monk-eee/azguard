//! Which host names the sign-in and token listener answers.
//!
//! Azguard builds its issuer from `Host`, so a name another website controls
//! must not reach it. Web apps on other origins sign in here, so `Origin` only
//! matters for `POST /device`, which belongs to Azguard's own page.

use crate::ServerOptions;
use crate::admin_ext::json_response;
use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{Method, Response, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use azuniverse_runtime::DataHosts;
use serde_json::json;
use std::sync::Arc;

/// Comma-separated names added to `--allow-host`.
pub const ALLOW_HOST_ENV: &str = "AZGUARD_ALLOW_HOST";
/// Comma-separated names added to `--allow-admin-host`.
pub const ALLOW_ADMIN_HOST_ENV: &str = "AZGUARD_ALLOW_ADMIN_HOST";

/// Answers local and private names, `--allow-host`, and the names the operator
/// already gave in `--public-url` and `--tls-host`.
pub(crate) fn protect(router: Router, options: &ServerOptions) -> Router {
    let public = options
        .public_url
        .as_deref()
        .and_then(|url| url.trim().parse::<Uri>().ok());
    let hosts = DataHosts::new()
        .allow_hosts(options.allow_hosts.iter().cloned())
        .allow_certificate_names(options.tls_hosts.iter().map(String::as_str))
        .allow_certificate_names(public.as_ref().and_then(Uri::host));
    router.layer(middleware::from_fn_with_state(Arc::new(hosts), guard))
}

async fn guard(
    State(hosts): State<Arc<DataHosts>>,
    request: Request,
    next: Next,
) -> Response<Body> {
    let refusal = if hosts.check(request.uri(), request.headers()).is_err() {
        "Azguard does not answer to this host name. Use localhost or 127.0.0.1, or start Azguard \
         with --allow-host NAME or AZGUARD_ALLOW_HOST=NAME."
    } else if request.method() == Method::POST
        && request.uri().path() == "/device"
        && !from_own_page(&request)
    {
        "Azguard only takes device code answers from its own page. Open /device on this server."
    } else {
        return next.run(request).await;
    };
    json_response(
        StatusCode::FORBIDDEN,
        &json!({ "error": "invalid_request", "error_description": refusal }),
    )
}

/// Whether `Origin` is absent, as from a command line, or names the address in
/// `Host`. The scheme may differ behind a proxy that terminates TLS.
fn from_own_page(request: &Request) -> bool {
    let headers = request.headers();
    let mut origins = headers.get_all(header::ORIGIN).iter();
    let Some(origin) = origins.next() else {
        return true;
    };
    let host = match request.uri().authority() {
        Some(authority) => Some(authority.as_str()),
        None => headers
            .get(header::HOST)
            .and_then(|value| value.to_str().ok()),
    };
    origins.next().is_none()
        && origin
            .to_str()
            .ok()
            .and_then(|value| value.split_once("://"))
            .is_some_and(|(scheme, address)| {
                matches!(scheme, "http" | "https")
                    && host.is_some_and(|host| host.eq_ignore_ascii_case(address))
            })
}
