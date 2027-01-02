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
use axum::http::uri::Authority;
use axum::http::{Method, Response, StatusCode, Uri, header};
use axum::middleware::{self, Next};
use azuniverse_runtime::{DataHosts, discard_body};
use serde_json::json;
use std::net::IpAddr;
use std::sync::Arc;

/// Comma-separated names added to `--allow-host`.
pub const ALLOW_HOST_ENV: &str = "AZGUARD_ALLOW_HOST";
/// Comma-separated names added to `--allow-admin-host`.
pub const ALLOW_ADMIN_HOST_ENV: &str = "AZGUARD_ALLOW_ADMIN_HOST";

struct Access {
    hosts: DataHosts,
    /// The origin a browser reports for pages under `--public-url`.
    public_origin: Option<String>,
}

/// Answers local and private names, `--allow-host`, and the names the operator
/// already gave in `--public-url`, `--tls-host` and a supplied certificate.
pub(crate) fn protect(
    router: Router,
    options: &ServerOptions,
    certificate_names: &[String],
) -> Router {
    let access = Access {
        hosts: configured_names(options, certificate_names),
        public_origin: public_url(options).as_ref().and_then(page_origin),
    };
    router.layer(middleware::from_fn_with_state(Arc::new(access), guard))
}

fn public_url(options: &ServerOptions) -> Option<Uri> {
    options
        .public_url
        .as_deref()
        .and_then(|url| url.trim().parse::<Uri>().ok())
}

/// The names the operator gave: `--allow-host`, `--public-url`, `--tls-host` and a
/// supplied certificate.
pub(crate) fn configured_names(options: &ServerOptions, certificate_names: &[String]) -> DataHosts {
    DataHosts::new()
        .allow_hosts(options.allow_hosts.iter().cloned())
        .allow_certificate_names(options.tls_hosts.iter().map(String::as_str))
        .allow_certificate_names(certificate_names.iter().map(String::as_str))
        .allow_certificate_names(public_url(options).as_ref().and_then(Uri::host))
}

/// Which addresses are Azguard's own, decided from its configuration and the port it
/// listens on. The `Host` header alone never makes an address Azguard's.
#[derive(Clone, Debug)]
pub struct OwnAddress {
    names: DataHosts,
    scheme: &'static str,
    port: u16,
}

impl OwnAddress {
    /// The listener's scheme and port, with no configured names.
    pub fn new(tls: bool, port: u16) -> Self {
        Self {
            names: DataHosts::new(),
            scheme: if tls { "https" } else { "http" },
            port,
        }
    }

    /// Also counts these names, on any port, because a published container port or a
    /// proxy can put Azguard behind another one. Loopback names never count this way:
    /// certificates often hold `localhost`, and another server may listen there.
    #[must_use]
    pub(crate) fn with_names(mut self, names: DataHosts) -> Self {
        self.names = names;
        self
    }

    /// Whether `url`, written as `scheme://host[:port]` with no path, is Azguard's
    /// address. `host` is the request's `Host` header: its name counts only on the port
    /// Azguard listens on, with Azguard's scheme.
    pub(crate) fn is_own(&self, url: &str, host: Option<&str>) -> bool {
        let Ok(url) = url.trim().parse::<Uri>() else {
            return false;
        };
        let (Some(scheme), Some(name)) = (url.scheme_str(), url.host()) else {
            return false;
        };
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https")
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
        {
            return false;
        }
        if !is_loopback(name) && self.names.is_added(name) {
            return true;
        }
        let port = url
            .port_u16()
            .unwrap_or(if scheme == "https" { 443 } else { 80 });
        let named = host
            .and_then(|host| host.trim().parse::<Authority>().ok())
            .is_some_and(|host| host.host().eq_ignore_ascii_case(name));
        scheme == self.scheme && port == self.port && named
    }
}

fn is_loopback(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    name == "localhost"
        || name.ends_with(".localhost")
        || name
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `scheme://host[:port]`, without a default port, as browsers write it.
fn page_origin(url: &Uri) -> Option<String> {
    let (scheme, host) = (url.scheme_str()?, url.host()?);
    let default = if scheme == "https" { 443 } else { 80 };
    Some(match url.port_u16().filter(|port| *port != default) {
        Some(port) => format!("{scheme}://{host}:{port}"),
        None => format!("{scheme}://{host}"),
    })
}

async fn guard(State(access): State<Arc<Access>>, request: Request, next: Next) -> Response<Body> {
    let refusal = if access
        .hosts
        .check(request.uri(), request.headers())
        .is_err()
    {
        "Azguard does not answer to this host name. Use localhost or 127.0.0.1, or start Azguard \
         with --allow-host NAME or AZGUARD_ALLOW_HOST=NAME."
    } else if request.method() == Method::POST
        && request.uri().path() == "/device"
        && !from_own_page(&request, access.public_origin.as_deref())
    {
        "Azguard only takes device code answers from its own page. Open /device on this server."
    } else {
        return next.run(request).await;
    };
    discard_body(request.into_body()).await;
    json_response(
        StatusCode::FORBIDDEN,
        &json!({ "error": "invalid_request", "error_description": refusal }),
    )
}

/// Whether `Origin` is absent, as from a command line, names the address in
/// `Host`, or is the `--public-url` page behind a proxy that changes `Host`. The
/// scheme may differ from ours if a proxy terminates TLS.
fn from_own_page(request: &Request, public_origin: Option<&str>) -> bool {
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
    let (Ok(origin), None) = (origin.to_str(), origins.next()) else {
        return false;
    };
    public_origin.is_some_and(|public| public.eq_ignore_ascii_case(origin))
        || origin.split_once("://").is_some_and(|(scheme, address)| {
            matches!(scheme, "http" | "https")
                && host.is_some_and(|host| host.eq_ignore_ascii_case(address))
        })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn own_page(public: Option<&str>, host: &str, origins: &[&str]) -> bool {
        let mut request = Request::builder().uri("/device").header(header::HOST, host);
        for origin in origins {
            request = request.header(header::ORIGIN, *origin);
        }
        from_own_page(&request.body(Body::empty()).expect("request"), public)
    }

    #[test]
    fn an_address_is_own_by_configuration_or_by_host_on_the_listening_port() {
        let own = OwnAddress::new(false, 10050)
            .with_names(DataHosts::new().allow_certificate_names(["azguard.example", "localhost"]));
        for (url, host) in [
            ("http://azguard:10050", Some("azguard:10050")),
            ("HTTP://Azguard:10050/", Some("AZGUARD")),
            ("http://127.0.0.1:10050", Some("127.0.0.1:10050")),
            ("http://[::1]:10050", Some("[::1]:10050")),
            ("https://azguard.example", None),
            ("http://azguard.example:8080", Some("localhost")),
        ] {
            assert!(own.is_own(url, host), "{url} {host:?}");
        }
        for (url, host) in [
            ("http://localhost:10020", Some("localhost:10020")),
            ("http://localhost:10020", Some("localhost:10050")),
            ("http://localhost:10020", None),
            ("http://127.0.0.1:10020", Some("127.0.0.1:10020")),
            ("http://vault.internal", Some("vault.internal")),
            ("http://vault.internal:10050", Some("azguard:10050")),
            ("https://azguard:10050", Some("azguard:10050")),
            ("http://azguard:10050/path", Some("azguard:10050")),
            ("http://azguard:10050?q", Some("azguard:10050")),
            ("ftp://azguard.example", None),
            ("azguard.example", None),
        ] {
            assert!(!own.is_own(url, host), "{url} {host:?}");
        }
    }

    #[test]
    fn the_public_url_is_an_own_page_when_a_proxy_changes_host() {
        for (url, origin) in [
            ("https://login.example", "https://login.example"),
            ("https://login.example:443/", "https://login.example"),
            ("http://login.example:80/base", "http://login.example"),
            ("https://login.example:8443", "https://login.example:8443"),
        ] {
            let public = page_origin(&url.parse().expect("url"));
            assert_eq!(public.as_deref(), Some(origin), "{url}");
            assert!(own_page(public.as_deref(), "azguard:10050", &[origin]));
        }
        let public = Some("https://login.example");
        for origins in [
            &["http://login.example"][..],
            &["https://login.example:8443"],
            &["https://a.login.example"],
            &["https://login.example.other.example"],
            &["https://login.example/"],
            &["https://other.example"],
            &["null"],
            &["https://login.example", "https://login.example"],
        ] {
            assert!(!own_page(public, "azguard:10050", origins), "{origins:?}");
        }
        assert!(!own_page(None, "azguard:10050", &["https://login.example"]));
        assert!(own_page(public, "azguard:10050", &["http://azguard:10050"]));
        assert!(own_page(public, "azguard:10050", &[]));
    }
}
