//! Opt-in service registration with a supervising `azuniverse` host (`AZUNIVERSE_ADMIN_URL`).
//!
//! When `azguard serve` is launched by `azuniverse up --with azguard`, the host sets
//! `AZUNIVERSE_ADMIN_URL` (for example `http://127.0.0.1:10010`) and its admin token in
//! `AZUNIVERSE_ADMIN_TOKEN_FILE` or `AZUNIVERSE_ADMIN_TOKEN`. Azguard registers its
//! OIDC/OAuth2/MI endpoints at `POST /discovery/register` and deregisters at
//! `DELETE /discovery/register/azguard` on graceful shutdown, sending the host's token as a
//! bearer and its own admin token in the registration body, so the host can call Azguard's
//! admin API (azuniverse ADR-0031). Neither token is logged. Only loopback `http://` host URLs
//! are contacted; registration failures warn and leave `azguard` running standalone.

use azguard_oidc::oauth::MANAGED_IDENTITY_PATH;
use azuniverse_runtime::AdminToken;
use serde_json::json;
use std::ffi::OsStr;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tracing::warn;

/// Environment variable set by `azuniverse up` pointing to its loopback admin API.
pub const ADMIN_URL_ENV: &str = "AZUNIVERSE_ADMIN_URL";
/// The host's admin token, as `azuniverse up` passes it when the token isn't in a file.
pub const HOST_TOKEN_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN";
/// The file holding the host's admin token, as `azuniverse up` passes it.
pub const HOST_TOKEN_FILE_ENV: &str = "AZUNIVERSE_ADMIN_TOKEN_FILE";
/// Required header for mutating `azuniverse` host admin endpoints (`azuniverse_ui::MUTATION_HEADER`).
const MUTATION_HEADER: &str = "x-azuniverse-ui";
const HOST_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// The supervising `azuniverse` host Azguard registers with.
#[derive(Debug, Clone)]
pub struct HostAdmin {
    /// The host's admin URL (`AZUNIVERSE_ADMIN_URL`).
    pub url: String,
    /// The host's admin token, `Ok(None)` when none was given, or why it couldn't be read.
    pub token: Result<Option<AdminToken>, String>,
}

/// The host's admin token from `AZUNIVERSE_ADMIN_TOKEN` or `AZUNIVERSE_ADMIN_TOKEN_FILE`;
/// `Ok(None)` when neither is set.
///
/// # Errors
///
/// Both set, an invalid value, or a file that can't be read or holds no token. The reason
/// names the variable or file, never the value.
pub fn host_token(value: Option<&str>, file: Option<&OsStr>) -> Result<Option<AdminToken>, String> {
    match (value, file) {
        (Some(_), Some(_)) => Err(format!(
            "set {HOST_TOKEN_ENV} or {HOST_TOKEN_FILE_ENV}, not both"
        )),
        (Some(value), None) => AdminToken::parse(value)
            .map(Some)
            .map_err(|_| format!("{HOST_TOKEN_ENV} is not a valid admin token")),
        (None, Some(path)) => AdminToken::read_file(Path::new(path))
            .map(Some)
            .map_err(|error| format!("{HOST_TOKEN_FILE_ENV}: {error}")),
        (None, None) => Ok(None),
    }
}

/// Active registration handle held by [`crate::RunningServer`] to deregister on shutdown.
#[derive(Debug, Clone)]
pub struct HostRegistration {
    host_addr: SocketAddr,
    host_header: String,
    host_token: Option<AdminToken>,
    service_name: String,
}

impl HostRegistration {
    /// Registers `azguard` with a loopback `azuniverse` host, announcing `admin_token`, the
    /// token Azguard's admin API requires.
    ///
    /// Returns `None` (without failing startup) if the host URL is not a valid loopback
    /// `http://` URL, if the host's token can't be used, if the host rejects the
    /// registration, or if the host is unreachable.
    pub async fn register(
        host: &HostAdmin,
        admin_token: &AdminToken,
        azguard_admin_addr: SocketAddr,
        azguard_http_addr: SocketAddr,
        is_tls: bool,
        managed_identity_secret: Option<&str>,
    ) -> Option<Self> {
        let host_admin_url = host.url.as_str();
        let Some((host_addr, host_header)) = parse_loopback_http(host_admin_url) else {
            warn!(url = %host_admin_url, "azuniverse host URL is not a loopback http:// URL; running standalone");
            return None;
        };
        let host_token = match &host.token {
            Ok(token) => token.clone(),
            Err(reason) => {
                warn!(%reason, "could not read the azuniverse host's admin token; running standalone");
                return None;
            }
        };
        let scheme = if is_tls { "https" } else { "http" };
        let base_url = format!("{scheme}://{azguard_http_addr}");
        let mut env_vars = vec![json!({
            "env": "AZGUARD_INSTANCE",
            "value": format!("{base_url}/"),
        })];
        if let Some(secret) = managed_identity_secret {
            env_vars.push(json!({
                "env": "IDENTITY_ENDPOINT",
                "value": format!("{base_url}{MANAGED_IDENTITY_PATH}"),
            }));
            env_vars.push(json!({
                "env": "IDENTITY_HEADER",
                "value": secret,
            }));
        }
        let payload = json!({
            "name": "azguard",
            "admin_url": format!("http://{azguard_admin_addr}"),
            "endpoints": [
                {
                    "name": "entra-oidc",
                    "url": base_url,
                    "port": azguard_http_addr.port(),
                }
            ],
            "connection_strings": env_vars,
            "admin_token": admin_token.expose(),
        })
        .to_string();

        match send_host_request(
            host_addr,
            &host_header,
            host_token.as_ref(),
            "POST",
            "/discovery/register",
            Some(&payload),
        )
        .await
        {
            Ok(status) if (200..300).contains(&status) => Some(Self {
                host_addr,
                host_header,
                host_token,
                service_name: "azguard".to_owned(),
            }),
            Ok(status) => {
                warn!(status, url = %host_admin_url, "azuniverse host rejected discovery registration");
                None
            }
            Err(err) => {
                warn!(error = %err, url = %host_admin_url, "could not reach azuniverse host for discovery registration");
                None
            }
        }
    }

    /// Best-effort deregistration called during graceful shutdown.
    pub async fn deregister(&self) {
        let path = format!("/discovery/register/{}", self.service_name);
        let _ = send_host_request(
            self.host_addr,
            &self.host_header,
            self.host_token.as_ref(),
            "DELETE",
            &path,
            None,
        )
        .await;
    }
}

/// Parses a loopback `http://` URL into `(SocketAddr, host_header)`. Refuses non-loopback hosts.
pub(crate) fn parse_loopback_http(url: &str) -> Option<(SocketAddr, String)> {
    let rest = url.trim().strip_prefix("http://")?;
    let authority = rest.split('/').next()?.trim();
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return addr
            .ip()
            .is_loopback()
            .then(|| (addr, authority.to_owned()));
    }
    if let Some((host, port_raw)) = authority.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
        && let Ok(port) = port_raw.parse::<u16>()
        && port != 0
    {
        let addr = SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), port);
        return Some((addr, authority.to_owned()));
    }
    None
}

async fn send_host_request(
    addr: SocketAddr,
    host_header: &str,
    host_token: Option<&AdminToken>,
    method: &str,
    path: &str,
    json_body: Option<&str>,
) -> Result<u16, String> {
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let body = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n{MUTATION_HEADER}: 1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if let Some(token) = host_token {
            req.push_str(&format!("Authorization: {}\r\n", token.bearer()));
        }
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        let mut buf = vec![0u8; 4096];
        let n = stream.read(&mut buf).await.map_err(|e| e.to_string())?;
        let head = String::from_utf8_lossy(&buf[..n]);
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| "malformed HTTP status from azuniverse host".to_owned())?;
        Ok(status)
    };
    tokio::time::timeout(HOST_IO_TIMEOUT, fut)
        .await
        .map_err(|_| "azuniverse host request timed out".to_owned())?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn accepts_only_loopback_http_admin_urls() {
        assert!(parse_loopback_http("http://127.0.0.1:10010").is_some());
        assert!(parse_loopback_http("http://[::1]:10010").is_some());
        assert!(parse_loopback_http("http://localhost:10010").is_some());
        assert!(parse_loopback_http("http://10.0.0.5:10010").is_none());
        assert!(parse_loopback_http("http://example.com:10010").is_none());
        assert!(parse_loopback_http("https://127.0.0.1:10010").is_none());
        assert!(parse_loopback_http("http://user:pass@127.0.0.1:10010").is_none());
    }

    const HOST_TOKEN: &str = "host-token-0123456789abcdef0123456789abcdef";
    const OWN_TOKEN: &str = "azguard-token-0123456789abcdef0123456789ab";

    #[test]
    fn host_token_comes_from_exactly_one_variable() {
        assert!(host_token(None, None).unwrap().is_none());
        let token = host_token(Some(HOST_TOKEN), None).unwrap().unwrap();
        assert_eq!(token.expose(), HOST_TOKEN);

        let both = host_token(Some(HOST_TOKEN), Some(OsStr::new("token"))).unwrap_err();
        assert!(both.contains("not both"), "{both}");
        let invalid = host_token(Some("short"), None).unwrap_err();
        assert!(
            invalid.contains(HOST_TOKEN_ENV) && !invalid.contains("short"),
            "{invalid}"
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("host-token");
        std::fs::write(&path, format!("{HOST_TOKEN}\n")).unwrap();
        let token = host_token(None, Some(path.as_os_str())).unwrap().unwrap();
        assert_eq!(token.expose(), HOST_TOKEN);
        let missing = host_token(None, Some(dir.path().join("absent").as_os_str())).unwrap_err();
        assert!(missing.contains(HOST_TOKEN_FILE_ENV), "{missing}");
    }

    /// Accepts one request and answers `status`; returns its head and body.
    async fn answer_once(listener: &TcpListener, status: &str) -> (String, String) {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= length || n == 0 {
                    let reply = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                    stream.write_all(reply.as_bytes()).await.unwrap();
                    return (head.to_owned(), body.to_owned());
                }
            }
        }
    }

    fn host(addr: SocketAddr, token: Result<Option<AdminToken>, String>) -> HostAdmin {
        HostAdmin {
            url: format!("http://{addr}"),
            token,
        }
    }

    #[tokio::test]
    async fn registration_sends_the_host_token_and_announces_its_own() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let post = answer_once(&listener, "201 Created").await;
            let delete = answer_once(&listener, "204 No Content").await;
            (post, delete)
        });
        let own = AdminToken::parse(OWN_TOKEN).unwrap();
        let host_token = Ok(Some(AdminToken::parse(HOST_TOKEN).unwrap()));
        let admin = SocketAddr::from(([127, 0, 0, 1], 10051));
        let http = SocketAddr::from(([127, 0, 0, 1], 10050));
        let reg =
            HostRegistration::register(&host(addr, host_token), &own, admin, http, false, None)
                .await
                .expect("registered");
        assert!(!format!("{reg:?}").contains(HOST_TOKEN));
        reg.deregister().await;

        let ((post_head, post_body), (delete_head, _)) = server.await.unwrap();
        let bearer = format!("authorization: bearer {HOST_TOKEN}").to_ascii_lowercase();
        for head in [&post_head, &delete_head] {
            assert!(
                head.to_ascii_lowercase().lines().any(|l| l == bearer),
                "{head}"
            );
        }
        assert!(
            delete_head.starts_with("DELETE /discovery/register/azguard "),
            "{delete_head}"
        );
        let payload: serde_json::Value = serde_json::from_str(&post_body).unwrap();
        assert_eq!(payload["admin_token"], OWN_TOKEN);
        assert_eq!(payload["admin_url"], "http://127.0.0.1:10051");
    }

    #[tokio::test]
    async fn an_unreadable_host_token_runs_standalone_without_contacting_the_host() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let own = AdminToken::parse(OWN_TOKEN).unwrap();
        let admin = SocketAddr::from(([127, 0, 0, 1], 10051));
        let reg = HostRegistration::register(
            &host(addr, Err("bad token".to_owned())),
            &own,
            admin,
            admin,
            false,
            None,
        )
        .await;
        assert!(reg.is_none());
        let contacted = tokio::time::timeout(Duration::from_millis(100), listener.accept()).await;
        assert!(contacted.is_err(), "the host was contacted");
    }
}
