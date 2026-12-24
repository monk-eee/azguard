//! Real-socket integration tests for Azguard local CA HTTPS (`--tls-generate`) and
//! deterministic HTTP fault injection (`--fault-injection` via `azuniverse-faults`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

use azguard::{ServerOptions, start_server};
use azguard_oidc::discovery::OpenIdConfiguration;
use azguard_oidc::keys::JwksDocument;
use azuniverse_clock::{Clock, SystemClock, TestClock};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{RuntimeArgs, RuntimeDefaults};
use clap::Parser;
use rustls::pki_types::ServerName;
use rustls::pki_types::pem::PemObject as _;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

/// Panics once when asked for the time.
#[derive(Default)]
struct BreaksOnce(AtomicBool);

impl Clock for BreaksOnce {
    fn now(&self) -> SystemTime {
        if self.0.swap(false, Ordering::SeqCst) {
            panic!("the clock is broken");
        }
        SystemClock.now()
    }
}

/// A client that trusts only this CA, and has the real time.
fn trusting(ca_pem: &str) -> TlsConnector {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.expect("parse CA cert")).expect("add CA");
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    TlsConnector::from(Arc::new(config))
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-tls-faults-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write body");
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("framing");
    let status: u16 = head
        .lines()
        .next()
        .expect("status")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("u16");
    (status, head.to_owned(), resp_body.to_owned())
}

#[test]
fn tls_generate_serves_https_discovery_and_jwks() {
    boot_test(async {
        let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
        let runtime = cli
            .runtime
            .resolve(&RuntimeDefaults {
                admin_port: 0,
                location: std::path::PathBuf::from("./data"),
            })
            .expect("runtime");
        let broken = Arc::new(BreaksOnce::default());
        let clock: Arc<dyn Clock> = broken.clone();
        let opts = ServerOptions {
            runtime,
            port: 0,
            public_url: None,
            tls: Some(azuniverse_tls::Settings::Generate),
            tls_hosts: vec!["azguard.local".to_owned()],
            managed_identity: true,
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            allow_hosts: Vec::new(),
            admin_access: Default::default(),
            allow_remote_admin_mint: false,
            host_admin_url: None,
            shutdown_on_stdin_eof: false,
        };
        let srv = start_server(&opts, clock, None).await.expect("start TLS");
        assert!(srv.is_tls);
        let ca_pem = srv
            .ca_certificate_pem
            .as_deref()
            .expect("exported local CA PEM");

        let connector = trusting(ca_pem);

        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let tcp = TcpStream::connect(srv.http_addr).await.expect("tcp");
        let server_name = ServerName::try_from("127.0.0.1").expect("ip SNI");
        let mut tls = connector.connect(server_name, tcp).await.expect("tls");
        let req = format!(
            "GET /{tid}/v2.0/.well-known/openid-configuration HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            srv.http_addr
        );
        tls.write_all(req.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        tls.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8(raw).expect("utf8");
        let (head, body) = text.split_once("\r\n\r\n").expect("http");
        assert!(head.starts_with("HTTP/1.1 200"), "head={head}");
        let oidc: OpenIdConfiguration = serde_json::from_str(body).expect("oidc");
        assert!(oidc.issuer.starts_with("https://"), "iss={}", oidc.issuer);
        assert!(oidc.jwks_uri.starts_with("https://"));

        // Fetch JWKS over HTTPS too, while another client has connected and says nothing.
        let _silent = TcpStream::connect(srv.http_addr).await.expect("silent");
        let tcp2 = TcpStream::connect(srv.http_addr).await.expect("tcp2");
        let handshake = connector.connect(ServerName::try_from("127.0.0.1").expect("ip"), tcp2);
        let mut tls2 = tokio::time::timeout(Duration::from_secs(5), handshake)
            .await
            .expect("the silent client held up the next one")
            .expect("tls2");
        let req2 = format!(
            "GET /{tid}/discovery/v2.0/keys HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            srv.http_addr
        );
        tls2.write_all(req2.as_bytes()).await.expect("write2");
        let mut raw2 = Vec::new();
        tls2.read_to_end(&mut raw2).await.expect("read2");
        let text2 = String::from_utf8(raw2).expect("utf8");
        let (_, body2) = text2.split_once("\r\n\r\n").expect("http2");
        let jwks: JwksDocument = serde_json::from_str(body2).expect("jwks");
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].alg, "RS256");

        // A panic ends only its own request: the same connection answers the next one.
        let tcp3 = TcpStream::connect(srv.http_addr).await.expect("tcp3");
        let handshake = connector.connect(ServerName::try_from("127.0.0.1").expect("ip"), tcp3);
        let mut tls3 = handshake.await.expect("tls3");
        broken.0.store(true, Ordering::SeqCst);
        let incomplete = |connection: &str| {
            format!(
                "POST /{tid}/oauth2/v2.0/token HTTP/1.1\r\nHost: {}\r\nConnection: {connection}\r\n\
                 Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\n\r\n",
                srv.http_addr
            )
        };
        let first = incomplete("keep-alive");
        tls3.write_all(first.as_bytes()).await.expect("write3");
        let mut answer = vec![0; 12];
        tls3.read_exact(&mut answer).await.expect("read3");
        assert_eq!(answer, b"HTTP/1.1 500");
        let second = incomplete("close");
        tls3.write_all(second.as_bytes()).await.expect("write4");
        let mut rest = Vec::new();
        tls3.read_to_end(&mut rest).await.expect("read4");
        let rest = String::from_utf8(rest).expect("utf8");
        assert!(rest.contains("HTTP/1.1 400"), "{rest}");

        srv.stop().await;
    });
}

/// Clients compare the certificate with their own clock, not with the test clock.
#[test]
fn a_test_clock_does_not_date_the_certificate() {
    boot_test(async {
        let dir = tempfile::tempdir().expect("tempdir");
        let location = std::fs::canonicalize(dir.path()).expect("canonical");
        let in_2040 = SystemTime::UNIX_EPOCH + Duration::from_secs(2_208_988_800);
        let moved: Arc<dyn Clock> = Arc::new(TestClock::frozen(in_2040));
        for clock in [moved, Arc::new(SystemClock)] {
            let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
            let mut runtime = cli
                .runtime
                .resolve(&RuntimeDefaults {
                    admin_port: 0,
                    location: std::path::PathBuf::from("./data"),
                })
                .expect("runtime");
            runtime.location = Some(location.clone());
            let opts = ServerOptions {
                runtime,
                port: 0,
                public_url: None,
                tls: Some(azuniverse_tls::Settings::Generate),
                tls_hosts: Vec::new(),
                managed_identity: false,
                managed_identity_secret: None,
                managed_identity_roles: Vec::new(),
                graph_shim: false,
                allow_hosts: Vec::new(),
                admin_access: Default::default(),
                allow_remote_admin_mint: false,
                host_admin_url: None,
                shutdown_on_stdin_eof: false,
            };
            let srv = start_server(&opts, clock, None).await.expect("start");
            let connector = trusting(srv.ca_certificate_pem.as_deref().expect("CA"));
            let tcp = TcpStream::connect(srv.http_addr).await.expect("tcp");
            let name = ServerName::try_from("127.0.0.1").expect("ip");
            connector
                .connect(name, tcp)
                .await
                .expect("a certificate that is valid now");
            srv.stop().await;
        }
    });
}

#[test]
fn fault_injection_overrides_jwks_and_clears_cleanly() {
    boot_test(async {
        let cli = DummyCli::parse_from([
            "azguard",
            "--in-memory",
            "--admin-port",
            "0",
            "--fault-injection",
            "--fault-seed",
            "42",
        ]);
        let runtime = cli
            .runtime
            .resolve(&RuntimeDefaults {
                admin_port: 0,
                location: std::path::PathBuf::from("./data"),
            })
            .expect("runtime");
        let clock: Arc<dyn Clock> = Arc::new(SystemClock);
        let opts = ServerOptions {
            runtime,
            port: 0,
            public_url: None,
            tls: None,
            tls_hosts: Vec::new(),
            managed_identity: true,
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            allow_hosts: Vec::new(),
            admin_access: Default::default(),
            allow_remote_admin_mint: false,
            host_admin_url: None,
            shutdown_on_stdin_eof: false,
        };
        let srv = start_server(&opts, clock, None).await.expect("start");
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let jwks_path = format!("/{tid}/discovery/v2.0/keys");

        // 1. Add a 503 + Retry-After fault rule via POST /faults.
        let rule = serde_json::to_vec(&json!({
            "service": "entra",
            "method": "GET",
            "path_prefix": jwks_path,
            "percent": 100,
            "status": 503,
            "error_code": "TemporarilyUnavailable",
            "message": "Simulated JWKS outage",
            "retry_after_secs": 7
        }))
        .expect("rule json");
        let text = [("Content-Type", "text/plain")];
        let (status, _, _) = http_raw(srv.admin_addr, "POST", "/faults", &text, &rule).await;
        assert_eq!(status, 415);
        let (_, _, rules) = http_raw(srv.admin_addr, "GET", "/faults", &[], b"").await;
        assert_eq!(rules, r#"{"rules":[]}"#);
        let (status, _, body) = http_raw(
            srv.admin_addr,
            "POST",
            "/faults",
            &[("Content-Type", "application/json")],
            &rule,
        )
        .await;
        assert_eq!(status, 201, "add fault body={body}");

        // 2. JWKS endpoint now returns 503 with Retry-After: 7.
        let (status, head, _) = http_raw(srv.http_addr, "GET", &jwks_path, &[], b"").await;
        assert_eq!(status, 503);
        assert!(
            head.to_ascii_lowercase().contains("retry-after: 7"),
            "head={head}"
        );

        // 3. Clear faults via DELETE /faults -> JWKS returns 200 OK again.
        let (status, _, _) = http_raw(srv.admin_addr, "DELETE", "/faults", &[], b"").await;
        assert_eq!(status, 204);

        let (status, _, _) = http_raw(srv.http_addr, "GET", &jwks_path, &[], b"").await;
        assert_eq!(status, 200);

        srv.stop().await;
    });
}

#[test]
fn names_in_a_supplied_certificate_are_answered() {
    boot_test(async {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir_path = std::fs::canonicalize(dir.path()).expect("canonical tempdir");
        let (cert, key) = (dir_path.join("cert.pem"), dir_path.join("key.pem"));
        let issued = rcgen::generate_simple_self_signed(vec!["login.example".to_owned()])
            .expect("certificate");
        std::fs::write(&cert, issued.cert.pem()).expect("write cert");
        std::fs::write(&key, issued.signing_key.serialize_pem()).expect("write key");

        let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
        let runtime = cli
            .runtime
            .resolve(&RuntimeDefaults {
                admin_port: 0,
                location: std::path::PathBuf::from("./data"),
            })
            .expect("runtime");
        let opts = ServerOptions {
            runtime,
            port: 0,
            public_url: None,
            tls: Some(azuniverse_tls::Settings::Pem { cert, key }),
            tls_hosts: Vec::new(),
            managed_identity: false,
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            allow_hosts: Vec::new(),
            admin_access: Default::default(),
            allow_remote_admin_mint: false,
            host_admin_url: None,
            shutdown_on_stdin_eof: false,
        };
        let srv = start_server(&opts, Arc::new(SystemClock), None)
            .await
            .expect("start with a supplied certificate");

        let mut roots = rustls::RootCertStore::empty();
        roots.add(issued.cert.der().clone()).expect("trust");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client));
        for (host, expected) in [("login.example", "200"), ("other.example", "403")] {
            let tcp = TcpStream::connect(srv.http_addr).await.expect("tcp");
            let name = ServerName::try_from("login.example").expect("name");
            let mut tls = connector.connect(name, tcp).await.expect("tls");
            let request = format!(
                "GET /common/discovery/keys HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
            );
            tls.write_all(request.as_bytes()).await.expect("write");
            let mut raw = Vec::new();
            tls.read_to_end(&mut raw).await.expect("read");
            let reply = String::from_utf8(raw).expect("utf8");
            assert_eq!(reply.split(' ').nth(1), Some(expected), "{host}");
        }
        srv.stop().await;
    });
}
