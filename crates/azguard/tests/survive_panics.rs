//! A panic ends only its own request, on both listeners, and the log says so once.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{ServerOptions, start_server};
use azuniverse_clock::Clock;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{LogFormat, LogSettings, RuntimeArgs, exec, init_logging};
use clap::Parser;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"

[[apps]]
tenant = "contoso-local"
client_id = "88888888-8888-4888-8888-888888888888"
display_name = "panics"
identifier_uris = ["api://panics"]
client_secret = "synthetic-secret"
"#;
const TOKEN: &str = "/contoso.local/oauth2/v2.0/token";
const FORM: &str = "grant_type=client_credentials&client_id=88888888-8888-4888-8888-888888888888\
    &client_secret=synthetic-secret&scope=api%3A%2F%2Fpanics%2F.default";

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

/// Panics the next time a request asks for the time.
#[derive(Default)]
struct BrokenClock(AtomicBool);

impl Clock for BrokenClock {
    fn now(&self) -> SystemTime {
        if self.0.swap(false, Ordering::SeqCst) {
            let user = String::from("synthetic-user");
            panic!("the clock of {user} is broken");
        }
        UNIX_EPOCH + Duration::from_secs(1_770_000_000)
    }
}

async fn ask(mut stream: TcpStream, method: &str, path: &str, body: &str) -> (u16, String) {
    let authorization = support::admin_authorization(path, &[])
        .map(|bearer| format!("Authorization: {bearer}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n{authorization}\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("a complete answer");
    (head[9..12].parse().unwrap(), body.to_owned())
}

async fn request(address: SocketAddr, method: &str, path: &str, body: &str) -> (u16, String) {
    let stream = TcpStream::connect(address).await.unwrap();
    ask(stream, method, path, body).await
}

#[test]
fn a_panic_ends_only_its_own_request_and_is_logged_once() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("azguard.log");
    init_logging(&LogSettings {
        format: LogFormat::Json,
        file: Some(log.clone()),
        ..LogSettings::default()
    })
    .unwrap();
    disable_seismograph_recording();
    block_on_with(&BootOptions::new("survive-panics"), |_| async {
        let clock = Arc::new(BrokenClock::default());
        let cli = Cli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
        let options = ServerOptions {
            runtime: support::resolve(cli.runtime),
            port: 0,
            public_url: None,
            tls: None,
            tls_hosts: Vec::new(),
            managed_identity: false,
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            allow_hosts: Vec::new(),
            admin_access: Default::default(),
            admin_auth: support::admin_auth(),
            allow_remote_admin_mint: false,
            host_admin: None,
            shutdown_on_stdin_eof: false,
        };
        let shared: Arc<dyn Clock> = clock.clone();
        let server = start_server(&options, shared, None).await.unwrap();
        apply_seed_str(&server.store, SEED).await.unwrap();
        let (data, admin) = (server.http_addr, server.admin_addr);
        assert_eq!(request(data, "POST", TOKEN, FORM).await.0, 200);
        let status = async || -> Value {
            let (code, body) = request(admin, "GET", "/status", "").await;
            assert_eq!(code, 200);
            serde_json::from_str(&body).unwrap()
        };
        assert_eq!(status().await["health"]["status"], "healthy");

        let open = [
            (TcpStream::connect(data).await.unwrap(), "POST", TOKEN, FORM),
            (
                TcpStream::connect(admin).await.unwrap(),
                "GET",
                "/status",
                "",
            ),
        ];
        for (address, method, path, body) in
            [(data, "POST", TOKEN, FORM), (admin, "GET", "/status", "")]
        {
            clock.0.store(true, Ordering::SeqCst);
            assert_eq!(request(address, method, path, body).await.0, 500, "{path}");
            assert_eq!(request(address, method, path, body).await.0, 200, "{path}");
        }
        for (stream, method, path, body) in open {
            assert_eq!(ask(stream, method, path, body).await.0, 200, "{path}");
        }

        // One of many at the same time.
        clock.0.store(true, Ordering::SeqCst);
        let many: Vec<_> = (0..8)
            .map(|_| exec::spawn(request(data, "POST", TOKEN, FORM)))
            .collect();
        let mut codes = Vec::new();
        for answer in many {
            codes.push(answer.await.unwrap().0);
        }
        codes.sort_unstable();
        assert_eq!(codes, [200, 200, 200, 200, 200, 200, 200, 500]);

        let health = &status().await["health"];
        assert_eq!(health["status"], "degraded", "{health}");
        assert!(health.to_string().contains("3 requests"), "{health}");
        assert_eq!(request(admin, "GET", "/readyz", "").await.0, 200);
        server.stop().await;
    })
    .expect("Azguard stopped");

    let log = std::fs::read_to_string(log).unwrap();
    let errors: Vec<_> = log
        .lines()
        .filter(|line| line.contains("\"ERROR\""))
        .collect();
    assert_eq!(errors.len(), 3, "{log}");
    for line in errors {
        assert!(line.contains("a request panicked at"), "{line}");
        assert!(line.contains("survive_panics.rs:"), "{line}");
    }
    assert!(!log.contains("synthetic-user"), "{log}");
}
