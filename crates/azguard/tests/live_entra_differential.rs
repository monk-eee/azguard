//! Offline structural differential replay of the 8 live Microsoft Entra ID
//! scenarios verified in `tests/differential/evidence/differential-report.json`.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use azguard::seed::apply_seed_str;
use azguard::{ServerOptions, start_server};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{RuntimeArgs, RuntimeDefaults};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const LIVE_ENTRA_REPORT: &str =
    include_str!("../../../tests/differential/evidence/differential-report.json");

const LOCAL_TENANT_ID: &str = "6f1c2a7e-0d5b-4c1e-9a3f-2b8d4e6f7a10";
const LOCAL_CLIENT_ID: &str = "0e7d4c2a-5b1f-4a8e-9c3d-1f2a3b4c5d6e";
const LOCAL_CLIENT_SECRET: &str = "local-diff-secret-not-for-prod";
const UNKNOWN_CLIENT_ID: &str = "99999999-9999-4999-8999-999999999999";

const DIFF_SEED: &str = r#"
[[tenants]]
id = "6f1c2a7e-0d5b-4c1e-9a3f-2b8d4e6f7a10"
name = "diff-local"
domain = "diff.local"
access_token_ttl = "PT1H"

[[apps]]
tenant = "diff-local"
client_id = "00000003-0000-0000-c000-000000000000"
display_name = "Microsoft Graph (local)"
identifier_uris = ["https://graph.microsoft.com"]
access_token_version = 2

[[apps]]
tenant = "diff-local"
client_id = "0e7d4c2a-5b1f-4a8e-9c3d-1f2a3b4c5d6e"
display_name = "diff-probe"
client_secret = "local-diff-secret-not-for-prod"
"#;

const REQUIRED_V2_DISCOVERY_KEYS: &[&str] = &[
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "device_authorization_endpoint",
    "jwks_uri",
    "end_session_endpoint",
    "userinfo_endpoint",
    "token_endpoint_auth_methods_supported",
    "response_modes_supported",
    "response_types_supported",
    "subject_types_supported",
    "id_token_signing_alg_values_supported",
    "scopes_supported",
    "claims_supported",
    "tenant_region_scope",
    "cloud_instance_name",
    "cloud_graph_host_name",
    "msgraph_host",
];

const REQUIRED_V1_DISCOVERY_KEYS: &[&str] = &[
    "issuer",
    "authorization_endpoint",
    "token_endpoint",
    "jwks_uri",
    "end_session_endpoint",
    "response_modes_supported",
    "response_types_supported",
    "id_token_signing_alg_values_supported",
];

const REQUIRED_JWKS_KEY_FIELDS: &[&str] = &["kty", "use", "kid", "x5t", "n", "e"];
const REQUIRED_ERROR_FIELDS: &[&str] = &[
    "error",
    "error_description",
    "error_codes",
    "timestamp",
    "trace_id",
    "correlation_id",
];

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

async fn http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    form_body: Option<&str>,
) -> (u16, String, Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let body = form_body.unwrap_or("");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if form_body.is_some() {
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body.as_bytes()).await.expect("write body");
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http framing");
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    let ct = lines
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case("content-type").then(|| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
            })
        })
        .unwrap_or_default();
    let json: Value = serde_json::from_str(resp_body).expect("json body");
    (status, ct, json)
}

fn decode_jwt_parts(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let hdr_raw = URL_SAFE_NO_PAD
        .decode(parts.next().expect("jwt header"))
        .expect("b64 header");
    let claims_raw = URL_SAFE_NO_PAD
        .decode(parts.next().expect("jwt claims"))
        .expect("b64 claims");
    (
        serde_json::from_slice(&hdr_raw).expect("header json"),
        serde_json::from_slice(&claims_raw).expect("claims json"),
    )
}

#[test]
fn replays_all_eight_live_microsoft_entra_differential_scenarios() {
    let report: Value = serde_json::from_str(LIVE_ENTRA_REPORT).expect("parse archived report");
    assert_eq!(report["summary"]["exact"].as_u64(), Some(8));
    assert_eq!(report["summary"]["mismatch"].as_u64(), Some(0));
    for scenario in [
        "oidc_v2_discovery",
        "oidc_v1_discovery",
        "jwks_v2_keys",
        "instance_discovery",
        "error_missing_grant_type",
        "error_missing_scope",
        "error_unknown_client",
        "client_credentials_token_shape",
    ] {
        assert_eq!(
            report["scenarios"][scenario]["verdict"].as_str(),
            Some("exact"),
            "archived scenario `{scenario}` must remain exact"
        );
    }

    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-live-entra-replay");
    block_on_with(&boot, |_| async {
        let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
        let runtime = cli
            .runtime
            .resolve(&RuntimeDefaults {
                admin_port: 0,
                location: std::path::PathBuf::from("./data"),
            })
            .expect("runtime resolve");
        let test_clock = Arc::new(TestClock::frozen(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000),
        ));
        let clock: Arc<dyn Clock> = test_clock.clone();
        let opts = ServerOptions {
            runtime,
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
            allow_remote_admin_mint: false,
            host_admin_url: None,
            shutdown_on_stdin_eof: false,
        };
        let srv = start_server(&opts, clock, Some(test_clock))
            .await
            .expect("start_server");
        apply_seed_str(&srv.store, DIFF_SEED)
            .await
            .expect("apply diff seed");
        let addr = srv.http_addr;

        // 1. oidc_v2_discovery
        let (st, ct, doc) = http_json(
            addr,
            "GET",
            &format!("/{LOCAL_TENANT_ID}/v2.0/.well-known/openid-configuration"),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        assert!(
            doc["issuer"]
                .as_str()
                .unwrap_or_default()
                .ends_with(&format!("/{LOCAL_TENANT_ID}/v2.0"))
        );
        for key in REQUIRED_V2_DISCOVERY_KEYS {
            assert!(doc.get(*key).is_some(), "v2 discovery missing `{key}`");
        }
        assert!(
            doc["id_token_signing_alg_values_supported"]
                .as_array()
                .expect("algs")
                .iter()
                .any(|v| v.as_str() == Some("RS256"))
        );

        // 2. oidc_v1_discovery
        let (st, ct, doc) = http_json(
            addr,
            "GET",
            &format!("/{LOCAL_TENANT_ID}/.well-known/openid-configuration"),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        assert!(
            doc["issuer"]
                .as_str()
                .unwrap_or_default()
                .to_ascii_lowercase()
                .contains(LOCAL_TENANT_ID)
        );
        for key in REQUIRED_V1_DISCOVERY_KEYS {
            assert!(doc.get(*key).is_some(), "v1 discovery missing `{key}`");
        }

        // 3. jwks_v2_keys (including self-signed DER x5c, SHA-1 x5t, and resolved tenant issuer)
        let (st, ct, jwks) = http_json(
            addr,
            "GET",
            &format!("/{LOCAL_TENANT_ID}/discovery/v2.0/keys"),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        let first = &jwks["keys"].as_array().expect("keys")[0];
        assert_eq!(first["kty"].as_str(), Some("RSA"));
        assert_eq!(first["use"].as_str(), Some("sig"));
        for field in REQUIRED_JWKS_KEY_FIELDS {
            assert!(first.get(*field).is_some(), "JWKS key missing `{field}`");
        }
        assert!(!first["x5c"].as_array().expect("x5c array").is_empty());
        assert!(
            first["issuer"]
                .as_str()
                .unwrap_or_default()
                .trim_end_matches('/')
                .ends_with(&format!("/{LOCAL_TENANT_ID}/v2.0"))
        );

        // 4. instance_discovery
        let auth_ep = format!("http://{addr}/{LOCAL_TENANT_ID}/oauth2/v2.0/authorize");
        let (st, ct, inst) = http_json(
            addr,
            "GET",
            &format!(
                "/common/discovery/instance?api-version=1.1&authorization_endpoint={auth_ep}"
            ),
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        assert_eq!(inst["api-version"].as_str(), Some("1.1"));
        assert!(inst["tenant_discovery_endpoint"].is_string());
        let first_md = &inst["metadata"].as_array().expect("metadata")[0];
        for key in ["preferred_network", "preferred_cache", "aliases"] {
            assert!(first_md.get(key).is_some(), "metadata missing `{key}`");
        }

        let token_path = format!("/{LOCAL_TENANT_ID}/oauth2/v2.0/token");

        // 5. error_missing_grant_type -> 400 invalid_request AADSTS900144
        let (st, ct, err) = http_json(addr, "POST", &token_path, Some("")).await;
        assert_eq!(st, 400);
        assert_eq!(ct, "application/json");
        assert_eq!(err["error"].as_str(), Some("invalid_request"));
        assert_eq!(err["error_codes"][0].as_u64(), Some(900_144));
        for key in REQUIRED_ERROR_FIELDS {
            assert!(err.get(*key).is_some(), "error missing `{key}`");
        }

        // 6. error_missing_scope without client credential -> 401 invalid_client AADSTS7000216
        let (st, ct, err) = http_json(
            addr,
            "POST",
            &token_path,
            Some(&format!(
                "grant_type=client_credentials&client_id={UNKNOWN_CLIENT_ID}"
            )),
        )
        .await;
        assert_eq!(st, 401);
        assert_eq!(ct, "application/json");
        assert_eq!(err["error"].as_str(), Some("invalid_client"));
        assert_eq!(err["error_codes"][0].as_u64(), Some(7_000_216));
        for key in REQUIRED_ERROR_FIELDS {
            assert!(err.get(*key).is_some(), "error missing `{key}`");
        }

        // 7. error_unknown_client -> 400 unauthorized_client AADSTS700016
        let (st, ct, err) = http_json(
            addr,
            "POST",
            &token_path,
            Some(&format!(
                "grant_type=client_credentials&client_id={UNKNOWN_CLIENT_ID}&client_secret=synthetic-wrong-secret&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"
            )),
        )
        .await;
        assert_eq!(st, 400);
        assert_eq!(ct, "application/json");
        assert_eq!(err["error"].as_str(), Some("unauthorized_client"));
        assert_eq!(err["error_codes"][0].as_u64(), Some(700_016));
        for key in REQUIRED_ERROR_FIELDS {
            assert!(err.get(*key).is_some(), "error missing `{key}`");
        }

        // 8. client_credentials_token_shape -> RS256 JWT with kid, x5t, and all 10 live core claims
        let (st, ct, tok) = http_json(
            addr,
            "POST",
            &token_path,
            Some(&format!(
                "grant_type=client_credentials&client_id={LOCAL_CLIENT_ID}&client_secret={LOCAL_CLIENT_SECRET}&scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"
            )),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(ct, "application/json");
        assert_eq!(tok["token_type"].as_str(), Some("Bearer"));
        assert!(tok["expires_in"].as_u64().unwrap_or_default() > 0);
        let (hdr, claims) = decode_jwt_parts(tok["access_token"].as_str().expect("access_token"));
        assert_eq!(hdr["alg"].as_str(), Some("RS256"));
        assert_eq!(hdr["typ"].as_str(), Some("JWT"));
        assert!(!hdr["kid"].as_str().unwrap_or_default().is_empty());
        assert!(!hdr["x5t"].as_str().unwrap_or_default().is_empty());
        for claim in [
            "aud", "iss", "iat", "nbf", "exp", "tid", "oid", "sub", "idtyp", "ver",
        ] {
            assert!(claims.get(claim).is_some(), "JWT missing core claim `{claim}`");
        }
        assert!(claims.get("appid").is_some() || claims.get("azp").is_some());
        assert_eq!(claims["idtyp"].as_str(), Some("app"));

        srv.stop().await;
    })
    .expect("arty boot");
}
