//! Real-socket integration tests for Azguard (`127.0.0.1:0` on `arty`).
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::admin_ext::AdminMintResponse;
use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::claims::verify_rs256_jwt;
use azguard_oidc::discovery::{InstanceDiscoveryResponse, OpenIdConfiguration};
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{ManagedIdentityResponse, OAuthErrorBody, TokenResponse};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_identity::{AllowedAlgorithms, KeySet, ValidationMode, Validator, ValidatorConfig};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{AllowedHost, RuntimeArgs};
use clap::Parser;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const TAXONOMY_SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"

[[apps]]
tenant = "contoso-local"
client_id = "4b747966-149a-46f6-9002-10d31530f106"
object_id = "11111111-1111-4111-8111-111111111111"
display_name = "taxonomy-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
access_token_version = 2
app_roles = ["Admin", "Corporate.All", "Private.All"]

[[apps]]
tenant = "contoso-local"
client_id = "357ce9aa-b161-4be3-9f01-26c9536a5155"
object_id = "22222222-2222-4222-8222-222222222222"
display_name = "taxonomy-importer"
client_secret = "local-dev-secret-not-for-prod"
managed_identity = true

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"

[[assignments]]
tenant = "contoso-local"
resource = "taxonomy-api"
principal = "taxonomy-importer"
roles = ["Admin"]
"#;

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start_test_server(frozen_secs: u64) -> (RunningServer, Arc<TestClock>) {
    start_test_server_allowing(frozen_secs, Vec::new()).await
}

async fn start_test_server_allowing(
    frozen_secs: u64,
    allow_hosts: Vec<AllowedHost>,
) -> (RunningServer, Arc<TestClock>) {
    let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
    let runtime = support::resolve(cli.runtime);
    let test_clock = Arc::new(TestClock::frozen(
        SystemTime::UNIX_EPOCH + Duration::from_secs(frozen_secs),
    ));
    let clock: Arc<dyn Clock> = test_clock.clone();
    let opts = ServerOptions {
        runtime,
        port: 0,
        public_url: None,
        tls: None,
        tls_hosts: Vec::new(),
        managed_identity: true,
        managed_identity_secret: Some("test-mi-secret".to_owned()),
        managed_identity_roles: Vec::new(),
        graph_shim: false,
        allow_hosts,
        admin_access: Default::default(),
        admin_auth: support::admin_auth(),
        allow_remote_admin_mint: false,
        host_admin: None,
        shutdown_on_stdin_eof: false,
    };
    let srv = start_server(&opts, clock, Some(test_clock.clone()))
        .await
        .expect("start_server");
    // Seed twice to verify idempotency.
    apply_seed_str(&srv.store, TAXONOMY_SEED)
        .await
        .expect("seed 1");
    apply_seed_str(&srv.store, TAXONOMY_SEED)
        .await
        .expect("seed 2");
    (srv, test_clock)
}

async fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nConnection: close\r\n");
    if !headers.iter().any(|(name, _)| *name == "Host") {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(bearer) = support::admin_authorization(path, headers) {
        req.push_str(&format!("Authorization: {bearer}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    if !body.is_empty() {
        stream.write_all(body).await.expect("write body");
    }
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read resp");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http framing");
    let status: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("u16");
    (status, resp_body.to_owned())
}

#[test]
fn oidc_discovery_jwks_client_credentials_and_clock_expiry() {
    boot_test(async {
        let (srv, clock) = start_test_server(1_750_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let api_id = "4b747966-149a-46f6-9002-10d31530f106";

        // 1. OIDC v2 discovery
        let (status, body) = http_request(
            srv.http_addr,
            "GET",
            &format!("/{tid}/v2.0/.well-known/openid-configuration"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let oidc: OpenIdConfiguration = serde_json::from_str(&body).expect("oidc");
        assert!(oidc.issuer.ends_with(&format!("/{tid}/v2.0")));
        assert!(
            oidc.jwks_uri
                .ends_with(&format!("/{tid}/discovery/v2.0/keys"))
        );

        // 2. Instance discovery
        let (status, body) =
            http_request(srv.http_addr, "GET", "/common/discovery/instance", &[], b"").await;
        assert_eq!(status, 200);
        let inst: InstanceDiscoveryResponse = serde_json::from_str(&body).expect("inst");
        assert_eq!(inst.metadata.len(), 1);

        // 3. JWKS
        let (status, jwks_body) = http_request(
            srv.http_addr,
            "GET",
            &format!("/{tid}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kty, "RSA");
        assert_eq!(jwks.keys[0].alg, "RS256");

        // 4. client_credentials -> valid RS256 token
        let form = format!(
            "grant_type=client_credentials&client_id=357ce9aa-b161-4be3-9f01-26c9536a5155&client_secret=local-dev-secret-not-for-prod&scope={api_id}/.default"
        );
        let (status, tok_body) = http_request(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "body={tok_body}");
        let tok: TokenResponse = serde_json::from_str(&tok_body).expect("token");
        assert_eq!(tok.token_type, "Bearer");
        assert_eq!(tok.expires_in, 3600);

        // 5. Cross-verify RS256 JWT with `azuniverse-identity::Validator` (Jwks mode, zero tolerance)
        let key_set = KeySet::from_jwks(jwks_body.as_bytes()).expect("azuniverse KeySet");
        let validator = Validator::new(
            ValidatorConfig {
                mode: ValidationMode::Jwks,
                issuers: vec![oidc.issuer.clone()],
                audiences: vec![api_id.to_owned()],
                tolerance: Duration::ZERO,
                allowed_algorithms: AllowedAlgorithms::all(),
            },
            key_set,
            clock.clone(),
        )
        .expect("validator");

        let principal = validator.validate(&tok.access_token).expect("valid now");
        assert_eq!(
            principal.trusted_roles(),
            Some(["Admin".to_owned()].as_slice())
        );

        // Advance to exact expiry boundary (still valid) and +1s (rejected)
        clock.advance(Duration::from_secs(3600));
        assert!(validator.validate(&tok.access_token).is_ok());
        clock.advance(Duration::from_secs(1));
        assert!(validator.validate(&tok.access_token).is_err());

        // 6. Invalid client secret -> AADSTS7000215
        let bad_form = format!(
            "grant_type=client_credentials&client_id=357ce9aa-b161-4be3-9f01-26c9536a5155&client_secret=wrong&scope={api_id}/.default"
        );
        let (status, err_body) = http_request(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            bad_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 401);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("oauth err");
        assert_eq!(err.error, "invalid_client");
        assert_eq!(err.error_codes, vec![7_000_215]);

        // 7. Missing client credential -> 401 invalid_client AADSTS7000216 (matches live Entra)
        let (status, miss_body) = http_request(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            b"grant_type=client_credentials&client_id=357ce9aa-b161-4be3-9f01-26c9536a5155",
        )
        .await;
        assert_eq!(status, 401);
        let miss: OAuthErrorBody = serde_json::from_str(&miss_body).expect("missing cred err");
        assert_eq!(miss.error, "invalid_client");
        assert_eq!(miss.error_codes, vec![7_000_216]);

        // 8. Unknown client_id -> 400 unauthorized_client AADSTS700016 (matches live Entra)
        let (status, unk_body) = http_request(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            format!(
                "grant_type=client_credentials&client_id=99999999-9999-4999-8999-999999999999&client_secret=x&scope={api_id}/.default"
            )
            .as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let unk: OAuthErrorBody = serde_json::from_str(&unk_body).expect("unknown client err");
        assert_eq!(unk.error, "unauthorized_client");
        assert_eq!(unk.error_codes, vec![700_016]);

        srv.stop().await;
    });
}

#[test]
fn key_rotation_managed_identity_and_admin_mint() {
    boot_test(async {
        let (srv, _clock) = start_test_server(1_750_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let api_id = "4b747966-149a-46f6-9002-10d31530f106";

        // 1. Mint token 1 before key rotation
        let mint_req = serde_json::to_vec(&json!({
            "tenant": "contoso-local",
            "audience": api_id,
            "roles": ["Corporate.All"],
            "upn": "alice@contoso.local",
            "name": "Alice Local",
            "scp": "access_as_user"
        }))
        .expect("json");
        let (status, body1) = http_request(
            srv.admin_addr,
            "POST",
            "/admin/tokens/mint",
            &[("Content-Type", "application/json")],
            &mint_req,
        )
        .await;
        assert_eq!(status, 200, "body={body1}");
        let mint1: AdminMintResponse = serde_json::from_str(&body1).expect("mint1");

        // 2. Rotate RSA signing key live
        let (status, rot_body) = http_request(
            srv.admin_addr,
            "POST",
            "/admin/keys/rotate",
            &[("Content-Type", "application/json")],
            b"",
        )
        .await;
        assert_eq!(status, 200, "rot={rot_body}");
        let rot: serde_json::Value = serde_json::from_str(&rot_body).expect("rot json");
        assert_eq!(rot["active_verification_keys"], 2);
        assert_ne!(rot["kid"].as_str(), Some(mint1.kid.as_str()));

        // 3. Mint token 2 after rotation -> signed by new kid, JWKS verifies BOTH tokens
        let (status, body2) = http_request(
            srv.admin_addr,
            "POST",
            "/admin/tokens/mint",
            &[("Content-Type", "application/json")],
            &mint_req,
        )
        .await;
        assert_eq!(status, 200);
        let mint2: AdminMintResponse = serde_json::from_str(&body2).expect("mint2");
        assert_ne!(mint1.kid, mint2.kid);

        let (status, jwks_body) = http_request(
            srv.http_addr,
            "GET",
            &format!("/{tid}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        assert_eq!(jwks.keys.len(), 2);
        let refs: Vec<_> = jwks.keys.iter().collect();
        let (_, claims1) = verify_rs256_jwt(&mint1.access_token, &refs).expect("verify old token");
        let (_, claims2) = verify_rs256_jwt(&mint2.access_token, &refs).expect("verify new token");
        assert_eq!(claims1.idtyp.as_deref(), Some("user"));
        assert_eq!(claims2.roles, vec!["Corporate.All".to_owned()]);

        // 4. App Service Managed Identity: 401 missing header, 403 wrong header, 400 bad version, 200 valid
        let mi_path =
            format!("/metadata/identity/oauth2/token?api-version=2019-08-01&resource={api_id}");
        let (status, _) = http_request(srv.http_addr, "GET", &mi_path, &[], b"").await;
        assert_eq!(status, 401);

        let (status, _) = http_request(
            srv.http_addr,
            "GET",
            &mi_path,
            &[("X-IDENTITY-HEADER", "wrong")],
            b"",
        )
        .await;
        assert_eq!(status, 403);

        let (status, _) = http_request(
            srv.http_addr,
            "GET",
            "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=foo",
            &[("X-IDENTITY-HEADER", "test-mi-secret")],
            b"",
        )
        .await;
        assert_eq!(status, 400);

        let (status, mi_body) = http_request(
            srv.http_addr,
            "GET",
            &mi_path,
            &[("X-IDENTITY-HEADER", "test-mi-secret")],
            b"",
        )
        .await;
        assert_eq!(status, 200, "mi={mi_body}");
        let mi: ManagedIdentityResponse = serde_json::from_str(&mi_body).expect("mi json");
        assert_eq!(mi.token_type, "Bearer");
        let (_, mi_claims) = verify_rs256_jwt(&mi.access_token, &refs).expect("verify mi token");
        assert_eq!(mi_claims.idtyp.as_deref(), Some("app"));
        assert_eq!(mi_claims.roles, vec!["Admin".to_owned()]);

        srv.stop().await;
    });
}

#[test]
fn only_local_and_allowed_host_names_reach_the_sign_in_listener() {
    boot_test(async {
        let allowed = vec!["login.example".parse().expect("host")];
        let (srv, _) = start_test_server_allowing(1_750_000_000, allowed).await;
        let discovery = "/common/v2.0/.well-known/openid-configuration";
        for host in ["azguard:10050", "login.example:10050"] {
            let (status, body) =
                http_request(srv.http_addr, "GET", discovery, &[("Host", host)], b"").await;
            assert_eq!(status, 200, "{host}");
            let oidc: OpenIdConfiguration = serde_json::from_str(&body).expect("oidc");
            assert!(oidc.issuer.starts_with(&format!("http://{host}/")));
        }
        let foreign = [("Host", "other.example:10050")];
        for path in [discovery, "/device", "/common/discovery/keys", "/missing"] {
            let (status, body) = http_request(srv.http_addr, "GET", path, &foreign, b"").await;
            assert_eq!(status, 403, "{path}");
            assert!(body.contains("--allow-host"), "{body}");
            assert!(!body.contains("other.example"), "{body}");
        }
        srv.stop().await;
    });
}

/// Clients find a key for every token that is still valid, also one with a long lifetime.
#[test]
fn old_keys_leave_the_published_list_once_no_token_needs_them() {
    boot_test(async {
        let (srv, clock) = start_test_server(1_750_000_000).await;
        let json = [("Content-Type", "application/json")];
        let mint = async |ttl: Option<i64>| -> AdminMintResponse {
            let request = json!({ "audience": "api://orders", "ttl_secs": ttl });
            let request = serde_json::to_vec(&request).expect("json");
            let (status, body) = http_request(
                srv.admin_addr,
                "POST",
                "/admin/tokens/mint",
                &json,
                &request,
            )
            .await;
            assert_eq!(status, 200, "{body}");
            serde_json::from_str(&body).expect("mint")
        };
        let rotate = async || {
            let (status, _) =
                http_request(srv.admin_addr, "POST", "/admin/keys/rotate", &json, b"").await;
            assert_eq!(status, 200);
        };
        let checks = async |token: &AdminMintResponse| {
            let path = format!("/{}/discovery/v2.0/keys", token.tid);
            let (_, body) = http_request(srv.http_addr, "GET", &path, &[], b"").await;
            let published: JwksDocument = serde_json::from_str(&body).expect("jwks");
            let keys: Vec<_> = published.keys.iter().collect();
            verify_rs256_jwt(&token.access_token, &keys).is_ok()
        };
        let short = mint(None).await;
        rotate().await;
        let long = mint(Some(10 * 365 * 86_400)).await;
        rotate().await;
        assert!(checks(&short).await && checks(&long).await);

        clock.advance(Duration::from_secs(86_400));
        rotate().await;
        assert!(checks(&short).await, "expired less than a day ago");
        clock.advance(Duration::from_secs(3 * 3600));
        rotate().await;
        assert!(!checks(&short).await, "no longer needed");
        clock.advance(Duration::from_secs(9 * 365 * 86_400));
        rotate().await;
        assert!(checks(&long).await, "still valid");
        srv.stop().await;
    });
}
