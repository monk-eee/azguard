//! Real-socket integration tests for Azguard `v0.2.0` interactive OAuth 2.0 & OIDC flows:
//! Auth Code + PKCE (`S256`), ID tokens (`nonce`, `at_hash`), rotating refresh tokens with
//! replay family revocation, Device Code flow, and Logout.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::claims::{IdTokenClaims, compute_at_hash, verify_rs256_jwt};
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{
    DEVICE_CODE_GRANT_TYPE, DeviceAuthorizationResponse, OAuthErrorBody, TokenResponse,
};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::RuntimeArgs;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Parser;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const INTERACTIVE_SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"
refresh_token_ttl = "PT2H"

[[apps]]
tenant = "contoso-local"
client_id = "4b747966-149a-46f6-9002-10d31530f106"
object_id = "11111111-1111-4111-8111-111111111111"
display_name = "taxonomy-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
access_token_version = 2
app_roles = ["Admin", "Corporate.All"]
scopes = ["access_as_user"]

[[apps]]
tenant = "contoso-local"
client_id = "55555555-5555-4555-8555-555555555555"
object_id = "66666666-6666-4666-8666-666666666666"
display_name = "taxonomy-spa"
redirect_uris = ["http://127.0.0.1:3000/callback"]

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
email = "alice@contoso.local"

[[assignments]]
tenant = "contoso-local"
resource = "taxonomy-api"
principal = "alice@contoso.local"
roles = ["Corporate.All"]
scopes = ["access_as_user"]
"#;

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-interactive-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start_interactive_server(frozen_secs: u64) -> (RunningServer, Arc<TestClock>) {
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
        allow_hosts: Vec::new(),
        admin_access: Default::default(),
        admin_auth: support::admin_auth(),
        allow_remote_admin_mint: false,
        host_admin: None,
        shutdown_on_stdin_eof: false,
    };
    let srv = start_server(&opts, clock, Some(test_clock.clone()))
        .await
        .expect("start");
    apply_seed_str(&srv.store, INTERACTIVE_SEED)
        .await
        .expect("seed");
    (srv, test_clock)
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
    if let Some(bearer) = support::admin_authorization(path, headers) {
        req.push_str(&format!("Authorization: {bearer}\r\n"));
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
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("u16");
    let location = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("location")
                .then(|| v.trim().to_owned())
        })
        .unwrap_or_default();
    (status, location, resp_body.to_owned())
}

#[test]
fn auth_code_pkce_id_token_and_refresh_rotation() {
    boot_test(async {
        let (srv, clock) = start_interactive_server(1_760_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let spa_id = "55555555-5555-4555-8555-555555555555";
        let api_id = "4b747966-149a-46f6-9002-10d31530f106";
        let redirect = "http://127.0.0.1:3000/callback";
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        // 1. GET /authorize renders HTML persona picker listing Alice Local.
        let auth_q = format!(
            "/{tid}/oauth2/v2.0/authorize?client_id={spa_id}&response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback&scope=openid+profile+offline_access+api%3A%2F%2F{api_id}%2Faccess_as_user&state=xyz&nonce=n-123&code_challenge={challenge}&code_challenge_method=S256"
        );
        let (status, _, html) = http_raw(srv.http_addr, "GET", &auth_q, &[], b"").await;
        assert_eq!(status, 200);
        assert!(html.contains("Alice Local"));

        // 2. Unregistered redirect_uri is rejected.
        let bad_redir = format!(
            "/{tid}/oauth2/v2.0/authorize?client_id={spa_id}&response_type=code&redirect_uri=https%3A%2F%2Fevil.example%2Fcb"
        );
        let (status, _, _) = http_raw(srv.http_addr, "GET", &bad_redir, &[], b"").await;
        assert_eq!(status, 400);

        // 3. Headless prompt=none&login_hint=alice@contoso.local issues code immediately.
        let (status, location, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!("{auth_q}&prompt=none&login_hint=alice%40contoso.local"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 302);
        assert!(location.starts_with(redirect));
        let code = location
            .split("code=")
            .nth(1)
            .expect("code param")
            .split('&')
            .next()
            .expect("code value")
            .to_owned();

        // 4. Wrong PKCE verifier fails (and consumes the single-use code!).
        let bad_exchange = format!(
            "grant_type=authorization_code&client_id={spa_id}&code={code}&redirect_uri={redirect}&code_verifier=wrong-verifier-that-is-definitely-long-enough-12345"
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            bad_exchange.as_bytes(),
        )
        .await;
        assert_eq!(status, 400, "err={err_body}");
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error, "invalid_grant");

        // 5. Issue a fresh code via POST /authorize and redeem with valid PKCE verifier.
        let post_auth = format!(
            "client_id={spa_id}&redirect_uri={redirect}&scope=openid+profile+offline_access+api%3A%2F%2F{api_id}%2Faccess_as_user&state=s2&nonce=n-456&code_challenge={challenge}&code_challenge_method=S256&user_oid=33333333-3333-4333-8333-333333333333"
        );
        let (status, loc2, _) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/authorize"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            post_auth.as_bytes(),
        )
        .await;
        assert_eq!(status, 302);
        let code2 = loc2
            .split("code=")
            .nth(1)
            .expect("code2")
            .split('&')
            .next()
            .expect("val")
            .to_owned();

        let good_exchange = format!(
            "grant_type=authorization_code&client_id={spa_id}&code={code2}&redirect_uri={redirect}&code_verifier={verifier}"
        );
        let (status, _, tok_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            good_exchange.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "tok={tok_body}");
        let tok: TokenResponse = serde_json::from_str(&tok_body).expect("tok");
        let id_tok = tok.id_token.as_deref().expect("id_token");
        let rt1 = tok.refresh_token.as_deref().expect("refresh_token");

        // Verify RS256 access_token and id_token (nonce + at_hash) against live JWKS.
        let (_, _, jwks_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{tid}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        let jwk_refs: Vec<_> = jwks.keys.iter().collect();
        let (_, at_claims) = verify_rs256_jwt(&tok.access_token, &jwk_refs).expect("verify AT");
        assert_eq!(at_claims.aud, format!("api://{api_id}"));
        assert_eq!(at_claims.idtyp.as_deref(), Some("user"));
        assert_eq!(at_claims.roles, vec!["Corporate.All".to_owned()]);
        assert_eq!(at_claims.scp.as_deref(), Some("access_as_user"));

        let id_payload_b64 = id_tok.split('.').nth(1).expect("id payload");
        let id_claims: IdTokenClaims =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(id_payload_b64).expect("b64"))
                .expect("id claims");
        assert_eq!(id_claims.nonce.as_deref(), Some("n-456"));
        assert_eq!(
            id_claims.at_hash.as_deref(),
            Some(compute_at_hash(&tok.access_token).as_str())
        );
        assert_eq!(
            id_claims.preferred_username.as_deref(),
            Some("alice@contoso.local")
        );

        // 6. Single-use code replay is rejected.
        let (status, _, _) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            good_exchange.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);

        // 7. Rotate refresh_token -> succeeds and issues rt2; replaying rt1 revokes rt2's family!
        let rt_form = format!("grant_type=refresh_token&client_id={spa_id}&refresh_token={rt1}");
        let (status, _, rt_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            rt_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "rt={rt_body}");
        let tok2: TokenResponse = serde_json::from_str(&rt_body).expect("tok2");
        let rt2 = tok2.refresh_token.as_deref().expect("rt2");
        assert_ne!(rt1, rt2);

        // Replaying rt1 fails and revokes the entire token family (including rt2).
        let (status, _, _) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            rt_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);

        let rt2_form = format!("grant_type=refresh_token&client_id={spa_id}&refresh_token={rt2}");
        let (status, _, _) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            rt2_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);

        // Advance TestClock to verify clock control works smoothly.
        clock.advance(Duration::from_secs(7201));
        srv.stop().await;
    });
}

#[test]
fn device_code_flow_and_logout() {
    boot_test(async {
        let (srv, clock) = start_interactive_server(1_760_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let spa_id = "55555555-5555-4555-8555-555555555555";
        let api_id = "4b747966-149a-46f6-9002-10d31530f106";

        // 1. Start device code flow.
        let dc_req = format!(
            "client_id={spa_id}&scope=openid+offline_access+api%3A%2F%2F{api_id}%2Faccess_as_user"
        );
        let (status, _, dc_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/devicecode"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            dc_req.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "dc={dc_body}");
        let dc: DeviceAuthorizationResponse = serde_json::from_str(&dc_body).expect("dc");
        assert!(dc.verification_uri.ends_with("/device"));

        // 2. Poll before approval -> authorization_pending (AADSTS70016).
        let poll_req = format!(
            "grant_type={DEVICE_CODE_GRANT_TYPE}&client_id={spa_id}&device_code={}",
            dc.device_code
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            poll_req.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("pending err");
        assert_eq!(err.error, "authorization_pending");
        assert_eq!(err.error_codes, vec![70_016]);

        // 3. Approve via loopback admin endpoint, then poll -> 200 OK with RS256 access_token!
        let approve_body = serde_json::to_vec(&json!({
            "user_code": dc.user_code,
            "tenant": "contoso-local",
            "user": "alice@contoso.local"
        }))
        .expect("json");
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/device/approve",
            &[("Content-Type", "application/json")],
            &approve_body,
        )
        .await;
        assert_eq!(status, 200);

        let (status, _, tok_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            poll_req.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "tok={tok_body}");
        let tok: TokenResponse = serde_json::from_str(&tok_body).expect("tok");
        assert!(tok.id_token.is_some());
        assert!(tok.refresh_token.is_some());

        // 4. Test expired device code via TestClock (AADSTS70019).
        let (status, _, dc2_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/devicecode"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            dc_req.as_bytes(),
        )
        .await;
        assert_eq!(status, 200);
        let dc2: DeviceAuthorizationResponse = serde_json::from_str(&dc2_body).expect("dc2");
        clock.advance(Duration::from_secs(901));
        let poll2 = format!(
            "grant_type={DEVICE_CODE_GRANT_TYPE}&client_id={spa_id}&device_code={}",
            dc2.device_code
        );
        let (status, _, exp_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            poll2.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let exp_err: OAuthErrorBody = serde_json::from_str(&exp_body).expect("exp");
        assert_eq!(exp_err.error, "expired_token");
        assert_eq!(exp_err.error_codes, vec![70_019]);

        // 5. Logout redirects only to allowed redirect URIs.
        let (status, loc, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{tid}/oauth2/v2.0/logout?post_logout_redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 302);
        assert_eq!(loc, "http://127.0.0.1:3000/callback");

        let (status, _, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/{tid}/oauth2/v2.0/logout?post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F"
            ),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 400);

        srv.stop().await;
    });
}
