//! Real-socket integration tests for Azguard `v0.3.0` enterprise flows:
//! On-Behalf-Of (`jwt-bearer`), group overage (`_claim_names`/`_claim_sources`),
//! opt-in `--graph-shim` (`/v1.0/me`, `/v1.0/users/{id}/memberOf`), and CAE instant revocation.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::claims::verify_rs256_jwt;
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{DEVICE_CODE_GRANT_TYPE, OAuthErrorBody, OBO_GRANT_TYPE, TokenResponse};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::RuntimeArgs;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use clap::Parser;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const ENTERPRISE_SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"
refresh_token_ttl = "PT2H"
group_overage_threshold = 2

[[apps]]
tenant = "contoso-local"
client_id = "55555555-5555-4555-8555-555555555555"
object_id = "66666666-6666-4666-8666-666666666666"
display_name = "frontend-spa"
redirect_uris = ["http://127.0.0.1:3000/callback"]

[[apps]]
tenant = "contoso-local"
client_id = "4b747966-149a-46f6-9002-10d31530f106"
object_id = "11111111-1111-4111-8111-111111111111"
display_name = "middle-tier-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
client_secret = "middle-tier-secret"
scopes = ["access_as_user"]

[[apps]]
tenant = "contoso-local"
client_id = "99999999-9999-4999-8999-999999999999"
object_id = "88888888-8888-4888-8888-888888888888"
display_name = "downstream-api"
identifier_uris = ["api://99999999-9999-4999-8999-999999999999"]
app_roles = ["Downstream.Read"]
scopes = ["data.read"]

[[apps]]
tenant = "contoso-local"
client_id = "00000003-0000-0000-c000-000000000000"
display_name = "Microsoft Graph"
identifier_uris = ["https://graph.microsoft.com"]

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
email = "alice@contoso.local"
groups = [
  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2",
  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa3",
  "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa4"
]

[[assignments]]
tenant = "contoso-local"
resource = "downstream-api"
principal = "alice@contoso.local"
roles = ["Downstream.Read"]
scopes = ["data.read"]
"#;

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-enterprise-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start_enterprise_server(frozen_secs: u64) -> (RunningServer, Arc<TestClock>) {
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
        graph_shim: true,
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
    apply_seed_str(&srv.store, ENTERPRISE_SEED)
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
    (status, head.to_owned(), resp_body.to_owned())
}

const MIDDLE_TIER_SCOPE: &str = "api://4b747966-149a-46f6-9002-10d31530f106/access_as_user";
const GRAPH_SCOPE: &str = "https://graph.microsoft.com/User.Read";

/// Signs Alice in silently and returns the authorization code.
async fn authorize_code(http_addr: SocketAddr, api_scope: &str) -> String {
    let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    let spa_id = "55555555-5555-4555-8555-555555555555";
    let auth_path = format!(
        "/{tid}/oauth2/v2.0/authorize?client_id={spa_id}&response_type=code&redirect_uri=http%3A%2F%2F127.0.0.1%3A3000%2Fcallback&scope=openid+offline_access+{api_scope}&prompt=none&login_hint=alice%40contoso.local"
    );
    let (status, head, _) = http_raw(http_addr, "GET", &auth_path, &[], b"").await;
    assert_eq!(status, 302);
    let loc = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("location")
                .then(|| v.trim().to_owned())
        })
        .expect("location");
    loc.split("code=")
        .nth(1)
        .expect("code")
        .split('&')
        .next()
        .expect("val")
        .to_owned()
}

async fn acquire_user_token(http_addr: SocketAddr, api_scope: &str) -> TokenResponse {
    let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
    let spa_id = "55555555-5555-4555-8555-555555555555";
    let code = authorize_code(http_addr, api_scope).await;
    let form = format!(
        "grant_type=authorization_code&client_id={spa_id}&code={code}&redirect_uri=http://127.0.0.1:3000/callback"
    );
    let (status, _, body) = http_raw(
        http_addr,
        "POST",
        &format!("/{tid}/oauth2/v2.0/token"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await;
    assert_eq!(status, 200, "body={body}");
    serde_json::from_str(&body).expect("tok")
}

#[test]
fn obo_chain_and_negative_cases() {
    boot_test(async {
        let (srv, clock) = start_enterprise_server(1_765_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let mid_id = "4b747966-149a-46f6-9002-10d31530f106";
        let down_id = "99999999-9999-4999-8999-999999999999";

        let user_tok = acquire_user_token(srv.http_addr, MIDDLE_TIER_SCOPE).await;

        // 1. Valid OBO exchange: Middle-Tier exchanges Alice's token for Downstream API token.
        let obo_form = format!(
            "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id={mid_id}&client_secret=middle-tier-secret&assertion={}&scope={down_id}/data.read",
            user_tok.access_token
        );
        let (status, _, obo_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            obo_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "obo={obo_body}");
        let down_tok: TokenResponse = serde_json::from_str(&obo_body).expect("down tok");

        // Verify downstream RS256 token against JWKS.
        let (_, _, jwks_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{tid}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        let refs: Vec<_> = jwks.keys.iter().collect();
        let (_, claims) = verify_rs256_jwt(&down_tok.access_token, &refs).expect("verify obo");
        assert_eq!(claims.aud, down_id);
        assert_eq!(claims.oid, "33333333-3333-4333-8333-333333333333");
        assert_eq!(claims.upn.as_deref(), Some("alice@contoso.local"));
        assert_eq!(claims.azp.as_deref(), Some(mid_id));
        assert_eq!(claims.roles, vec!["Downstream.Read".to_owned()]);
        assert_eq!(claims.scp.as_deref(), Some("data.read"));
        assert_eq!(claims.xms_cc, vec!["CP1".to_owned()]);

        // 2. Bad middle-tier client_secret -> 401 AADSTS7000215.
        let bad_secret = format!(
            "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id={mid_id}&client_secret=wrong&assertion={}&scope={down_id}/data.read",
            user_tok.access_token
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            bad_secret.as_bytes(),
        )
        .await;
        assert_eq!(status, 401);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error_codes, vec![7_000_215]);

        // 3. Wrong assertion audience (using downstream token to call middle-tier OBO) -> AADSTS50013.
        let wrong_aud = format!(
            "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id={mid_id}&client_secret=middle-tier-secret&assertion={}&scope={down_id}/data.read",
            down_tok.access_token
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            wrong_aud.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error_codes, vec![50_013]);

        // 4. Expired assertion via TestClock -> AADSTS50013.
        clock.advance(Duration::from_secs(3601));
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            obo_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error_codes, vec![50_013]);

        srv.stop().await;
    });
}

#[test]
fn group_overage_graph_shim_and_cae_revocation() {
    boot_test(async {
        let (srv, clock) = start_enterprise_server(1_765_000_000).await;
        let tid = "72f988bf-86f1-41af-91ab-2d7cd011db47";
        let mid_id = "4b747966-149a-46f6-9002-10d31530f106";
        let down_id = "99999999-9999-4999-8999-999999999999";

        let user_tok = acquire_user_token(srv.http_addr, MIDDLE_TIER_SCOPE).await;
        let (_, _, jwks_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{tid}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        let refs: Vec<_> = jwks.keys.iter().collect();

        // 1. Alice has 4 groups > tenant threshold (2) => JWT emits _claim_names + _claim_sources.
        let (_, claims) = verify_rs256_jwt(&user_tok.access_token, &refs).expect("verify");
        assert!(claims.groups.is_empty());
        assert_eq!(
            claims.claim_names.get("groups").map(String::as_str),
            Some("src1")
        );
        let endpoint = claims
            .claim_sources
            .get("src1")
            .and_then(|v| v.get("endpoint"))
            .and_then(serde_json::Value::as_str)
            .expect("overage endpoint");
        assert!(endpoint.ends_with("/v1.0/users/33333333-3333-4333-8333-333333333333/memberOf"));

        // 2. Resolve profile & groups via opt-in `--graph-shim`.
        let graph_tok = acquire_user_token(srv.http_addr, GRAPH_SCOPE).await;
        let auth_header = format!("Bearer {}", graph_tok.access_token);
        let (status, _, me_body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/me",
            &[("Authorization", &auth_header)],
            b"",
        )
        .await;
        assert_eq!(status, 200, "me={me_body}");
        let me: serde_json::Value = serde_json::from_str(&me_body).expect("me json");
        assert_eq!(me["userPrincipalName"], "alice@contoso.local");

        let (status, _, groups_body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users/33333333-3333-4333-8333-333333333333/memberOf",
            &[("Authorization", &auth_header)],
            b"",
        )
        .await;
        assert_eq!(status, 200, "groups={groups_body}");
        let groups_json: serde_json::Value = serde_json::from_str(&groups_body).expect("json");
        assert_eq!(groups_json["value"].as_array().expect("arr").len(), 4);

        // 3. Advance clock 5s and revoke Alice via POST /admin/tokens/revoke (CAE).
        clock.advance(Duration::from_secs(5));
        let revoke_body = serde_json::to_vec(&json!({
            "tenant": "contoso-local",
            "subject_kind": "oid",
            "subject_id": "33333333-3333-4333-8333-333333333333",
            "reason": "compromised session"
        }))
        .expect("json");
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/revoke",
            &[("Content-Type", "application/json")],
            &revoke_body,
        )
        .await;
        assert_eq!(status, 201);

        // Graph /v1.0/me now returns 401 with CAE insufficient_claims WWW-Authenticate challenge!
        let (status, head, _) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/me",
            &[("Authorization", &auth_header)],
            b"",
        )
        .await;
        assert_eq!(status, 401);
        assert!(head.contains("insufficient_claims"), "head={head}");

        // OBO exchange using the revoked token fails with AADSTS50076.
        let obo_form = format!(
            "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id={mid_id}&client_secret=middle-tier-secret&assertion={}&scope={down_id}/data.read",
            user_tok.access_token
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{tid}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            obo_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 400);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error_codes, vec![50_076]);

        // Fresh token issued AFTER revocation timestamp succeeds on /v1.0/me!
        clock.advance(Duration::from_secs(1));
        let fresh_tok = acquire_user_token(srv.http_addr, GRAPH_SCOPE).await;
        let fresh_header = format!("Bearer {}", fresh_tok.access_token);
        let (status, _, _) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/me",
            &[("Authorization", &fresh_header)],
            b"",
        )
        .await;
        assert_eq!(status, 200);

        srv.stop().await;
    });
}

async fn post_token(addr: SocketAddr, form: &str) -> (u16, String) {
    let (status, _, body) = http_raw(
        addr,
        "POST",
        "/72f988bf-86f1-41af-91ab-2d7cd011db47/oauth2/v2.0/token",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await;
    (status, body)
}

async fn get_with_token(addr: SocketAddr, path: &str, token: &str) -> (u16, String) {
    let auth = format!("Bearer {token}");
    let (status, head, _) = http_raw(addr, "GET", path, &[("Authorization", &auth)], b"").await;
    (status, head)
}

fn obo_form(assertion: &str) -> String {
    format!(
        "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id=4b747966-149a-46f6-9002-10d31530f106&client_secret=middle-tier-secret&assertion={assertion}&scope=99999999-9999-4999-8999-999999999999/data.read"
    )
}

#[test]
fn a_revocation_stops_tokens_and_codes_from_the_same_second_but_not_new_ones() {
    boot_test(async {
        // The clock never moves, so everything below happens in the same second.
        let (srv, _clock) = start_enterprise_server(1_765_000_000).await;
        let addr = srv.http_addr;
        let spa_id = "55555555-5555-4555-8555-555555555555";
        let alice = "33333333-3333-4333-8333-333333333333";

        let graph = acquire_user_token(addr, GRAPH_SCOPE).await.access_token;
        let middle_tier = acquire_user_token(addr, MIDDLE_TIER_SCOPE)
            .await
            .access_token;
        let code = authorize_code(addr, GRAPH_SCOPE).await;
        let device = srv
            .store
            .create_device_code("72f988bf-86f1-41af-91ab-2d7cd011db47", spa_id, GRAPH_SCOPE)
            .await
            .expect("device code");
        assert!(
            srv.store
                .resolve_device_code(&device.user_code, Some(alice))
                .await
                .expect("approve")
        );
        assert_eq!(get_with_token(addr, "/v1.0/me", &graph).await.0, 200);

        let revoke_body = serde_json::to_vec(&json!({
            "tenant": "contoso-local",
            "subject_kind": "oid",
            "subject_id": alice,
        }))
        .expect("json");
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/revoke",
            &[("Content-Type", "application/json")],
            &revoke_body,
        )
        .await;
        assert_eq!(status, 201);

        let (status, head) = get_with_token(addr, "/v1.0/me", &graph).await;
        assert_eq!(status, 401);
        assert!(head.contains("insufficient_claims"), "head={head}");
        assert_eq!(get_with_token(addr, "/oidc/userinfo", &graph).await.0, 401);
        let (status, body) = post_token(addr, &obo_form(&middle_tier)).await;
        assert_eq!(status, 400, "obo={body}");
        let err: OAuthErrorBody = serde_json::from_str(&body).expect("err");
        assert_eq!(err.error_codes, vec![50_076]);

        let verify_body = serde_json::to_vec(&json!({ "token": graph })).expect("json");
        let (status, _, verified) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &verify_body,
        )
        .await;
        assert_eq!(status, 200);
        let verified: serde_json::Value = serde_json::from_str(&verified).expect("verify json");
        assert_eq!(verified["revoked"], true, "verify={verified}");

        let redeem = format!(
            "grant_type=authorization_code&client_id={spa_id}&code={code}&redirect_uri=http://127.0.0.1:3000/callback"
        );
        let poll = format!(
            "grant_type={DEVICE_CODE_GRANT_TYPE}&client_id={spa_id}&device_code={}",
            device.device_code
        );
        for form in [redeem, poll] {
            let (status, body) = post_token(addr, &form).await;
            assert_eq!(status, 400, "body={body}");
            let err: OAuthErrorBody = serde_json::from_str(&body).expect("err");
            assert_eq!(err.error, "interaction_required", "body={body}");
        }

        // Signing in again in the same second works.
        let fresh = acquire_user_token(addr, GRAPH_SCOPE).await.access_token;
        assert_eq!(get_with_token(addr, "/v1.0/me", &fresh).await.0, 200);
        assert_eq!(get_with_token(addr, "/oidc/userinfo", &fresh).await.0, 200);
        let fresh_middle_tier = acquire_user_token(addr, MIDDLE_TIER_SCOPE)
            .await
            .access_token;
        let (status, body) = post_token(addr, &obo_form(&fresh_middle_tier)).await;
        assert_eq!(status, 200, "obo={body}");

        srv.stop().await;
    });
}
