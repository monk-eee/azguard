//! The Microsoft Graph directory contract other products use to resolve callers against
//! Azguard's directory (`--graph-shim`), over real sockets: an app token from the
//! client-credentials grant, `GET /v1.0/directoryObjects/{id}`, `checkMemberGroups` and
//! `getMemberGroups`, Graph-shaped errors, and tenant agreement.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::claims::{EntraClaims, mint_rs256_jwt};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::RuntimeArgs;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use clap::Parser;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"

[[tenants]]
id = "8a0c1f43-5d2e-4b7a-9c61-3e8f2d4b6a10"
name = "fabrikam-local"
domain = "fabrikam.local"

[[apps]]
tenant = "contoso-local"
client_id = "5c2b7e1a-0f3d-4a8e-9b6c-2d1e4f7a8b90"
object_id = "66666666-6666-4666-8666-666666666666"
display_name = "vault-consumer"
client_secret = "consumer-secret"

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
groups = ["0f8fad5b-d9cb-469f-a165-70867728950e", "7c9e6679-7425-40de-944b-e07fc1f90ae7"]

[[users]]
tenant = "fabrikam-local"
oid = "55555555-5555-4555-8555-555555555555"
upn = "carol@fabrikam.local"
name = "Carol Remote"
groups = ["7c9e6679-7425-40de-944b-e07fc1f90ae7"]
"#;

const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const CONSUMER_ID: &str = "5c2b7e1a-0f3d-4a8e-9b6c-2d1e4f7a8b90";
const CONSUMER_OBJECT: &str = "66666666-6666-4666-8666-666666666666";
const ALICE: &str = "33333333-3333-4333-8333-333333333333";
const CAROL: &str = "55555555-5555-4555-8555-555555555555";
const ENG: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const OPS: &str = "7c9e6679-7425-40de-944b-e07fc1f90ae7";
const UNKNOWN: &str = "99999999-9999-4999-8999-999999999999";

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-graph-directory-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start() -> RunningServer {
    start_with(true).await
}

async fn start_with(graph_shim: bool) -> RunningServer {
    let cli = DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]);
    let runtime = support::resolve(cli.runtime);
    let test_clock = Arc::new(TestClock::frozen(
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_770_000_000),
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
        graph_shim,
        allow_hosts: Vec::new(),
        admin_access: Default::default(),
        admin_auth: support::admin_auth(),
        allow_remote_admin_mint: false,
        host_admin: None,
        shutdown_on_stdin_eof: false,
    };
    let srv = start_server(&opts, clock, Some(test_clock))
        .await
        .expect("start");
    apply_seed_str(&srv.store, SEED).await.expect("seed");
    srv
}

async fn http_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(bearer) = support::admin_authorization(path, headers) {
        req.push_str(&format!("Authorization: {bearer}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.expect("write head");
    stream.write_all(body).await.expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read");
    let text = String::from_utf8(raw).expect("utf8");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("framing");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("u16");
    (
        status,
        serde_json::from_str(resp_body).unwrap_or(Value::Null),
    )
}

/// The consumer's app token for Graph, from the client-credentials grant in `tenant`.
async fn app_token(addr: SocketAddr, tenant: &str) -> (u16, Value) {
    let form = format!(
        "grant_type=client_credentials&client_id={CONSUMER_ID}&client_secret=consumer-secret\
         &scope=https%3A%2F%2Fgraph.microsoft.com%2F.default"
    );
    http_raw(
        addr,
        "POST",
        &format!("/{tenant}/oauth2/v2.0/token"),
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await
}

async fn graph_token(addr: SocketAddr) -> String {
    let (status, body) = app_token(addr, TID).await;
    assert_eq!(status, 200, "{body}");
    body["access_token"].as_str().expect("token").to_owned()
}

async fn graph(
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: &Value,
) -> (u16, Value) {
    let auth = format!("Bearer {token}");
    let payload = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).expect("json")
    };
    http_raw(
        addr,
        method,
        path,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        &payload,
    )
    .await
}

#[test]
fn directory_objects_resolve_users_service_principals_and_groups() {
    boot_test(async {
        let srv = start().await;
        let token = graph_token(srv.http_addr).await;

        let (status, user) = graph(
            srv.http_addr,
            &token,
            "GET",
            &format!("/v1.0/directoryObjects/{ALICE}"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 200, "{user}");
        assert_eq!(user["@odata.type"], "#microsoft.graph.user");
        assert_eq!(user["id"], ALICE);
        assert!(
            user["@odata.context"]
                .as_str()
                .unwrap()
                .ends_with("/v1.0/$metadata#directoryObjects/$entity")
        );

        let (status, sp) = graph(
            srv.http_addr,
            &token,
            "GET",
            &format!("/v1.0/directoryObjects/{CONSUMER_OBJECT}"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 200, "{sp}");
        assert_eq!(sp["@odata.type"], "#microsoft.graph.servicePrincipal");
        assert_eq!(sp["appId"], CONSUMER_ID);
        assert!(sp.get("client_secret").is_none() && !sp.to_string().contains("consumer-secret"));

        let (status, group) = graph(
            srv.http_addr,
            &token,
            "GET",
            &format!("/v1.0/directoryObjects/{ENG}"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 200, "{group}");
        assert_eq!(group["@odata.type"], "#microsoft.graph.group");

        // A UPN names a user under /users, never a directory object.
        for missing in [UNKNOWN, "alice@contoso.local", CAROL] {
            let (status, error) = graph(
                srv.http_addr,
                &token,
                "GET",
                &format!("/v1.0/directoryObjects/{missing}"),
                &Value::Null,
            )
            .await;
            assert_eq!(status, 404, "{missing}: {error}");
            assert_eq!(error["error"]["code"], "Request_ResourceNotFound");
        }
        srv.stop().await;
    });
}

#[test]
fn member_group_calls_answer_from_the_seeded_directory() {
    boot_test(async {
        let srv = start().await;
        let token = graph_token(srv.http_addr).await;

        let (status, checked) = graph(
            srv.http_addr,
            &token,
            "POST",
            &format!("/v1.0/directoryObjects/{ALICE}/checkMemberGroups"),
            &json!({ "groupIds": [OPS.to_uppercase(), UNKNOWN] }),
        )
        .await;
        assert_eq!(status, 200, "{checked}");
        assert_eq!(checked["value"], json!([OPS.to_uppercase()]));
        assert!(
            checked["@odata.context"]
                .as_str()
                .unwrap()
                .ends_with("$metadata#Collection(Edm.String)")
        );

        for path in [
            format!("/v1.0/users/{ALICE}/getMemberGroups"),
            format!("/v1.0/directoryObjects/{ALICE}/getMemberGroups"),
        ] {
            let (status, groups) = graph(
                srv.http_addr,
                &token,
                "POST",
                &path,
                &json!({ "securityEnabledOnly": true }),
            )
            .await;
            assert_eq!(status, 200, "{path}: {groups}");
            assert_eq!(groups["value"], json!([ENG, OPS]), "{path}");
        }

        let (status, groups) = graph(
            srv.http_addr,
            &token,
            "POST",
            &format!("/v1.0/directoryObjects/{CONSUMER_OBJECT}/getMemberGroups"),
            &json!({ "securityEnabledOnly": false }),
        )
        .await;
        assert_eq!(status, 200, "{groups}");
        assert_eq!(groups["value"], json!([]));

        let (status, error) = graph(
            srv.http_addr,
            &token,
            "POST",
            &format!("/v1.0/directoryObjects/{UNKNOWN}/checkMemberGroups"),
            &json!({ "groupIds": [ENG] }),
        )
        .await;
        assert_eq!(status, 404, "{error}");
        assert_eq!(error["error"]["code"], "Request_ResourceNotFound");
        srv.stop().await;
    });
}

#[test]
fn member_group_calls_reject_malformed_requests() {
    boot_test(async {
        let srv = start().await;
        let token = graph_token(srv.http_addr).await;
        let too_many: Vec<String> = (0..21).map(|n| format!("group-{n}")).collect();
        for (path, body) in [
            (
                format!("/v1.0/directoryObjects/{ALICE}/checkMemberGroups"),
                json!({ "groupIds": too_many }),
            ),
            (
                format!("/v1.0/users/{ALICE}/checkMemberGroups"),
                json!({ "groupIds": too_many }),
            ),
            (
                format!("/v1.0/users/{ALICE}/getMemberGroups"),
                json!({ "groupIds": [ENG] }),
            ),
        ] {
            let (status, error) = graph(srv.http_addr, &token, "POST", &path, &body).await;
            assert_eq!(status, 400, "{path}: {error}");
            assert_eq!(error["error"]["code"], "Request_BadRequest", "{path}");
        }
        srv.stop().await;
    });
}

#[test]
fn graph_calls_require_a_token_tenant_the_directory_holds() {
    boot_test(async {
        let srv = start().await;

        // The consumer is registered only in contoso, and an unknown tenant has no token
        // endpoint at all.
        let (status, error) =
            app_token(srv.http_addr, "8a0c1f43-5d2e-4b7a-9c61-3e8f2d4b6a10").await;
        assert_eq!(status, 400, "{error}");
        let (status, error) = app_token(srv.http_addr, UNKNOWN).await;
        assert_eq!(status, 400, "{error}");

        // A correctly signed Graph token for a tenant the directory doesn't hold.
        let token = graph_token(srv.http_addr).await;
        let payload = token.split('.').nth(1).expect("payload");
        let mut claims: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64"))
                .expect("claims");
        claims["tid"] = json!(UNKNOWN);
        let claims: EntraClaims = serde_json::from_value(claims).expect("claims shape");
        let key = srv
            .store
            .signing_key_until(claims.exp)
            .await
            .expect("store")
            .expect("key");
        let stranger = mint_rs256_jwt(&key, &claims).expect("mint").into_string();
        for (method, path, body) in [
            (
                "GET",
                format!("/v1.0/directoryObjects/{ALICE}"),
                Value::Null,
            ),
            (
                "POST",
                format!("/v1.0/directoryObjects/{ALICE}/checkMemberGroups"),
                json!({ "groupIds": [ENG] }),
            ),
        ] {
            let (status, error) = graph(srv.http_addr, &stranger, method, &path, &body).await;
            assert_eq!(status, 401, "{path}: {error}");
            assert_eq!(error["error"]["code"], "InvalidAuthenticationToken");
        }

        let (status, error) = graph(
            srv.http_addr,
            "not-a-token",
            "GET",
            &format!("/v1.0/directoryObjects/{ALICE}"),
            &Value::Null,
        )
        .await;
        assert_eq!(status, 401, "{error}");
        srv.stop().await;
    });
}

#[test]
fn without_the_graph_shim_the_directory_calls_are_not_served() {
    boot_test(async {
        let srv = start_with(false).await;

        // OAuth still issues the consumer's Graph token; only the Graph routes are off.
        let token = graph_token(srv.http_addr).await;
        for (method, path, body) in [
            (
                "GET",
                format!("/v1.0/directoryObjects/{ALICE}"),
                Value::Null,
            ),
            (
                "POST",
                format!("/v1.0/directoryObjects/{ALICE}/checkMemberGroups"),
                json!({ "groupIds": [ENG] }),
            ),
            (
                "POST",
                format!("/v1.0/directoryObjects/{ALICE}/getMemberGroups"),
                json!({ "securityEnabledOnly": false }),
            ),
            (
                "POST",
                format!("/v1.0/users/{ALICE}/getMemberGroups"),
                json!({ "securityEnabledOnly": false }),
            ),
        ] {
            let (status, reply) = graph(srv.http_addr, &token, method, &path, &body).await;
            assert_eq!(status, 404, "{path}: {reply}");
            assert!(reply.get("value").is_none(), "{path}: {reply}");
        }

        let (status, jwks) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200, "{jwks}");
        assert!(jwks["keys"].as_array().is_some_and(|keys| !keys.is_empty()));
        srv.stop().await;
    });
}
