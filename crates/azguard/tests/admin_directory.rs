//! Real-socket integration tests for Admin Directory CRUD, signing key lifecycle,
//! `/admin/tokens/verify`, `/admin/device/pending`, and mint/revoke aliases.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::oauth::DeviceAuthorizationResponse;
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{AdminAccess, RuntimeArgs};
use clap::Parser;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const DIR_SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"

[[apps]]
tenant = "contoso-local"
client_id = "4b747966-149a-46f6-9002-10d31530f106"
object_id = "11111111-1111-4111-8111-111111111111"
display_name = "orders-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
client_secret = "super-secret-must-never-leak"
app_roles = ["Orders.Read", "Orders.Write"]

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
email = "alice@contoso.local"
groups = ["grp-eng", "grp-ops"]
"#;

const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const ORDERS_API: &str = "4b747966-149a-46f6-9002-10d31530f106";
const ALICE_OID: &str = "33333333-3333-4333-8333-333333333333";

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-admin-dir-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start_dir_server(frozen_secs: u64) -> (RunningServer, Arc<TestClock>) {
    start_dir_server_on(&[], false, frozen_secs).await
}

/// `--bind 0.0.0.0 --admin-bind same`: the admin API is as reachable as sign-in.
const SHARED_ADMIN: &[&str] = &["--bind", "0.0.0.0", "--admin-bind", "same"];

fn dir_server_options(bind: &[&str], allow_remote_admin_mint: bool) -> ServerOptions {
    let args = [&["azguard", "--in-memory", "--admin-port", "0"][..], bind].concat();
    let runtime = support::resolve(DummyCli::parse_from(args).runtime);
    ServerOptions {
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
        admin_access: AdminAccess::new().allow_hosts(["azguard".parse().expect("host")]),
        admin_auth: support::admin_auth(),
        allow_remote_admin_mint,
        host_admin: None,
        shutdown_on_stdin_eof: false,
    }
}

async fn start_dir_server_on(
    bind: &[&str],
    allow_remote_admin_mint: bool,
    frozen_secs: u64,
) -> (RunningServer, Arc<TestClock>) {
    let test_clock = Arc::new(TestClock::frozen(
        SystemTime::UNIX_EPOCH + Duration::from_secs(frozen_secs),
    ));
    let clock: Arc<dyn Clock> = test_clock.clone();
    let opts = dir_server_options(bind, allow_remote_admin_mint);
    let srv = start_server(&opts, clock, Some(test_clock.clone()))
        .await
        .expect("start");
    apply_seed_str(&srv.store, DIR_SEED).await.expect("seed");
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
    // One write: the shared admin check answers before it reads a body that comes later.
    let message = [req.as_bytes(), body].concat();
    stream.write_all(&message).await.expect("write request");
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

async fn mint_token(admin_addr: SocketAddr, payload: Value) -> String {
    let body = serde_json::to_vec(&payload).expect("json");
    let (status, _, resp) = http_raw(
        admin_addr,
        "POST",
        "/admin/tokens/mint",
        &[("Content-Type", "application/json")],
        &body,
    )
    .await;
    assert_eq!(status, 200, "mint failed: {resp}");
    let parsed: Value = serde_json::from_str(&resp).expect("mint json");
    parsed["access_token"].as_str().expect("token").to_owned()
}

#[test]
fn admin_directory_crud_key_lifecycle_verify_and_aliases() {
    boot_test(async {
        let (srv, clock) = start_dir_server(1_770_000_000).await;

        // 1. /admin/directory and /admin/personas omit client_secret & expose has_client_secret.
        for path in ["/admin/directory", "/admin/personas"] {
            let (status, _, body) = http_raw(srv.admin_addr, "GET", path, &[], b"").await;
            assert_eq!(status, 200, "{path} -> {body}");
            assert!(
                !body.contains("super-secret-must-never-leak"),
                "client_secret leaked on {path}"
            );
            let dir: Value = serde_json::from_str(&body).expect("dir");
            let orders = dir["apps"]
                .as_array()
                .expect("apps")
                .iter()
                .find(|a| a["client_id"] == ORDERS_API)
                .expect("orders");
            assert_eq!(orders["has_client_secret"], true);
            assert!(orders.get("client_secret").is_none());
        }

        // 2. Directory CRUD: tenant, app, user, assignment create/list/delete.
        let new_tenant_body = serde_json::to_vec(&json!({
            "name": "fabrikam-local",
            "domain": "fabrikam.local"
        }))
        .expect("json");
        let (status, _, body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tenants",
            &[("Content-Type", "application/json")],
            &new_tenant_body,
        )
        .await;
        assert_eq!(status, 201, "create tenant: {body}");
        let created_tenant: Value = serde_json::from_str(&body).expect("tenant");
        let fab_tid = created_tenant["tenant_id"]
            .as_str()
            .expect("tid")
            .to_owned();

        let new_app_body = serde_json::to_vec(&json!({
            "tenant": fab_tid,
            "display_name": "billing-api",
            "client_secret": "billing-secret-never-exposed",
            "app_roles": ["Billing.Admin"]
        }))
        .expect("json");
        let (status, _, body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/apps",
            &[("Content-Type", "application/json")],
            &new_app_body,
        )
        .await;
        assert_eq!(status, 201, "create app: {body}");
        assert!(!body.contains("billing-secret-never-exposed"));
        let created_app: Value = serde_json::from_str(&body).expect("app");
        let billing_cid = created_app["client_id"].as_str().expect("cid").to_owned();
        assert_eq!(created_app["has_client_secret"], true);

        let new_user_body = serde_json::to_vec(&json!({
            "tenant": fab_tid,
            "upn": "carol@fabrikam.local",
            "name": "Carol Admin",
            "groups": ["grp-billing"]
        }))
        .expect("json");
        let (status, _, body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/users",
            &[("Content-Type", "application/json")],
            &new_user_body,
        )
        .await;
        assert_eq!(status, 201, "create user: {body}");
        let created_user: Value = serde_json::from_str(&body).expect("user");
        let carol_oid = created_user["oid"].as_str().expect("oid").to_owned();

        let new_assign_body = serde_json::to_vec(&json!({
            "tenant": fab_tid,
            "resource": billing_cid,
            "principal": carol_oid,
            "roles": ["Billing.Admin"]
        }))
        .expect("json");
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/assignments",
            &[("Content-Type", "application/json")],
            &new_assign_body,
        )
        .await;
        assert_eq!(status, 201);

        let (status, _, _) = http_raw(
            srv.admin_addr,
            "DELETE",
            &format!(
                "/admin/assignments?tenant={fab_tid}&resource={billing_cid}&principal={carol_oid}"
            ),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);

        let (status, _, _) = http_raw(
            srv.admin_addr,
            "DELETE",
            &format!("/admin/users/{carol_oid}?tenant={fab_tid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);

        let (status, _, _) = http_raw(
            srv.admin_addr,
            "DELETE",
            &format!("/admin/apps/{billing_cid}?tenant={fab_tid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);

        // 3. Pending device codes endpoint never leaks device_code or device_code_hash.
        let dc_form = format!("client_id={ORDERS_API}&scope=openid");
        let (status, _, dc_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{TID}/oauth2/v2.0/devicecode"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            dc_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "dc={dc_body}");
        let dc: DeviceAuthorizationResponse = serde_json::from_str(&dc_body).expect("dc");

        let (status, _, pending_body) =
            http_raw(srv.admin_addr, "GET", "/admin/device/pending", &[], b"").await;
        assert_eq!(status, 200);
        assert!(!pending_body.contains(&dc.device_code));
        assert!(!pending_body.contains("device_code_hash"));
        let pending: Value = serde_json::from_str(&pending_body).expect("pending");
        let list = pending["pending_device_codes"].as_array().expect("arr");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["user_code"], dc.user_code);

        // 4. Key lifecycle: GET /admin/keys, 409 on active key, rotate, 200 on retired key.
        let (status, _, keys_body) = http_raw(srv.admin_addr, "GET", "/admin/keys", &[], b"").await;
        assert_eq!(status, 200);
        let keys: Value = serde_json::from_str(&keys_body).expect("keys");
        let orig_kid = keys["keys"][0]["kid"].as_str().expect("kid").to_owned();
        assert_eq!(keys["keys"][0]["state"], "active");

        let (status, _, _) = http_raw(
            srv.admin_addr,
            "DELETE",
            &format!("/admin/keys/{orig_kid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 409);

        let (status, _, _) = http_raw(
            srv.admin_addr,
            "DELETE",
            "/admin/keys/no-such-kid",
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 404);

        // Mint token T1 using aud/tid/sub aliases before rotation.
        let t1 = mint_token(
            srv.admin_addr,
            json!({ "aud": ORDERS_API, "tid": TID, "sub": ALICE_OID }),
        )
        .await;

        // Verify T1 is valid before rotation/retirement.
        let (status, _, v_body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": t1 })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let v: Value = serde_json::from_str(&v_body).expect("v");
        assert_eq!(v["valid"], true);
        assert_eq!(v["signature_valid"], true);
        assert_eq!(v["clock_valid"], true);
        assert_eq!(v["revoked"], false);
        assert_eq!(v["kid"], orig_kid);

        // Malformed and tampered tokens return 200 with valid: false (never 500!).
        let (status, _, bad_body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": "not-a-jwt" })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let bad: Value = serde_json::from_str(&bad_body).expect("bad");
        assert_eq!(bad["valid"], false);

        let mut tampered = t1.clone();
        tampered.pop();
        tampered.push(if t1.ends_with('A') { 'B' } else { 'A' });
        let (status, _, tamp_body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": tampered })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let tamp: Value = serde_json::from_str(&tamp_body).expect("tamp");
        assert_eq!(tamp["valid"], false);
        assert_eq!(tamp["signature_valid"], false);

        // Rotate key -> delete retired key -> T1 is now rejected!
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/keys/rotate",
            &[("Content-Type", "application/json")],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let (status, _, del_body) = http_raw(
            srv.admin_addr,
            "DELETE",
            &format!("/admin/keys/{orig_kid}"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200, "delete retired: {del_body}");

        let (status, _, after_retire) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": t1 })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let ar: Value = serde_json::from_str(&after_retire).expect("ar");
        assert_eq!(ar["valid"], false);
        assert_eq!(ar["signature_valid"], false);

        // 5. Verify CAE revocation + TestClock expiry through /admin/tokens/verify.
        let t2 = mint_token(
            srv.admin_addr,
            json!({ "aud": ORDERS_API, "tid": TID, "sub": ALICE_OID }),
        )
        .await;
        clock.advance(Duration::from_secs(10));
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/revoke",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "sub": ALICE_OID })).expect("json"),
        )
        .await;
        assert_eq!(status, 201);

        let (status, _, rev_body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": t2 })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let rv: Value = serde_json::from_str(&rev_body).expect("rv");
        assert_eq!(rv["valid"], false);
        assert_eq!(rv["signature_valid"], true);
        assert_eq!(rv["clock_valid"], true);
        assert_eq!(rv["revoked"], true);

        clock.advance(Duration::from_secs(4000));
        let (status, _, exp_body) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/verify",
            &[("Content-Type", "application/json")],
            &serde_json::to_vec(&json!({ "token": t2 })).expect("json"),
        )
        .await;
        assert_eq!(status, 200);
        let ev: Value = serde_json::from_str(&exp_body).expect("ev");
        assert_eq!(ev["valid"], false);
        assert_eq!(ev["clock_valid"], false);

        srv.stop().await;
    });
}

/// Every request that changes state behind the admin listener.
const WRITES: &[(&str, &str, &str)] = &[
    ("POST", "/admin/keys/rotate", "{}"),
    ("DELETE", "/admin/keys/no-such-kid", ""),
    (
        "POST",
        "/admin/tokens/mint",
        r#"{"audience":"api://orders"}"#,
    ),
    (
        "POST",
        "/admin/tokens/revoke",
        r#"{"oid":"33333333-3333-4333-8333-333333333333"}"#,
    ),
    (
        "POST",
        "/admin/device/approve",
        r#"{"user_code":"AAAA-BBBB","user":"alice@contoso.local"}"#,
    ),
    ("POST", "/admin/device/deny", r#"{"user_code":"AAAA-BBBB"}"#),
    (
        "POST",
        "/admin/tenants",
        r#"{"name":"fabrikam-local","domain":"fabrikam.local"}"#,
    ),
    ("POST", "/admin/apps", r#"{"display_name":"added"}"#),
    (
        "POST",
        "/admin/users",
        r#"{"upn":"bob@contoso.local","display_name":"Bob"}"#,
    ),
    ("POST", "/admin/assignments", "{}"),
    (
        "DELETE",
        "/admin/apps/4b747966-149a-46f6-9002-10d31530f106",
        "",
    ),
    (
        "DELETE",
        "/admin/users/33333333-3333-4333-8333-333333333333",
        "",
    ),
    ("DELETE", "/admin/assignments", ""),
    ("POST", "/clock/set?to=2030-01-01T00:00:00Z", ""),
    ("POST", "/clock/advance?by=PT1H", ""),
    ("POST", "/clock/freeze", ""),
    ("POST", "/clock/resume", ""),
];

/// What the admin API reports about its own state.
async fn admin_state(admin: SocketAddr, clock: &TestClock) -> Vec<String> {
    let mut state = vec![format!("{} {}", clock.now_millis(), clock.is_frozen())];
    for path in [
        "/admin/keys",
        "/admin/directory",
        "/admin/tokens/revocations",
    ] {
        let (status, _, body) = http_raw(admin, "GET", path, &[], b"").await;
        assert_eq!(status, 200, "{path}");
        state.push(body);
    }
    state
}

#[test]
fn every_admin_write_needs_the_opt_in_on_a_non_loopback_admin_address() {
    boot_test(async {
        let (srv, clock) = start_dir_server_on(SHARED_ADMIN, false, 1_770_000_000).await;
        let admin = SocketAddr::from(([127, 0, 0, 1], srv.admin_addr.port()));
        let before = admin_state(admin, &clock).await;
        for (method, path, body) in WRITES {
            let json = [("Content-Type", "application/json")];
            let (status, _, reply) = http_raw(admin, method, path, &json, body.as_bytes()).await;
            assert_eq!(status, 403, "{method} {path}: {reply}");
            assert!(reply.contains("--allow-remote-admin-mint"), "{reply}");
        }
        assert_eq!(admin_state(admin, &clock).await, before);
        srv.stop().await;

        let (srv, _) = start_dir_server_on(SHARED_ADMIN, true, 1_770_000_000).await;
        let admin = SocketAddr::from(([127, 0, 0, 1], srv.admin_addr.port()));
        let json = [("Content-Type", "application/json")];
        let (status, _, _) = http_raw(admin, "POST", "/admin/keys/rotate", &json, b"").await;
        assert_eq!(status, 200);
        srv.stop().await;

        // By default the admin API stays on loopback, where changes need no opt-in.
        for bind in [
            &["--bind", "0.0.0.0"][..],
            &["--bind", "0.0.0.0", "--admin-bind", "loopback"],
        ] {
            let (srv, _) = start_dir_server_on(bind, false, 1_770_000_000).await;
            let (status, _, _) =
                http_raw(srv.admin_addr, "POST", "/admin/keys/rotate", &json, b"").await;
            assert_eq!(status, 200, "{bind:?}");
            srv.stop().await;
        }
    });
}

#[test]
fn admin_posts_must_say_they_send_json() {
    boot_test(async {
        let (srv, clock) = start_dir_server(1_770_000_000).await;
        let before = admin_state(srv.admin_addr, &clock).await;
        let refused: [&[(&str, &str)]; 4] = [
            &[],
            &[("Content-Type", "text/plain")],
            &[("Content-Type", "application/x-www-form-urlencoded")],
            &[("Content-Type", "text/plain; a=application/json")],
        ];
        for (_, path, body) in WRITES.iter().filter(|(method, ..)| *method == "POST") {
            for headers in refused {
                let (status, _, reply) =
                    http_raw(srv.admin_addr, "POST", path, headers, body.as_bytes()).await;
                assert_eq!(status, 415, "{path} {headers:?}: {reply}");
            }
        }
        assert_eq!(admin_state(srv.admin_addr, &clock).await, before);

        let json = [("Content-Type", "Application/JSON; charset=utf-8")];
        let (status, _, _) =
            http_raw(srv.admin_addr, "POST", "/admin/keys/rotate", &json, b"").await;
        assert_eq!(status, 200);
        srv.stop().await;
    });
}

/// Sends only the head of a POST that announces four body bytes.
async fn send_head(addr: SocketAddr, path: &str, headers: &str) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let head = format!("POST {path} HTTP/1.1\r\n{headers}Content-Length: 4\r\n\r\n");
    stream.write_all(head.as_bytes()).await.expect("write head");
    stream
}

/// POSTs refused by the sign-in listener's two checks and by the admin JSON check.
fn refused_posts(srv: &RunningServer) -> [(SocketAddr, String, String, &'static str); 3] {
    let (http, admin) = (srv.http_addr, srv.admin_addr);
    [
        (
            http,
            format!("/{TID}/oauth2/v2.0/token"),
            "Host: other.example\r\n".to_owned(),
            "--allow-host",
        ),
        (
            http,
            "/device".to_owned(),
            format!("Host: {http}\r\nOrigin: https://other.example\r\n"),
            "from its own page",
        ),
        (
            admin,
            "/admin/keys/rotate".to_owned(),
            format!(
                "Host: {admin}\r\nAuthorization: Bearer {}\r\n",
                support::ADMIN_TOKEN
            ),
            "Content-Type: application/json",
        ),
    ]
}

#[test]
fn a_refused_post_reads_its_body_so_the_error_arrives() {
    boot_test(async {
        let (srv, _) = start_dir_server(1_770_000_000).await;
        for (addr, path, headers, reason) in refused_posts(&srv) {
            let mut stream = send_head(addr, &path, &headers).await;
            // Long enough for a server that answers early to close the connection.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let rest =
                format!("a=b&GET /missing HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
            stream.write_all(rest.as_bytes()).await.expect("write rest");
            let mut replies = String::new();
            stream.read_to_string(&mut replies).await.expect("read");
            assert!(replies.contains(reason), "{path}: {replies}");
            assert_eq!(replies.matches("HTTP/1.1 ").count(), 2, "{path}: {replies}");
        }
        srv.stop().await;
    });
}

#[test]
fn a_refused_post_that_never_sends_its_body_is_answered_and_closed() {
    boot_test(async {
        let (srv, _) = start_dir_server(1_770_000_000).await;
        let mut waiting = Vec::new();
        for (addr, path, headers, reason) in refused_posts(&srv) {
            waiting.push((send_head(addr, &path, &headers).await, reason));
        }
        for (mut stream, reason) in waiting {
            let mut reply = String::new();
            tokio::time::timeout(Duration::from_secs(20), stream.read_to_string(&mut reply))
                .await
                .expect("answered without the body")
                .expect("read");
            assert!(reply.contains(reason), "{reply}");
        }
        srv.stop().await;
    });
}

#[test]
fn other_websites_can_neither_read_nor_change_admin_state() {
    boot_test(async {
        let (srv, clock) = start_dir_server(1_770_000_000).await;
        let admin = srv.admin_addr;
        let own = admin.to_string();
        let foreign = format!("other.example:{}", admin.port());
        let foreign_origin = format!("http://{foreign}");
        let before = admin_state(admin, &clock).await;
        for content_type in ["application/json", "text/plain"] {
            for sender in [
                [("Host", own.as_str()), ("Origin", "https://other.example")],
                [
                    ("Host", foreign.as_str()),
                    ("Origin", foreign_origin.as_str()),
                ],
            ] {
                let headers = [sender[0], sender[1], ("Content-Type", content_type)];
                for (method, path, body) in WRITES {
                    let (status, _, reply) =
                        http_raw(admin, method, path, &headers, body.as_bytes()).await;
                    assert_eq!(status, 403, "{method} {path} {headers:?}");
                    let reply: Value = serde_json::from_str(&reply).expect("json refusal");
                    assert_eq!(reply["error"], "forbidden");
                    assert!(reply.get("access_token").is_none());
                }
            }
        }
        assert_eq!(admin_state(admin, &clock).await, before);

        for path in [
            "/status",
            "/admin/directory",
            "/admin/apps",
            "/admin/keys",
            "/admin/tokens/revocations",
            "/admin/device/pending",
            "/missing",
        ] {
            let headers = [("Host", foreign.as_str())];
            assert_eq!(
                http_raw(admin, "GET", path, &headers, b"").await.0,
                403,
                "{path}"
            );
        }

        // A name the user added works on any published port.
        let named = [
            ("Host", "azguard:10051"),
            ("Content-Type", "application/json"),
        ];
        let mint = br#"{"audience":"api://orders"}"#;
        assert_eq!(
            http_raw(admin, "POST", "/admin/tokens/mint", &named, mint)
                .await
                .0,
            200
        );
        srv.stop().await;
    });
}

#[test]
fn containers_mint_by_service_name_only_with_the_opt_in() {
    boot_test(async {
        let peer = [
            ("Host", "identity:10051"),
            ("Content-Type", "application/json"),
        ];
        let mint = br#"{"audience":"api://orders"}"#;
        for (bind, opt_in, expected) in [
            (SHARED_ADMIN, true, 200),
            (SHARED_ADMIN, false, 403),
            (&["--bind", "127.0.0.1"][..], true, 403),
        ] {
            let (srv, _) = start_dir_server_on(bind, opt_in, 1_770_000_000).await;
            let admin = SocketAddr::from(([127, 0, 0, 1], srv.admin_addr.port()));
            let (status, _, _) = http_raw(admin, "POST", "/admin/tokens/mint", &peer, mint).await;
            assert_eq!(status, expected, "{bind:?} {opt_in}");
            srv.stop().await;
        }
    });
}

#[test]
fn device_codes_are_answered_only_from_the_own_page() {
    boot_test(async {
        let (srv, _) = start_dir_server(1_770_000_000).await;
        let form = ("Content-Type", "application/x-www-form-urlencoded");
        let start = format!("client_id={ORDERS_API}&scope=openid");
        let path = format!("/{TID}/oauth2/v2.0/devicecode");
        let (status, _, body) =
            http_raw(srv.http_addr, "POST", &path, &[form], start.as_bytes()).await;
        assert_eq!(status, 200, "{body}");
        let code: DeviceAuthorizationResponse = serde_json::from_str(&body).expect("code");
        let answer = format!("user_code={}&user_oid={ALICE_OID}", code.user_code);

        let own = format!("http://{}", srv.http_addr);
        let pending = |admin| http_raw(admin, "GET", "/admin/device/pending", &[], b"");
        let (_, _, before) = pending(srv.admin_addr).await;
        assert!(before.contains(&code.user_code), "{before}");
        for origins in [
            vec![("Origin", "https://other.example")],
            vec![("Origin", "null")],
            vec![("Origin", own.as_str()), ("Origin", own.as_str())],
        ] {
            let headers = [&[form][..], &origins].concat();
            let (status, _, body) = http_raw(
                srv.http_addr,
                "POST",
                "/device",
                &headers,
                answer.as_bytes(),
            )
            .await;
            assert_eq!(status, 403, "{origins:?}");
            assert!(body.contains("invalid_request"), "{body}");
        }
        assert_eq!(pending(srv.admin_addr).await.2, before);

        let headers = [form, ("Origin", own.as_str())];
        let (status, _, _) = http_raw(
            srv.http_addr,
            "POST",
            "/device",
            &headers,
            answer.as_bytes(),
        )
        .await;
        assert_eq!(status, 200);
        assert!(!pending(srv.admin_addr).await.2.contains(&code.user_code));
        srv.stop().await;
    });
}

/// Sends `method path` with no `Authorization` header, unlike [`http_raw`].
async fn without_token(addr: SocketAddr, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream
        .write_all(&[head.as_bytes(), body].concat())
        .await
        .expect("write");
    let mut reply = String::new();
    stream.read_to_string(&mut reply).await.expect("read");
    let status = reply.split_whitespace().nth(1).expect("status");
    (status.parse().expect("code"), reply)
}

#[test]
fn the_admin_api_needs_its_token_but_probes_and_sign_in_do_not() {
    boot_test(async {
        let (srv, _) = start_dir_server(1_770_000_000).await;
        let admin = srv.admin_addr;
        let mint = br#"{"audience":"api://orders"}"#;
        for (method, path, body) in [
            ("GET", "/status", &b""[..]),
            ("GET", "/admin/directory", b""),
            ("GET", "/admin/keys", b""),
            ("GET", "/missing", b""),
            ("POST", "/admin/tokens/mint", mint),
            ("POST", "/admin/keys/rotate", b""),
        ] {
            let (status, reply) = without_token(admin, method, path, body).await;
            assert_eq!(status, 401, "{method} {path}: {reply}");
            let lower = reply.to_ascii_lowercase();
            assert!(
                lower.contains("www-authenticate: bearer realm=\"azguard admin\""),
                "{reply}"
            );
            assert!(reply.contains("AZGUARD_ADMIN_TOKEN"), "{reply}");
            assert!(!reply.contains("access_token"), "{reply}");
        }
        let wrong = [(
            "Authorization",
            "Bearer azadm_wrong_0123456789abcdef0123456789abcdef",
        )];
        let (status, head, _) = http_raw(admin, "GET", "/status", &wrong, b"").await;
        assert_eq!(status, 401);
        assert!(head.contains("error=\"invalid_token\""), "{head}");
        assert!(!head.contains(support::ADMIN_TOKEN), "{head}");

        for path in ["/healthz", "/readyz"] {
            assert_eq!(
                without_token(admin, "GET", path, b"").await.0,
                200,
                "{path}"
            );
        }
        assert_eq!(http_raw(admin, "GET", "/status", &[], b"").await.0, 200);
        let json = [("Content-Type", "application/json")];
        let (status, _, body) = http_raw(admin, "POST", "/admin/tokens/mint", &json, mint).await;
        assert_eq!(status, 200, "{body}");

        // The Entra endpoints are not admin routes: no admin token, as before.
        let http = srv.http_addr;
        let discovery = format!("/{TID}/v2.0/.well-known/openid-configuration");
        assert_eq!(without_token(http, "GET", &discovery, b"").await.0, 200);
        let jwks = format!("/{TID}/discovery/v2.0/keys");
        assert_eq!(without_token(http, "GET", &jwks, b"").await.0, 200);
        let form = format!(
            "grant_type=client_credentials&client_id={ORDERS_API}\
             &client_secret=super-secret-must-never-leak&scope=api%3A%2F%2F{ORDERS_API}%2F.default"
        );
        let headers = [("Content-Type", "application/x-www-form-urlencoded")];
        let token_path = format!("/{TID}/oauth2/v2.0/token");
        let (status, _, body) =
            http_raw(http, "POST", &token_path, &headers, form.as_bytes()).await;
        assert_eq!(status, 200, "{body}");
        let mi = "/metadata/identity/oauth2/token?api-version=2019-08-01&resource=https://vault.azure.net";
        let headers = [("X-IDENTITY-HEADER", "test-mi-secret")];
        let (status, _, body) = http_raw(http, "GET", mi, &headers, b"").await;
        assert_eq!(status, 200, "{body}");
        srv.stop().await;
    });
}

#[test]
fn the_admin_api_stays_on_loopback_unless_the_user_shares_it() {
    boot_test(async {
        let (srv, _) = start_dir_server_on(&["--bind", "0.0.0.0"], false, 1_770_000_000).await;
        assert!(srv.http_addr.ip().is_unspecified(), "{}", srv.http_addr);
        assert_eq!(srv.admin_addr.ip().to_string(), "127.0.0.1");
        srv.stop().await;

        let (srv, _) = start_dir_server_on(SHARED_ADMIN, false, 1_770_000_000).await;
        assert!(srv.admin_addr.ip().is_unspecified(), "{}", srv.admin_addr);
        srv.stop().await;

        // Remote changes are pointless while the default keeps the admin API on loopback.
        let clock: Arc<dyn Clock> = Arc::new(TestClock::frozen(SystemTime::UNIX_EPOCH));
        let options = dir_server_options(&["--bind", "0.0.0.0"], true);
        let refused = start_server(&options, Arc::clone(&clock), None).await;
        let error = refused.err().expect("refused").to_string();
        for choice in [
            "--admin-bind same",
            "--admin-bind loopback",
            "AZGUARD_ADMIN_BIND",
        ] {
            assert!(error.contains(choice), "{error}");
        }
        let options = dir_server_options(&["--bind", "0.0.0.0", "--admin-bind", "loopback"], true);
        let srv = start_server(&options, clock, None).await.expect("start");
        assert_eq!(srv.admin_addr.ip().to_string(), "127.0.0.1");
        srv.stop().await;
    });
}
