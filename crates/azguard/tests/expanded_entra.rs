//! Real-socket integration tests for ADR-0004 expansions:
//! OIDC UserInfo, IMDS Managed Identity, Workload Identity Federation, expanded `--graph-shim`,
//! Admin Directory CRUD, signing key lifecycle, token verifier, pending device codes, and aliases.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::{RunningServer, ServerOptions, start_server};
use azguard_oidc::claims::{UserInfoResponse, verify_rs256_jwt};
use azguard_oidc::discovery::OpenIdConfiguration;
use azguard_oidc::keys::JwksDocument;
use azguard_oidc::oauth::{
    JWT_BEARER_CLIENT_ASSERTION_TYPE, ManagedIdentityResponse, OAuthErrorBody, TokenResponse,
    WORKLOAD_IDENTITY_AUDIENCE,
};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::RuntimeArgs;
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use clap::Parser;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const EXPANDED_SEED: &str = r#"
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
display_name = "orders-api"
identifier_uris = ["api://4b747966-149a-46f6-9002-10d31530f106"]
access_token_version = 2
client_secret = "super-secret-must-never-leak"
app_roles = ["Orders.Read", "Orders.Write"]
scopes = ["access_as_user"]

[[apps]]
tenant = "contoso-local"
client_id = "357ce9aa-b161-4be3-9f01-26c9536a5155"
object_id = "22222222-2222-4222-8222-222222222222"
display_name = "aks-uami"
identifier_uris = ["/subscriptions/0000/resourcegroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/aks-uami"]
managed_identity = true

[[apps]]
tenant = "contoso-local"
client_id = "77777777-7777-4777-8777-777777777777"
object_id = "77777777-7777-4777-8777-777777777778"
display_name = "aks-workload-app"
federated_subjects = ["system:serviceaccount:prod:orders-worker"]
federated_issuers = ["https://oidc.aks.local/cluster-1"]

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
email = "alice@contoso.local"
groups = ["grp-eng", "grp-ops"]

[[users]]
tenant = "contoso-local"
oid = "44444444-4444-4444-8444-444444444444"
upn = "bob@contoso.local"
name = "Bob Builder"
email = "bob@contoso.local"
groups = ["grp-eng"]

[[assignments]]
tenant = "contoso-local"
resource = "orders-api"
principal = "aks-uami"
roles = ["Orders.Read"]

[[assignments]]
tenant = "contoso-local"
resource = "orders-api"
principal = "aks-workload-app"
roles = ["Orders.Write"]
"#;

const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const ORDERS_API: &str = "4b747966-149a-46f6-9002-10d31530f106";
const WORKLOAD_APP: &str = "77777777-7777-4777-8777-777777777777";
const ALICE_OID: &str = "33333333-3333-4333-8333-333333333333";

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

fn boot_test<F: std::future::Future<Output = ()> + Send + 'static>(fut: F) {
    disable_seismograph_recording();
    let boot = BootOptions::new("azguard-expanded-test");
    block_on_with(&boot, move |_| fut).expect("arty boot");
}

async fn start_expanded_server(frozen_secs: u64) -> (RunningServer, Arc<TestClock>) {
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
    apply_seed_str(&srv.store, EXPANDED_SEED)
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
fn oidc_userinfo_and_cae_revocation() {
    boot_test(async {
        let (srv, clock) = start_expanded_server(1_770_000_000).await;

        // 1. Discovery advertises tenant-scoped userinfo_endpoint.
        let (status, _, disc_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/v2.0/.well-known/openid-configuration"),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let disc: OpenIdConfiguration = serde_json::from_str(&disc_body).expect("disc");
        assert!(
            disc.userinfo_endpoint
                .ends_with(&format!("/{TID}/oidc/userinfo")),
            "unexpected userinfo_endpoint: {}",
            disc.userinfo_endpoint
        );

        // 2. Enriched UserInfo for seeded user (both GET and POST, tenant and root paths).
        let alice_tok = mint_token(
            srv.admin_addr,
            json!({
                "tid": TID,
                "aud": ORDERS_API,
                "oid": ALICE_OID,
                "idtyp": "user",
                "scp": "openid profile email"
            }),
        )
        .await;
        let auth = format!("Bearer {alice_tok}");

        for (method, path) in [
            ("GET", format!("/{TID}/oidc/userinfo")),
            ("POST", format!("/{TID}/oidc/userinfo")),
            ("GET", "/oidc/userinfo".to_owned()),
            ("POST", "/oidc/userinfo".to_owned()),
        ] {
            let (status, _, body) = http_raw(
                srv.http_addr,
                method,
                &path,
                &[("Authorization", &auth)],
                b"",
            )
            .await;
            assert_eq!(status, 200, "{method} {path} -> {body}");
            let info: UserInfoResponse = serde_json::from_str(&body).expect("userinfo");
            assert_eq!(info.oid, ALICE_OID);
            assert_eq!(info.tid, TID);
            assert_eq!(info.name.as_deref(), Some("Alice Local"));
            assert_eq!(info.email.as_deref(), Some("alice@contoso.local"));
            assert_eq!(info.upn.as_deref(), Some("alice@contoso.local"));
        }

        // 3. Fallback to token claims for ad-hoc minted token not present in users table.
        let synthetic_tok = mint_token(
            srv.admin_addr,
            json!({
                "tid": TID,
                "aud": ORDERS_API,
                "sub": "99999999-9999-4999-8999-999999999999",
                "upn": "ephemeral@contoso.local",
                "name": "Ephemeral User"
            }),
        )
        .await;
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/oidc/userinfo"),
            &[("Authorization", &format!("Bearer {synthetic_tok}"))],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let info: UserInfoResponse = serde_json::from_str(&body).expect("fallback userinfo");
        assert_eq!(info.sub, "99999999-9999-4999-8999-999999999999");
        assert_eq!(info.name.as_deref(), Some("Ephemeral User"));
        assert_eq!(
            info.preferred_username.as_deref(),
            Some("ephemeral@contoso.local")
        );

        // 4. CAE revocation returns 401 + WWW-Authenticate insufficient_claims challenge.
        clock.advance(Duration::from_secs(5));
        let revoke = serde_json::to_vec(&json!({ "oid": ALICE_OID })).expect("json");
        let (status, _, _) = http_raw(
            srv.admin_addr,
            "POST",
            "/admin/tokens/revoke",
            &[("Content-Type", "application/json")],
            &revoke,
        )
        .await;
        assert_eq!(status, 201);

        let (status, head, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/oidc/userinfo"),
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 401);
        assert!(head.contains("insufficient_claims"), "head={head}");

        // 5. Expired token via TestClock returns 401.
        clock.advance(Duration::from_secs(4000));
        let (status, _, _) = http_raw(
            srv.http_addr,
            "GET",
            "/oidc/userinfo",
            &[("Authorization", &format!("Bearer {synthetic_tok}"))],
            b"",
        )
        .await;
        assert_eq!(status, 401);

        srv.stop().await;
    });
}

#[test]
fn imds_managed_identity_and_selectors() {
    boot_test(async {
        let (srv, _) = start_expanded_server(1_770_000_000).await;

        let (_, _, jwks_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        let refs: Vec<_> = jwks.keys.iter().collect();

        // 1. IMDS api-version=2018-02-01 with Metadata: true (no X-IDENTITY-HEADER required).
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/metadata/identity/oauth2/token?api-version=2018-02-01&resource={ORDERS_API}"
            ),
            &[("Metadata", "true")],
            b"",
        )
        .await;
        assert_eq!(status, 200, "imds={body}");
        let mi: ManagedIdentityResponse = serde_json::from_str(&body).expect("mi");
        assert_eq!(mi.token_type, "Bearer");
        assert_eq!(mi.expires_on, (1_770_000_000 + 3600).to_string());
        assert_eq!(mi.expires_in.as_deref(), Some("3600"));
        assert_eq!(mi.not_before.as_deref(), Some("1770000000"));
        let (_, claims) = verify_rs256_jwt(&mi.access_token, &refs).expect("verify imds");
        assert_eq!(claims.roles, vec!["Orders.Read".to_owned()]);

        // 2. Select via object_id and mi_res_id (ARM resource ID tail) with api-version=2019-08-01.
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/metadata/identity/oauth2/token?api-version=2019-08-01&resource={ORDERS_API}&mi_res_id=%2Fsubscriptions%2F0000%2Fresourcegroups%2Frg%2Fproviders%2FMicrosoft.ManagedIdentity%2FuserAssignedIdentities%2Faks-uami"
            ),
            &[("Metadata", "true")],
            b"",
        )
        .await;
        assert_eq!(status, 200, "mi_res_id={body}");
        let mi2: ManagedIdentityResponse = serde_json::from_str(&body).expect("mi2");
        assert_eq!(
            mi2.client_id.as_deref(),
            Some("357ce9aa-b161-4be3-9f01-26c9536a5155")
        );

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/metadata/identity/oauth2/token?api-version=2018-02-01&resource={ORDERS_API}&object_id=22222222-2222-4222-8222-222222222222"
            ),
            &[("Metadata", "true")],
            b"",
        )
        .await;
        assert_eq!(status, 200, "object_id={body}");

        // 3. Invalid IMDS api-version -> 400; missing Metadata & X-IDENTITY-HEADER -> 401.
        let (status, _, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/metadata/identity/oauth2/token?api-version=2017-01-01&resource={ORDERS_API}"
            ),
            &[("Metadata", "true")],
            b"",
        )
        .await;
        assert_eq!(status, 400);

        let (status, _, _) = http_raw(
            srv.http_addr,
            "GET",
            &format!(
                "/metadata/identity/oauth2/token?api-version=2018-02-01&resource={ORDERS_API}"
            ),
            &[],
            b"",
        )
        .await;
        assert_eq!(status, 401);

        srv.stop().await;
    });
}

#[test]
fn workload_identity_federation_and_negative_cases() {
    boot_test(async {
        let (srv, _) = start_expanded_server(1_770_000_000).await;

        let (_, _, jwks_body) = http_raw(
            srv.http_addr,
            "GET",
            &format!("/{TID}/discovery/v2.0/keys"),
            &[],
            b"",
        )
        .await;
        let jwks: JwksDocument = serde_json::from_str(&jwks_body).expect("jwks");
        let refs: Vec<_> = jwks.keys.iter().collect();

        // 1. Valid federated assertion (matching aud, sub, iss) -> 200 RS256 token with roles.
        let good_assertion = mint_token(
            srv.admin_addr,
            json!({
                "aud": WORKLOAD_IDENTITY_AUDIENCE,
                "sub": "system:serviceaccount:prod:orders-worker",
                "issuer": "https://oidc.aks.local/cluster-1"
            }),
        )
        .await;
        let form = format!(
            "grant_type=client_credentials&client_id={WORKLOAD_APP}&client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}&client_assertion={good_assertion}&scope={ORDERS_API}/.default"
        );
        let (status, _, tok_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{TID}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            form.as_bytes(),
        )
        .await;
        assert_eq!(status, 200, "wif={tok_body}");
        let tok: TokenResponse = serde_json::from_str(&tok_body).expect("tok");
        let (_, claims) = verify_rs256_jwt(&tok.access_token, &refs).expect("verify wif");
        assert_eq!(claims.aud, ORDERS_API);
        assert_eq!(claims.azp.as_deref(), Some(WORKLOAD_APP));
        assert_eq!(claims.roles, vec!["Orders.Write".to_owned()]);

        // 2. Wrong federated subject -> 401 AADSTS700027.
        let bad_sub = mint_token(
            srv.admin_addr,
            json!({
                "aud": WORKLOAD_IDENTITY_AUDIENCE,
                "sub": "system:serviceaccount:prod:wrong-sa",
                "issuer": "https://oidc.aks.local/cluster-1"
            }),
        )
        .await;
        let bad_form = format!(
            "grant_type=client_credentials&client_id={WORKLOAD_APP}&client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}&client_assertion={bad_sub}&scope={ORDERS_API}/.default"
        );
        let (status, _, err_body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{TID}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            bad_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 401);
        let err: OAuthErrorBody = serde_json::from_str(&err_body).expect("err");
        assert_eq!(err.error_codes, vec![700_027]);

        // 3. Wrong federated issuer -> 401 AADSTS700027.
        let bad_iss = mint_token(
            srv.admin_addr,
            json!({
                "aud": WORKLOAD_IDENTITY_AUDIENCE,
                "sub": "system:serviceaccount:prod:orders-worker",
                "issuer": "https://oidc.evil.local/cluster-9"
            }),
        )
        .await;
        let bad_iss_form = format!(
            "grant_type=client_credentials&client_id={WORKLOAD_APP}&client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}&client_assertion={bad_iss}&scope={ORDERS_API}/.default"
        );
        let (status, _, _) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/{TID}/oauth2/v2.0/token"),
            &[("Content-Type", "application/x-www-form-urlencoded")],
            bad_iss_form.as_bytes(),
        )
        .await;
        assert_eq!(status, 401);

        srv.stop().await;
    });
}

/// Signs in to `orders-api` as `app`, and returns the status and body.
async fn sign_in_with_assertion(
    addr: SocketAddr,
    path: &str,
    app: &str,
    assertion: &str,
) -> (u16, String) {
    let form = format!(
        "grant_type=client_credentials&client_id={app}&client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}&client_assertion={assertion}&scope={ORDERS_API}/.default&resource={ORDERS_API}"
    );
    let headers = [("Content-Type", "application/x-www-form-urlencoded")];
    let (status, _, body) = http_raw(addr, "POST", path, &headers, form.as_bytes()).await;
    (status, body)
}

#[test]
fn a_client_assertion_must_be_for_the_token_endpoint() {
    const NO_OBJECT_ID: &str = "88888888-8888-4888-8888-888888888888";
    boot_test(async {
        let (srv, _) = start_expanded_server(1_770_000_000).await;
        let app = format!(
            "[[apps]]\ntenant = \"contoso-local\"\nclient_id = \"{NO_OBJECT_ID}\"\n\
             display_name = \"no-object-id\"\nclient_secret = \"synthetic-secret\"\n"
        );
        apply_seed_str(&srv.store, &app).await.expect("seed");
        let v2 = format!("/{TID}/oauth2/v2.0/token");

        for (app, secret) in [
            (NO_OBJECT_ID, "synthetic-secret"),
            (ORDERS_API, "super-secret-must-never-leak"),
        ] {
            let form = format!(
                "grant_type=client_credentials&client_id={app}&client_secret={secret}&scope={ORDERS_API}/.default"
            );
            let headers = [("Content-Type", "application/x-www-form-urlencoded")];
            let (status, _, body) =
                http_raw(srv.http_addr, "POST", &v2, &headers, form.as_bytes()).await;
            assert_eq!(status, 200, "{body}");
            let token: TokenResponse = serde_json::from_str(&body).expect("token");
            let (status, body) =
                sign_in_with_assertion(srv.http_addr, &v2, app, &token.access_token).await;
            assert_eq!(status, 401, "{app}: {body}");
            assert!(body.contains("AADSTS700027"), "{body}");
        }

        let base = format!("http://{}", srv.http_addr);
        let assertion = |aud: Value| {
            let claims = json!({ "aud": aud, "sub": NO_OBJECT_ID, "issuer": NO_OBJECT_ID });
            mint_token(srv.admin_addr, claims)
        };
        for tenant in [
            TID,
            "contoso-local",
            "contoso.local",
            "common",
            "organizations",
        ] {
            for version in ["oauth2/v2.0/token", "oauth2/token"] {
                let path = format!("/{tenant}/{version}");
                for aud in [
                    format!("{base}{path}"),
                    format!("{base}/{}/{version}/", TID.to_uppercase()),
                ] {
                    let jwt = assertion(json!(aud)).await;
                    let (status, body) =
                        sign_in_with_assertion(srv.http_addr, &path, NO_OBJECT_ID, &jwt).await;
                    assert_eq!(status, 200, "{path} {aud}: {body}");
                }
            }
        }

        for aud in [
            format!("https://login.example/{TID}/oauth2/v2.0/token"),
            format!("{base}/other/oauth2/v2.0/token"),
            format!("{base}/{TID}/v2.0"),
            base.clone(),
            NO_OBJECT_ID.to_owned(),
            WORKLOAD_IDENTITY_AUDIENCE.to_owned(),
        ] {
            let jwt = assertion(json!(aud)).await;
            let (status, _) = sign_in_with_assertion(srv.http_addr, &v2, NO_OBJECT_ID, &jwt).await;
            assert_eq!(status, 401, "{aud}");
        }
        srv.stop().await;
    });
}

#[test]
fn expanded_graph_shim_directory_endpoints() {
    boot_test(async {
        let (srv, _) = start_expanded_server(1_770_000_000).await;
        let token = mint_token(
            srv.admin_addr,
            json!({ "tid": TID, "aud": "https://graph.microsoft.com", "oid": ALICE_OID }),
        )
        .await;
        let auth = format!("Bearer {token}");

        // 1. GET /v1.0/users + $top + $search + $filter.
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let users: Value = serde_json::from_str(&body).expect("users");
        assert_eq!(users["value"].as_array().expect("arr").len(), 2);

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users?$top=1",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let top1: Value = serde_json::from_str(&body).expect("top1");
        assert_eq!(top1["value"].as_array().expect("arr").len(), 1);

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users?$search=bob",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let searched: Value = serde_json::from_str(&body).expect("search");
        assert_eq!(searched["value"].as_array().expect("arr").len(), 1);
        assert_eq!(
            searched["value"][0]["userPrincipalName"],
            "bob@contoso.local"
        );

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users?$filter=startswith(displayName,'Alice')",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let filtered: Value = serde_json::from_str(&body).expect("filter");
        assert_eq!(filtered["value"].as_array().expect("arr").len(), 1);
        assert_eq!(filtered["value"][0]["id"], ALICE_OID);

        // 2. GET /v1.0/users/{id} by oid and UPN.
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/users/alice@contoso.local",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let u: Value = serde_json::from_str(&body).expect("user");
        assert_eq!(u["id"], ALICE_OID);

        // 3. POST /v1.0/users/{id}/checkMemberGroups.
        let check_body =
            serde_json::to_vec(&json!({ "groupIds": ["grp-eng", "grp-none", "grp-ops"] }))
                .expect("json");
        let (status, _, body) = http_raw(
            srv.http_addr,
            "POST",
            &format!("/v1.0/users/{ALICE_OID}/checkMemberGroups"),
            &[
                ("Authorization", &auth),
                ("Content-Type", "application/json"),
            ],
            &check_body,
        )
        .await;
        assert_eq!(status, 200, "check={body}");
        let checked: Value = serde_json::from_str(&body).expect("checked");
        assert_eq!(checked["value"], json!(["grp-eng", "grp-ops"]));

        // 4. GET /v1.0/groups, /v1.0/groups/{id}, /v1.0/groups/{id}/members.
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/groups",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let groups: Value = serde_json::from_str(&body).expect("groups");
        let g_arr = groups["value"].as_array().expect("arr");
        assert_eq!(g_arr.len(), 2);
        let eng = g_arr
            .iter()
            .find(|g| g["id"] == "grp-eng")
            .expect("grp-eng");
        assert_eq!(eng["memberCount"], 2);

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/groups/grp-eng",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let grp_one: Value = serde_json::from_str(&body).expect("grp_one");
        assert_eq!(grp_one["memberCount"], 2);

        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/groups/grp-eng/members",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let members: Value = serde_json::from_str(&body).expect("members");
        assert_eq!(members["value"].as_array().expect("arr").len(), 2);

        // 5. GET /v1.0/applications and /v1.0/servicePrincipals NEVER leak client_secret!
        for path in ["/v1.0/applications", "/v1.0/servicePrincipals"] {
            let (status, _, body) =
                http_raw(srv.http_addr, "GET", path, &[("Authorization", &auth)], b"").await;
            assert_eq!(status, 200, "{path} -> {body}");
            assert!(
                !body.contains("super-secret-must-never-leak"),
                "client_secret leaked on {path}"
            );
            assert!(
                !body.contains("client_secret"),
                "secret key leaked on {path}"
            );
            let parsed: Value = serde_json::from_str(&body).expect("json");
            let arr = parsed["value"].as_array().expect("arr");
            assert_eq!(arr.len(), 3);
            let orders = arr
                .iter()
                .find(|a| a["appId"] == ORDERS_API)
                .expect("orders-api");
            assert_eq!(orders["displayName"], "orders-api");
            assert_eq!(orders["appRoles"].as_array().expect("roles").len(), 2);
        }

        // 6. GET /v1.0/organization.
        let (status, _, body) = http_raw(
            srv.http_addr,
            "GET",
            "/v1.0/organization",
            &[("Authorization", &auth)],
            b"",
        )
        .await;
        assert_eq!(status, 200);
        let org: Value = serde_json::from_str(&body).expect("org");
        assert_eq!(org["value"][0]["id"], TID);
        assert_eq!(org["value"][0]["displayName"], "contoso-local");
        assert_eq!(
            org["value"][0]["verifiedDomains"][0]["name"],
            "contoso.local"
        );

        srv.stop().await;
    });
}
