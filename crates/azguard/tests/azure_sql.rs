//! Real-socket tests for ADR-0005: what the Azure SQL Database engine and its clients ask of
//! Entra. The requests copy the ones a real engine sent.
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod support;

use azguard::seed::apply_seed_str;
use azguard::store::{GUARD_SCHEMA, GuardStore};
use azguard::store_grants::NewAuthCode;
use azguard::{ServerOptions, start_server};
use azguard_oidc::claims::{EntraClaims, verify_rs256_jwt};
use azguard_oidc::keys::{JwksDocument, RsaSigningKey};
use azguard_oidc::oauth::{
    DEVICE_CODE_GRANT_TYPE, JWT_BEARER_CLIENT_ASSERTION_TYPE, OBO_GRANT_TYPE,
};
use azuniverse_clock::{Clock, TestClock};
use azuniverse_runtime::boot::{BootOptions, block_on_with, disable_seismograph_recording};
use azuniverse_runtime::{AllowedHost, RuntimeArgs, exec};
use azuniverse_store::{DiskLayout, Location, Schema, Store, StoreError, StoreOptions};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use clap::Parser;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

const NOW: i64 = 1_770_000_000;
const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const OTHER_TID: &str = "0f0f0f0f-86f1-41af-91ab-2d7cd011db47";
const SQL_ENGINE: &str = "5a1e0000-0000-4000-8000-0000000000e1";
const WRITER: &str = "5a1e0000-0000-4000-8000-0000000000a1";
const WRITER_OID: &str = "5a1e0000-0000-4000-8000-0000000000a2";
const VAULT: &str = "cfa8b339-82a2-471a-a3c9-0fc0be7a4093";
const ORDERS: &str = "5a1e0000-0000-4000-8000-0000000000b9";
const DBA_OID: &str = "5a1e0000-0000-4000-8000-0000000000d2";
const SQL_AUDIENCE: &str = "https://database.windows.net/";
const FORM: (&str, &str) = ("Content-Type", "application/x-www-form-urlencoded");

/// Azure SQL itself is deliberately not registered.
fn seed(certificate: &str) -> String {
    format!(
        r#"
[[tenants]]
id = "{TID}"
name = "contoso-local"
domain = "contoso.local"
access_token_ttl = "PT1H"

[[tenants]]
id = "{OTHER_TID}"
name = "other-local"
domain = "other.local"

[[apps]]
tenant = "contoso-local"
client_id = "{SQL_ENGINE}"
display_name = "sql-engine"
certificates = ["""
-----BEGIN CERTIFICATE-----
{certificate}
-----END CERTIFICATE-----
"""]

[[apps]]
tenant = "contoso-local"
client_id = "{WRITER}"
object_id = "{WRITER_OID}"
display_name = "app-writer"
client_secret = "writer-test-secret"
managed_identity = true
app_roles = ["Orders.Read"]

[[apps]]
tenant = "contoso-local"
client_id = "{VAULT}"
display_name = "vault"
identifier_uris = ["https://vault.azure.net"]
access_token_version = 1

[[apps]]
tenant = "contoso-local"
client_id = "{ORDERS}"
display_name = "orders"
identifier_uris = ["api://orders"]
access_token_version = 2

[[users]]
tenant = "contoso-local"
oid = "{DBA_OID}"
upn = "o'dba@contoso.local"
name = "Local DBA"
groups = ["grp-dba"]

[[assignments]]
tenant = "contoso-local"
resource = "app-writer"
principal = "o'dba@contoso.local"
roles = ["Orders.Read"]

[[assignments]]
tenant = "contoso-local"
resource = "orders"
principal = "o'dba@contoso.local"
roles = ["Orders.Approve"]
"#
    )
}

#[derive(Parser)]
struct DummyCli {
    #[command(flatten)]
    runtime: RuntimeArgs,
}

struct Lab {
    addr: SocketAddr,
    admin: SocketAddr,
    store: GuardStore,
    engine_key: RsaSigningKey,
}

fn run<F, Fut>(test: F)
where
    F: FnOnce(Lab) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_with(Vec::new(), test);
}

fn run_with<F, Fut>(allow_hosts: Vec<AllowedHost>, test: F)
where
    F: FnOnce(Lab) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    disable_seismograph_recording();
    block_on_with(&BootOptions::new("azguard-sql-test"), move |_| async move {
        let runtime = support::resolve(
            DummyCli::parse_from(["azguard", "--in-memory", "--admin-port", "0"]).runtime,
        );
        let clock = Arc::new(TestClock::frozen(
            SystemTime::UNIX_EPOCH + Duration::from_secs(NOW.unsigned_abs()),
        ));
        let opts = ServerOptions {
            runtime,
            port: 0,
            public_url: None,
            tls: None,
            tls_hosts: Vec::new(),
            managed_identity: true,
            managed_identity_secret: Some("test-mi-header".to_owned()),
            managed_identity_roles: Vec::new(),
            graph_shim: true,
            allow_hosts,
            admin_access: Default::default(),
            admin_auth: support::admin_auth(),
            allow_remote_admin_mint: false,
            host_admin: None,
            shutdown_on_stdin_eof: false,
        };
        let as_clock: Arc<dyn Clock> = clock.clone();
        let server = start_server(&opts, as_clock, Some(clock))
            .await
            .expect("start");
        let engine_key = RsaSigningKey::generate().expect("engine key");
        apply_seed_str(&server.store, &seed(&engine_key.to_jwk(None).x5c[0]))
            .await
            .expect("seed");
        test(Lab {
            addr: server.http_addr,
            admin: server.admin_addr,
            store: server.store.clone(),
            engine_key,
        })
        .await;
        server.stop().await;
    })
    .expect("boot");
}

impl Lab {
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> (u16, String) {
        let addr = if path.starts_with("/admin/") {
            self.admin
        } else {
            self.addr
        };
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if !headers.iter().any(|(name, _)| *name == "Host") {
            request.push_str(&format!("Host: {addr}\r\n"));
        }
        for (name, value) in headers {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
        if let Some(bearer) = support::admin_authorization(path, headers) {
            request.push_str(&format!("Authorization: {bearer}\r\n"));
        }
        request.push_str("\r\n");
        request.push_str(body);
        stream.write_all(request.as_bytes()).await.expect("write");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.expect("read");
        let (head, body) = raw.split_once("\r\n\r\n").expect("framing");
        let status = head.split_whitespace().nth(1).expect("status");
        (status.parse().expect("status code"), body.to_owned())
    }

    async fn json(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Value {
        let (status, text) = self.send(method, path, headers, body).await;
        assert_eq!(status, 200, "{method} {path}: {text}");
        serde_json::from_str(&text).expect("json")
    }

    async fn claims(&self, response: &Value) -> EntraClaims {
        let jwks = self
            .json("GET", &format!("/{TID}/discovery/keys"), &[], "")
            .await;
        let jwks: JwksDocument = serde_json::from_value(jwks).expect("jwks");
        let keys: Vec<_> = jwks.keys.iter().collect();
        let token = response["access_token"].as_str().expect("access_token");
        verify_rs256_jwt(token, &keys).expect("verify").1
    }

    async fn mint(&self, request: Value) -> Value {
        let json = [("Content-Type", "application/json")];
        self.json("POST", "/admin/tokens/mint", &json, &request.to_string())
            .await
    }

    async fn mint_assertion(&self, audience: &str, sub: &str, issuer: &str) -> String {
        let token = self
            .mint(json!({ "audience": audience, "sub": sub, "issuer": issuer }))
            .await;
        token["access_token"].as_str().expect("token").to_owned()
    }

    /// The assertion a real engine sends: string timestamps, and `x5t` as the only key hint.
    fn engine_claims(&self) -> Value {
        json!({
            "aud": self.token_url(),
            "iss": SQL_ENGINE,
            "sub": SQL_ENGINE,
            "nbf": NOW.to_string(),
            "exp": (NOW + 600).to_string(),
        })
    }

    fn token_url(&self) -> String {
        format!("http://{}/{}/oauth2/token", self.addr, TID.to_uppercase())
    }

    async fn engine_sign_in(&self, assertion: &str) -> (u16, String) {
        let form = format!(
            "grant_type=client_credentials&client_id={SQL_ENGINE}&resource=http%3A%2F%2F{}\
             &client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}&client_assertion={assertion}",
            self.addr
        );
        let path = format!("/{}/oauth2/token", TID.to_uppercase());
        self.send("POST", &path, &[FORM], &form).await
    }

    async fn directory_token(&self) -> String {
        let header = json!({ "alg": "RS256", "typ": "JWT", "x5t": self.engine_key.x5t() });
        let assertion = sign_rs256(&self.engine_key, &header, &self.engine_claims());
        let (status, body) = self.engine_sign_in(&assertion).await;
        assert_eq!(status, 200, "{body}");
        let body: Value = serde_json::from_str(&body).expect("json");
        body["access_token"].as_str().expect("token").to_owned()
    }
}

fn signing_input(header: &Value, claims: &Value) -> String {
    format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    )
}

fn sign_rs256(key: &RsaSigningKey, header: &Value, claims: &Value) -> String {
    let input = signing_input(header, claims);
    let signature = key.sign_rs256(input.as_bytes()).expect("sign");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn sign_ps256(key: &RsaSigningKey, header: &Value, claims: &Value) -> String {
    use ring::signature::{RSA_PSS_SHA256, RsaKeyPair};
    let input = signing_input(header, claims);
    let pair = RsaKeyPair::from_pkcs8(key.pkcs8_der()).expect("pkcs8");
    let mut signature = vec![0; pair.public().modulus_len()];
    pair.sign(
        &RSA_PSS_SHA256,
        &ring::rand::SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .expect("sign");
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[test]
fn federation_metadata_lists_every_live_signing_certificate() {
    run(|lab| async move {
        lab.store.rotate_signing_key().await.expect("rotate");
        let jwks = lab
            .json("GET", &format!("/{TID}/discovery/keys"), &[], "")
            .await;
        let keys = jwks["keys"].as_array().expect("keys");
        assert_eq!(keys.len(), 2);

        let base = format!("http://{}", lab.addr);
        for (tenant, issuer) in [
            ("common", format!("{base}/{{tenantid}}/")),
            (TID, format!("{base}/{TID}/")),
            ("contoso.local", format!("{base}/{TID}/")),
        ] {
            let path = format!("/{tenant}/FederationMetadata/2007-06/FederationMetadata.xml");
            let (status, xml) = lab.send("GET", &path, &[], "").await;
            assert_eq!(status, 200);
            assert!(xml.contains(&format!("entityID=\"{issuer}\"")), "{xml}");
            for key in keys {
                assert!(xml.contains(key["x5c"][0].as_str().expect("x5c")));
            }
        }
        let missing = "/nobody.local/FederationMetadata/2007-06/FederationMetadata.xml";
        assert_eq!(lab.send("GET", missing, &[], "").await.0, 400);
    });
}

#[test]
fn every_grant_issues_the_tokens_azure_sql_expects() {
    run(|lab| async move {
        let v2 = format!("/{TID}/oauth2/v2.0/token");
        let v1 = format!("/{TID}/oauth2/token");
        let app = format!(
            "grant_type=client_credentials&client_id={WRITER}&client_secret=writer-test-secret"
        );
        let mi = "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=";
        let imds = [("Metadata", "true")];
        let mut issued = Vec::new();
        // SqlClient asks for the double slash: its resource already ends in one.
        for scope in [
            "https://database.windows.net//.default",
            "https://database.windows.net/.default",
            "022907d3-0f1b-48f7-badc-1ba6abab6d66/.default",
        ] {
            let form = format!("{app}&scope={scope}");
            issued.push(lab.json("POST", &v2, &[FORM], &form).await);
        }
        let form = format!("{app}&resource={SQL_AUDIENCE}");
        issued.push(lab.json("POST", &v1, &[FORM], &form).await);
        let path = format!("{mi}{SQL_AUDIENCE}");
        issued.push(lab.json("GET", &path, &imds, "").await);
        for token in &issued {
            let claims = lab.claims(token).await;
            assert_eq!(claims.oid, WRITER_OID);
            assert_sql_shape(&claims);
        }

        let scope = "https://database.windows.net//user_impersonation offline_access openid";
        let refresh = lab
            .store
            .create_refresh_token(TID, WRITER, DBA_OID, scope, 3600)
            .await
            .expect("refresh token");
        let form = format!("grant_type=refresh_token&client_id={WRITER}&refresh_token={refresh}");
        let user = lab.json("POST", &v2, &[FORM], &form).await;
        let claims = lab.claims(&user).await;
        assert_sql_shape(&claims);
        assert_eq!(claims.oid, DBA_OID);
        assert_eq!(claims.scp.as_deref(), Some("user_impersonation"));
        // The caller's own app roles must not leak into a token for another resource.
        assert!(claims.roles.is_empty(), "{:?}", claims.roles);

        let own = lab
            .store
            .create_refresh_token(TID, WRITER, DBA_OID, "access", 3600)
            .await
            .expect("refresh token");
        let form = format!("grant_type=refresh_token&client_id={WRITER}&refresh_token={own}");
        let own = lab.json("POST", &v2, &[FORM], &form).await;
        assert_eq!(lab.claims(&own).await.ver, "2.0");
        let form = format!(
            "grant_type={OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&client_id={WRITER}\
             &client_secret=writer-test-secret&scope=https://database.windows.net//.default&assertion={}",
            own["access_token"].as_str().expect("token")
        );
        let obo = lab.json("POST", &v2, &[FORM], &form).await;
        let claims = lab.claims(&obo).await;
        assert_eq!(claims.oid, DBA_OID);
        assert_sql_shape(&claims);

        // Key Vault is first-party too: a v1.0 token for the address the client asked for.
        let form = format!("{app}&scope=https://vault.azure.net/.default");
        let vault = lab
            .claims(&lab.json("POST", &v2, &[FORM], &form).await)
            .await;
        assert_eq!(
            (vault.aud.as_str(), vault.ver.as_str()),
            ("https://vault.azure.net", "1.0")
        );
        let path = format!("{mi}https://vault.azure.net");
        let vault = lab.claims(&lab.json("GET", &path, &imds, "").await).await;
        assert_eq!(
            (vault.aud.as_str(), vault.ver.as_str()),
            ("https://vault.azure.net", "1.0")
        );
        let path = format!("{mi}https://unknown.example");
        let unknown = lab.claims(&lab.json("GET", &path, &imds, "").await).await;
        assert_eq!(unknown.ver, "2.0");
    });
}

#[test]
fn asking_for_azure_sql_as_well_leaves_the_other_apis_token_alone() {
    run(|lab| async move {
        let sql = "https://database.windows.net//user_impersonation";
        for scope in [
            "api://orders/read".to_owned(),
            format!("api://orders/read {sql}"),
            format!("{sql} api://orders/read"),
        ] {
            let refresh = lab
                .store
                .create_refresh_token(TID, WRITER, DBA_OID, &scope, 3600)
                .await
                .expect("refresh token");
            let form =
                format!("grant_type=refresh_token&client_id={WRITER}&refresh_token={refresh}");
            let path = format!("/{TID}/oauth2/v2.0/token");
            let token = lab.json("POST", &path, &[FORM], &form).await;
            let claims = lab.claims(&token).await;
            assert_eq!(claims.aud, "api://orders", "{scope}");
            assert_eq!(claims.ver, "2.0", "{scope}");
            assert!(claims.iss.ends_with("/v2.0"), "{scope}");
            assert_eq!(claims.roles, ["Orders.Approve"], "{scope}");
            assert_eq!(claims.scp.as_deref(), Some("read"), "{scope}");
        }
    });
}

/// Entra gives first-party Azure resources v1.0 tokens whichever endpoint the client calls, with
/// the audience exactly as the client asked for it (captured from real Entra for Azure Cache for
/// Redis with the Azure CLI).
#[test]
fn first_party_resources_get_v1_tokens_for_the_resource_as_requested() {
    run(|lab| async move {
        let v2 = format!("/{TID}/oauth2/v2.0/token");
        let v1 = format!("/{TID}/oauth2/token");
        let app = format!(
            "grant_type=client_credentials&client_id={WRITER}&client_secret=writer-test-secret"
        );
        let mi = "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=";
        let imds = [("Metadata", "true")];
        let mut issued = Vec::new();
        for (scope, audience) in [
            (
                "https://redis.azure.com/.default",
                "https://redis.azure.com",
            ),
            (
                "https://redis.azure.com//.default",
                "https://redis.azure.com/",
            ),
            (
                "acca5fbb-b7e4-4009-81f1-37e38fd66d78/.default",
                "acca5fbb-b7e4-4009-81f1-37e38fd66d78",
            ),
        ] {
            let form = format!("{app}&scope={scope}");
            issued.push((lab.json("POST", &v2, &[FORM], &form).await, audience));
        }
        let form = format!("{app}&resource=https://redis.azure.com/");
        issued.push((
            lab.json("POST", &v1, &[FORM], &form).await,
            "https://redis.azure.com/",
        ));
        for resource in [
            "https://redis.azure.com/",
            "https://storage.azure.com",
            "https://servicebus.azure.net",
            "https://management.azure.com/",
        ] {
            let path = format!("{mi}{resource}");
            issued.push((lab.json("GET", &path, &imds, "").await, resource));
        }
        for (token, audience) in &issued {
            let claims = lab.claims(token).await;
            assert_eq!(claims.aud, *audience);
            assert_eq!(claims.ver, "1.0", "{audience}");
            assert!(claims.iss.ends_with(&format!("/{TID}/")), "{}", claims.iss);
            assert_eq!(claims.appid.as_deref(), Some(WRITER), "{audience}");
            assert_eq!((claims.azp, claims.azpacr), (None, None), "{audience}");
        }

        let scope = "https://redis.azure.com/.default offline_access";
        let refresh = lab
            .store
            .create_refresh_token(TID, WRITER, DBA_OID, scope, 3600)
            .await
            .expect("refresh token");
        let form = format!("grant_type=refresh_token&client_id={WRITER}&refresh_token={refresh}");
        let user = lab
            .claims(&lab.json("POST", &v2, &[FORM], &form).await)
            .await;
        assert_eq!(
            (user.aud.as_str(), user.ver.as_str()),
            ("https://redis.azure.com", "1.0")
        );
        assert_eq!(user.upn.as_deref(), Some("o'dba@contoso.local"));
        assert_eq!((user.azp, user.preferred_username), (None, None));
    });
}

/// The resource decides the version, not the endpoint: an app that accepts v2.0 tokens gets
/// them from the v1.0 endpoint and Managed Identity too.
#[test]
fn an_app_that_accepts_v2_tokens_gets_them_from_every_endpoint() {
    run(|lab| async move {
        let app = format!(
            "grant_type=client_credentials&client_id={WRITER}&client_secret=writer-test-secret"
        );
        let v2 = format!("/{TID}/oauth2/v2.0/token");
        let v1 = format!("/{TID}/oauth2/token");
        let mi = "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=api://orders";
        for token in [
            lab.json(
                "POST",
                &v2,
                &[FORM],
                &format!("{app}&scope=api://orders/.default"),
            )
            .await,
            lab.json(
                "POST",
                &v1,
                &[FORM],
                &format!("{app}&resource=api://orders"),
            )
            .await,
            lab.json("GET", mi, &[("Metadata", "true")], "").await,
        ] {
            let claims = lab.claims(&token).await;
            assert_eq!(
                (claims.aud.as_str(), claims.ver.as_str()),
                ("api://orders", "2.0")
            );
            assert!(
                claims.iss.ends_with(&format!("/{TID}/v2.0")),
                "{}",
                claims.iss
            );
            assert_eq!(claims.azp.as_deref(), Some(WRITER));
        }
    });
}

fn assert_sql_shape(claims: &EntraClaims) {
    assert_eq!(claims.aud, SQL_AUDIENCE);
    assert_eq!(claims.ver, "1.0");
    assert!(claims.iss.ends_with(&format!("/{TID}/")), "{}", claims.iss);
}

#[test]
fn the_v1_endpoint_sends_numbers_as_strings_and_v2_does_not() {
    run(|lab| async move {
        let app = format!(
            "grant_type=client_credentials&client_id={WRITER}&client_secret=writer-test-secret"
        );
        let form = format!("{app}&resource={SQL_AUDIENCE}");
        let v1 = lab
            .json("POST", &format!("/{TID}/oauth2/token"), &[FORM], &form)
            .await;
        assert_eq!(v1["expires_in"], "3600");
        assert_eq!(v1["ext_expires_in"], "3600");
        assert_eq!(v1["not_before"], NOW.to_string());
        assert_eq!(v1["expires_on"], (NOW + 3600).to_string());
        assert_eq!(v1["resource"], SQL_AUDIENCE);

        let form = format!("{app}&scope={SQL_AUDIENCE}/.default");
        let v2 = lab
            .json("POST", &format!("/{TID}/oauth2/v2.0/token"), &[FORM], &form)
            .await;
        assert_eq!(v2["expires_in"], 3600);
        assert!(v2.get("resource").is_none());
    });
}

#[test]
fn an_app_signs_in_with_its_registered_certificate_and_nothing_else() {
    run(|lab| async move {
        let header = json!({ "alg": "RS256", "typ": "JWT", "x5t": lab.engine_key.x5t() });
        let good = lab.engine_claims();
        let with = |name: &str, value: Value| {
            let mut claims = good.clone();
            claims[name] = value;
            claims
        };

        let accepted = [
            good.clone(),
            with("exp", json!(NOW + 600)),
            with("exp", json!(NOW as f64 + 600.25)),
            with("nbf", json!(NOW + 200)),
            with("aud", json!([lab.token_url()])),
        ];
        for claims in &accepted {
            let assertion = sign_rs256(&lab.engine_key, &header, claims);
            let (status, body) = lab.engine_sign_in(&assertion).await;
            assert_eq!(status, 200, "{claims}: {body}");
        }
        let pss = sign_ps256(&lab.engine_key, &json!({ "alg": "PS256" }), &good);
        assert_eq!(lab.engine_sign_in(&pss).await.0, 200);

        let mut no_exp = good.clone();
        no_exp.as_object_mut().expect("object").remove("exp");
        let refused = [
            no_exp,
            with("aud", json!("https://login.example/other/oauth2/token")),
            with("iss", json!(WRITER)),
            with("sub", json!(WRITER)),
            with("exp", json!((NOW - 301).to_string())),
            with("exp", json!(NOW as f64 - 301.5)),
            with("exp", json!("soon")),
            with("nbf", json!((NOW + 301).to_string())),
            with("nbf", json!("soon")),
        ];
        for claims in &refused {
            let assertion = sign_rs256(&lab.engine_key, &header, claims);
            let (status, body) = lab.engine_sign_in(&assertion).await;
            assert_eq!(status, 401, "{claims}: {body}");
            assert!(body.contains("AADSTS700027"), "{body}");
        }
        let stranger = RsaSigningKey::generate().expect("stranger");
        let forged = sign_rs256(&stranger, &header, &good);
        let (status, body) = lab.engine_sign_in(&forged).await;
        assert_eq!(status, 401);
        assert!(body.contains("register it under `certificates`"), "{body}");
    });
}

#[test]
fn graph_answers_the_lookups_behind_create_user() {
    run(|lab| async move {
        let token = lab.directory_token().await;
        // The engine sends the token with no scheme.
        let raw = [("Authorization", token.as_str())];
        let tenant = TID.to_uppercase();

        let select = "$select=displayName,userPrincipalName,onPremisesSamAccountName,id";
        let path = format!(
            "/v1.0/{tenant}/users/?{select}&$filter=(userPrincipalName%20eq%20'O''DBA@contoso.local')"
        );
        let (status, body) = lab.send("GET", &path, &raw, "").await;
        assert_eq!(status, 200, "{body}");
        let row = format!(
            r#"[{{"displayName":"Local DBA","userPrincipalName":"o'dba@contoso.local","onPremisesSamAccountName":null,"id":"{DBA_OID}"}}]"#
        );
        assert!(body.contains(&format!("\"value\":{row}")), "{body}");

        for (collection, name, id) in [
            ("servicePrincipals", "app-writer", WRITER_OID),
            ("applications", "app-writer", WRITER_OID),
            ("groups", "group-grp-dba", "grp-dba"),
        ] {
            for slash in ["", "/"] {
                let path = format!(
                    "/v1.0/{tenant}/{collection}{slash}?$filter=displayName%20eq%20'{name}'"
                );
                let page = lab.json("GET", &path, &raw, "").await;
                assert_eq!(page["value"].as_array().expect("rows").len(), 1, "{path}");
                assert_eq!(page["value"][0]["id"], id);
            }
            // A prefix is not a match, and an unsupported filter is not silently ignored.
            let path = format!("/v1.0/{collection}?$filter=displayName%20eq%20'app'");
            assert_eq!(lab.json("GET", &path, &raw, "").await["value"], json!([]));
            let path = format!("/v1.0/{collection}?$filter=startswith(displayName,'app')");
            assert_eq!(lab.send("GET", &path, &raw, "").await.0, 400);
        }

        for tenant in [OTHER_TID, "nobody.local"] {
            let path = format!("/v1.0/{tenant}/users/");
            assert_eq!(lab.send("GET", &path, &raw, "").await.0, 403);
        }
        let userinfo = format!("/{TID}/oidc/userinfo");
        assert_eq!(lab.send("GET", &userinfo, &raw, "").await.0, 401);
        let path = format!("/v1.0/{TID}/users");
        assert_eq!(lab.send("GET", &path, &[], "").await.0, 401);
    });
}

/// Every Graph route, by method.
const GRAPH_ROUTES: &[(&str, &str)] = &[
    ("GET", "/v1.0/me"),
    ("GET", "/v1.0/organization"),
    ("GET", "/v1.0/users"),
    ("GET", "/v1.0/users/5a1e0000-0000-4000-8000-0000000000d2"),
    (
        "GET",
        "/v1.0/users/5a1e0000-0000-4000-8000-0000000000d2/memberOf",
    ),
    (
        "GET",
        "/v1.0/users/5a1e0000-0000-4000-8000-0000000000d2/transitiveMemberOf",
    ),
    (
        "POST",
        "/v1.0/users/5a1e0000-0000-4000-8000-0000000000d2/checkMemberGroups",
    ),
    ("GET", "/v1.0/groups"),
    ("GET", "/v1.0/groups/grp-dba"),
    ("GET", "/v1.0/groups/grp-dba/members"),
    ("GET", "/v1.0/applications"),
    ("GET", "/v1.0/servicePrincipals"),
    ("GET", "/v1.0/contoso.local/users"),
    ("GET", "/v1.0/contoso.local/groups/"),
];

#[test]
fn graph_takes_only_tokens_for_graph_or_for_azguard_itself() {
    run(|lab| async move {
        let body = r#"{"groupIds":["grp-dba"]}"#;
        let bearer = |token: &Value| {
            let token = token["access_token"].as_str().expect("token");
            format!("Bearer {token}")
        };
        let own = format!("http://{}", lab.addr);
        for audience in [
            "https://graph.microsoft.com",
            "https://graph.microsoft.com/",
            "HTTPS://Graph.Microsoft.com",
            "00000003-0000-0000-C000-000000000000",
            &own,
            &format!("{}/", own.to_uppercase()),
        ] {
            let token = lab
                .mint(json!({ "audience": audience, "oid": DBA_OID }))
                .await;
            let auth = bearer(&token);
            for (method, path) in GRAPH_ROUTES {
                let headers = [("Authorization", auth.as_str())];
                let (status, reply) = lab.send(method, path, &headers, body).await;
                assert_eq!(status, 200, "{audience} {path}: {reply}");
            }
        }

        for audience in [
            "https://vault.azure.net",
            SQL_AUDIENCE,
            VAULT,
            WRITER,
            "https://graph.microsoft.com.example",
            "http://identity.example.internal",
        ] {
            let token = lab
                .mint(json!({ "audience": audience, "oid": DBA_OID }))
                .await;
            let auth = bearer(&token);
            let headers = [("Authorization", auth.as_str())];
            for (method, path) in GRAPH_ROUTES {
                let (status, reply) = lab.send(method, path, &headers, body).await;
                assert_eq!(status, 401, "{audience} {path}: {reply}");
                assert!(reply.contains("Invalid audience"), "{reply}");
            }
            // UserInfo takes any audience, as before.
            let userinfo = format!("/{TID}/oidc/userinfo");
            assert_eq!(lab.send("GET", &userinfo, &headers, "").await.0, 200);
        }

        // Naming a public service in `Host` doesn't make its tokens Azguard's own.
        let vault = lab
            .mint(json!({ "audience": "http://vault.azure.net" }))
            .await;
        let auth = bearer(&vault);
        let headers = [
            ("Authorization", auth.as_str()),
            ("Host", "vault.azure.net"),
        ];
        assert_eq!(lab.send("GET", "/v1.0/users", &headers, "").await.0, 403);

        // Azguard's address is its own URL, or the name in the request on the port it
        // listens on, as for a container or Compose service name.
        let port = lab.addr.port();
        let named = format!("identity.example.internal:{port}");
        for audience in [format!("http://{named}"), own.clone()] {
            let auth = bearer(&lab.mint(json!({ "audience": audience })).await);
            let headers = [("Authorization", auth.as_str()), ("Host", named.as_str())];
            let (status, reply) = lab.send("GET", "/v1.0/users", &headers, "").await;
            assert_eq!(status, 200, "{audience}: {reply}");
        }

        // Another port on the same name is another server, whatever `Host` says.
        let other = if port == 10020 { 10021 } else { 10020 };
        for (audience, hosts) in [
            (
                format!("http://localhost:{other}"),
                vec![
                    format!("localhost:{other}"),
                    format!("localhost:{port}"),
                    "localhost".to_owned(),
                    lab.addr.to_string(),
                ],
            ),
            (
                "http://identity.example.internal".to_owned(),
                vec!["identity.example.internal".to_owned(), named.clone()],
            ),
        ] {
            let auth = bearer(&lab.mint(json!({ "audience": audience })).await);
            for host in hosts {
                let headers = [("Authorization", auth.as_str()), ("Host", host.as_str())];
                let (status, reply) = lab.send("GET", "/v1.0/users", &headers, "").await;
                assert_eq!(status, 401, "{audience} with Host {host}: {reply}");
                assert!(reply.contains("Invalid audience"), "{reply}");
            }
        }
    });
}

#[test]
fn graph_takes_tokens_for_the_names_azguard_is_configured_with() {
    let names =
        ["identity.example.internal", "login.windows.net"].map(|name| name.parse().expect("name"));
    run_with(names.to_vec(), |lab| async move {
        for audience in [
            "https://identity.example.internal",
            "http://identity.example.internal:8443/",
            "https://login.windows.net",
        ] {
            let token = lab.mint(json!({ "audience": audience })).await;
            let token = token["access_token"].as_str().expect("token");
            let auth = format!("Bearer {token}");
            for host in [lab.addr.to_string(), "identity.example.internal".to_owned()] {
                let headers = [("Authorization", auth.as_str()), ("Host", host.as_str())];
                let (status, reply) = lab.send("GET", "/v1.0/users", &headers, "").await;
                assert_eq!(status, 200, "{audience} with Host {host}: {reply}");
            }
        }
    });
}

#[test]
fn graph_takes_tokens_for_an_app_registered_with_its_address() {
    run(|lab| async move {
        const DIRECTORY: &str = "5a1e0000-0000-4000-8000-0000000000c9";
        let own = format!("http://{}", lab.addr);
        let app = json!({
            "client_id": DIRECTORY,
            "display_name": "directory",
            "identifier_uris": ["https://graph.microsoft.com/", own],
        });
        let json = [("Content-Type", "application/json")];
        let (status, reply) = lab
            .send("POST", "/admin/apps", &json, &app.to_string())
            .await;
        assert_eq!(status, 201, "{reply}");
        for (resource, audience) in [
            ("https://graph.microsoft.com", "https://graph.microsoft.com"),
            (own.as_str(), DIRECTORY),
        ] {
            let form = format!(
                "grant_type=client_credentials&client_id={WRITER}\
                 &client_secret=writer-test-secret&scope={resource}/.default"
            );
            let path = format!("/{TID}/oauth2/v2.0/token");
            let token = lab.json("POST", &path, &[FORM], &form).await;
            assert_eq!(lab.claims(&token).await.aud, audience);
            let token = token["access_token"].as_str().expect("token");
            let (status, reply) = lab
                .send("GET", "/v1.0/users", &[("Authorization", token)], "")
                .await;
            assert_eq!(status, 200, "{resource}: {reply}");
        }
    });
}

#[test]
fn eq_filters_match_whole_values_and_refuse_unknown_fields() {
    run(|lab| async move {
        let token = lab.directory_token().await;
        let raw = [("Authorization", token.as_str())];
        for (filter, rows) in [
            ("displayName%20eq%20'Local'", 0),
            ("displayName%20eq%20'local%20dba'", 1),
            ("startswith(displayName,'Local')", 1),
            ("displayName%20eq%20'x%20foo%20eq%20y'", 0),
        ] {
            let path = format!("/v1.0/users?$filter={filter}");
            let page = lab.json("GET", &path, &raw, "").await;
            assert_eq!(
                page["value"].as_array().expect("rows").len(),
                rows,
                "{path}"
            );
        }
        for collection in ["users", "groups", "applications", "servicePrincipals"] {
            for filter in [
                "onPremisesSamAccountName%20eq%20'dba'",
                "(accountEnabled%20eq%20true)",
                "displayName%20eq%20'a'%20and%20nickname%20eq%20'b'",
            ] {
                let path = format!("/v1.0/{collection}?$filter={filter}");
                let (status, reply) = lab.send("GET", &path, &raw, "").await;
                assert_eq!(status, 400, "{path}: {reply}");
                assert!(reply.contains("Request_BadRequest"), "{reply}");
                assert!(reply.contains("displayName"), "{reply}");
            }
        }
    });
}

#[test]
fn minted_azure_sql_tokens_default_to_what_the_engine_accepts() {
    run(|lab| async move {
        for audience in [
            "https://database.windows.net",
            "022907d3-0f1b-48f7-badc-1ba6abab6d66",
        ] {
            let minted = lab.mint(json!({ "audience": audience })).await;
            assert_eq!(minted["aud"], SQL_AUDIENCE);
            assert_sql_shape(&lab.claims(&minted).await);
        }
        for (audience, version, expected) in [
            (SQL_AUDIENCE, Some(2), "2.0"),
            ("api://orders", None, "2.0"),
            ("api://orders", Some(1), "1.0"),
        ] {
            let minted = lab
                .mint(json!({ "audience": audience, "version": version }))
                .await;
            let claims = lab.claims(&minted).await;
            assert_eq!(
                (claims.aud.as_str(), claims.ver.as_str()),
                (audience, expected)
            );
        }
    });
}

/// A request for each grant that acts for a person, as `client` would send it, without
/// anything that proves who the client is.
async fn grants_for(lab: &Lab, client: &str) -> [String; 4] {
    let redirect = "http://127.0.0.1:3000/callback";
    let code = lab
        .store
        .create_auth_code(NewAuthCode {
            tenant_id: TID.to_owned(),
            client_id: client.to_owned(),
            user_oid: DBA_OID.to_owned(),
            redirect_uri: redirect.to_owned(),
            scope: "access".to_owned(),
            nonce: None,
            code_challenge: None,
            code_challenge_method: None,
        })
        .await
        .expect("code");
    let refresh = lab
        .store
        .create_refresh_token(TID, client, DBA_OID, "access", 3600)
        .await
        .expect("refresh token");
    let device = lab
        .store
        .create_device_code(TID, client, "access")
        .await
        .expect("device code");
    lab.store
        .resolve_device_code(&device.user_code, Some(DBA_OID))
        .await
        .expect("approve");
    let user = lab
        .mint(json!({ "audience": client, "oid": DBA_OID, "upn": "o'dba@contoso.local" }))
        .await;
    let user = user["access_token"].as_str().expect("token");
    [
        format!("authorization_code&code={code}&redirect_uri={redirect}"),
        format!("refresh_token&refresh_token={refresh}"),
        format!(
            "{DEVICE_CODE_GRANT_TYPE}&device_code={}",
            device.device_code
        ),
        format!(
            "{OBO_GRANT_TYPE}&requested_token_use=on_behalf_of&scope=api://orders/read\
             &assertion={user}"
        ),
    ]
    .map(|grant| format!("client_id={client}&grant_type={grant}"))
}

fn asserted(form: &str, assertion: &str) -> String {
    format!(
        "{form}&client_assertion_type={JWT_BEARER_CLIENT_ASSERTION_TYPE}\
         &client_assertion={assertion}"
    )
}

#[test]
fn a_certificate_signs_an_app_in_on_every_grant_and_a_bad_assertion_spends_nothing() {
    run(|lab| async move {
        let path = format!("/{TID}/oauth2/v2.0/token");
        let header = json!({ "alg": "RS256", "typ": "JWT", "x5t": lab.engine_key.x5t() });
        let mut good = lab.engine_claims();
        good["aud"] = json!(format!("http://{}{path}", lab.addr));
        let sign = |claims: &Value| sign_rs256(&lab.engine_key, &header, claims);
        let with = |name: &str, value: Value| {
            let mut claims = good.clone();
            claims[name] = value;
            sign(&claims)
        };
        let stranger = RsaSigningKey::generate().expect("stranger");
        let refused = [
            "not-a-jwt".to_owned(),
            with(
                "aud",
                json!("https://login.example/other/oauth2/v2.0/token"),
            ),
            with("aud", json!("api://AzureADTokenExchange")),
            with("iss", json!(WRITER)),
            with("sub", json!(WRITER)),
            with("exp", json!(NOW - 301)),
            sign_rs256(&stranger, &header, &good),
            // The app's own access token isn't an assertion.
            lab.directory_token().await,
        ];

        for form in grants_for(&lab, SQL_ENGINE).await {
            for assertion in &refused {
                let form = asserted(&form, assertion);
                let (status, reply) = lab.send("POST", &path, &[FORM], &form).await;
                assert_eq!(status, 401, "{form}: {reply}");
                assert!(reply.contains("AADSTS700027"), "{reply}");
            }
            let wrong_type = format!(
                "{form}&client_assertion_type=other&client_assertion={}",
                sign(&good)
            );
            assert_eq!(lab.send("POST", &path, &[FORM], &wrong_type).await.0, 401);

            let form = asserted(&form, &sign(&good));
            let reply = lab.json("POST", &path, &[FORM], &form).await;
            let claims = lab.claims(&reply).await;
            assert_eq!(claims.oid, DBA_OID);
            assert_eq!(claims.azp.as_deref(), Some(SQL_ENGINE));
        }
    });
}

#[test]
fn apps_without_a_secret_or_an_assertion_are_treated_as_before() {
    run(|lab| async move {
        let path = format!("/{TID}/oauth2/v2.0/token");
        let [code, refresh, device, on_behalf_of] = grants_for(&lab, WRITER).await;
        for form in [code, refresh, device] {
            lab.json("POST", &path, &[FORM], &form).await;
        }
        let (status, reply) = lab.send("POST", &path, &[FORM], &on_behalf_of).await;
        assert_eq!(status, 400, "{reply}");
        assert!(reply.contains("client_secret"), "{reply}");
        let form = format!("{on_behalf_of}&client_secret=writer-test-secret");
        lab.json("POST", &path, &[FORM], &form).await;
    });
}

#[test]
fn workload_identity_and_azguards_own_key_work_on_every_grant() {
    const WORKLOAD: &str = "5a1e0000-0000-4000-8000-0000000000c1";
    const SUBJECT: &str = "system:serviceaccount:prod:orders";
    const ISSUER: &str = "https://oidc.aks.local/cluster-1";
    run(|lab| async move {
        let app = format!(
            "[[apps]]\ntenant = \"contoso-local\"\nclient_id = \"{WORKLOAD}\"\n\
             display_name = \"workload\"\nfederated_subjects = [\"{SUBJECT}\"]\n\
             federated_issuers = [\"{ISSUER}\"]\n"
        );
        apply_seed_str(&lab.store, &app).await.expect("seed");
        let path = format!("/{TID}/oauth2/v2.0/token");
        let exchange = "api://AzureADTokenExchange";
        let own = format!("http://{}{path}", lab.addr);
        let good = [
            lab.mint_assertion(exchange, SUBJECT, ISSUER).await,
            lab.mint_assertion(&own, WORKLOAD, WORKLOAD).await,
        ];
        let refused = [
            lab.mint_assertion(exchange, "system:serviceaccount:prod:other", ISSUER)
                .await,
            lab.mint_assertion(exchange, SUBJECT, "https://oidc.aks.local/cluster-2")
                .await,
            lab.mint_assertion("api://orders", SUBJECT, ISSUER).await,
            lab.mint_assertion(exchange, WORKLOAD, WORKLOAD).await,
        ];
        for assertion in &good {
            for form in grants_for(&lab, WORKLOAD).await {
                for bad in &refused {
                    let form = asserted(&form, bad);
                    assert_eq!(lab.send("POST", &path, &[FORM], &form).await.0, 401);
                }
                let form = asserted(&form, assertion);
                let reply = lab.json("POST", &path, &[FORM], &form).await;
                assert_eq!(lab.claims(&reply).await.azp.as_deref(), Some(WORKLOAD));
            }
        }
    });
}

#[test]
fn a_proven_app_cannot_use_another_apps_codes_and_tokens() {
    run(|lab| async move {
        let path = format!("/{TID}/oauth2/v2.0/token");
        let header = json!({ "alg": "RS256", "typ": "JWT", "x5t": lab.engine_key.x5t() });
        let mut claims = lab.engine_claims();
        claims["aud"] = json!(format!("http://{}{path}", lab.addr));
        let assertion = sign_rs256(&lab.engine_key, &header, &claims);
        for form in grants_for(&lab, WRITER).await {
            let form = asserted(&form, &assertion);
            // The engine's assertion doesn't prove the writer.
            assert_eq!(lab.send("POST", &path, &[FORM], &form).await.0, 401);
            let form = form.replacen(WRITER, SQL_ENGINE, 1);
            let (status, reply) = lab.send("POST", &path, &[FORM], &form).await;
            assert_eq!(status, 400, "{form}: {reply}");
            assert!(reply.contains("invalid_grant"), "{reply}");
        }
    });
}

#[test]
fn a_store_from_the_previous_release_gains_certificates_and_keeps_its_apps() {
    const PREVIOUS: Schema = Schema {
        product: GUARD_SCHEMA.product,
        store: GUARD_SCHEMA.store,
        migrations: GUARD_SCHEMA.migrations.split_at(4).0,
    };
    disable_seismograph_recording();
    block_on_with(&BootOptions::new("azguard-sql-store"), |_| async move {
        let dir = tempfile::tempdir().expect("dir");
        let location = || {
            Location::Disk(DiskLayout {
                directory: dir.path().to_path_buf(),
                database: "azguard.db".to_owned(),
                lock: "azguard.lock".to_owned(),
            })
        };
        let clock: Arc<dyn Clock> = Arc::new(TestClock::frozen(SystemTime::UNIX_EPOCH));

        let old = Store::open_with(
            location(),
            PREVIOUS,
            StoreOptions::default(),
            exec::spawner(),
        )
        .await
        .expect("previous store");
        old.write(|tx| -> Result<(), StoreError> {
            tx.execute(
                "INSERT INTO applications (tenant_id, client_id, object_id, display_name)
                 VALUES ('t', 'c', 'o', 'kept')",
                [],
            )?;
            Ok(())
        })
        .await
        .expect("write")
        .expect("insert");
        drop(old);

        let store = GuardStore::open(location(), clock.clone(), exec::spawner())
            .await
            .expect("upgrade");
        let mut app = store
            .find_application("t", "c")
            .await
            .expect("read")
            .expect("app");
        assert_eq!(app.display_name, "kept");
        assert!(app.certificates.is_empty());

        let certificate = RsaSigningKey::generate()
            .expect("key")
            .to_jwk(None)
            .x5c
            .remove(0);
        app.certificates =
            vec![azguard_oidc::ClientCertificate::parse(&certificate).expect("certificate")];
        store.upsert_application(&app).await.expect("save");
        drop(store);
        let store = GuardStore::open(location(), clock, exec::spawner())
            .await
            .expect("reopen");
        let saved = store
            .find_application("t", "c")
            .await
            .expect("read")
            .expect("app");
        assert_eq!(saved.certificates, app.certificates);
    })
    .expect("boot");
}
