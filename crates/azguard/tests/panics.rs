//! A sign-in that panics halfway can be tried again, because codes and tokens are used up last.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::http::{HeaderMap, StatusCode};
use azguard::http::HttpState;
use azguard::http_grants::{
    handle_authorization_code_grant, handle_device_code_grant, handle_refresh_token_grant,
};
use azguard::seed::apply_seed_file;
use azguard::store::GuardStore;
use azguard::store_grants::NewAuthCode;
use azuniverse_clock::Clock;
use azuniverse_runtime::exec;
use azuniverse_store::Location;
use std::collections::HashMap;
use std::panic::resume_unwind;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const APP: &str = "88888888-8888-4888-8888-888888888888";
const ALICE: &str = "33333333-3333-4333-8333-333333333333";
const BACK: &str = "http://127.0.0.1:3000/callback";
const SCOPE: &str = "openid offline_access";
const SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"

[[apps]]
tenant = "contoso-local"
client_id = "88888888-8888-4888-8888-888888888888"
display_name = "panics"

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
"#;

/// Panics when it is read for the `at`th time. Every step of a sign-in reads the clock.
#[derive(Default)]
struct PanickingClock {
    at: AtomicUsize,
    reads: AtomicUsize,
}

impl PanickingClock {
    fn arm(&self, at: usize) {
        self.reads.store(0, Ordering::SeqCst);
        self.at.store(at, Ordering::SeqCst);
    }
}

impl Clock for PanickingClock {
    fn now(&self) -> SystemTime {
        if self.reads.fetch_add(1, Ordering::SeqCst) + 1 == self.at.load(Ordering::SeqCst) {
            resume_unwind(Box::new("expected"));
        }
        UNIX_EPOCH + Duration::from_secs(1_767_225_600)
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    AuthCode,
    RefreshToken,
    DeviceCode,
}

const KINDS: [Kind; 3] = [Kind::AuthCode, Kind::RefreshToken, Kind::DeviceCode];

struct Lab {
    clock: Arc<PanickingClock>,
    state: HttpState,
}

impl Lab {
    async fn new() -> Self {
        let clock = Arc::<PanickingClock>::default();
        let shared: Arc<dyn Clock> = clock.clone();
        let store = GuardStore::open(Location::Memory, Arc::clone(&shared), exec::spawner())
            .await
            .expect("open");
        let dir = tempfile::tempdir().expect("tempdir");
        let seed = dir.path().join("seed.toml");
        std::fs::write(&seed, SEED).expect("write seed");
        apply_seed_file(&store, &seed).await.expect("seed");
        let state = HttpState {
            store,
            clock: shared,
            default_base_url: "http://127.0.0.1:10050".to_owned(),
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            faults: None,
        };
        Self { clock, state }
    }

    async fn ticket(&self, kind: Kind) -> String {
        let store = &self.state.store;
        match kind {
            Kind::AuthCode => store
                .create_auth_code(NewAuthCode {
                    tenant_id: TID.to_owned(),
                    client_id: APP.to_owned(),
                    user_oid: ALICE.to_owned(),
                    redirect_uri: BACK.to_owned(),
                    scope: SCOPE.to_owned(),
                    nonce: None,
                    code_challenge: None,
                    code_challenge_method: None,
                })
                .await
                .expect("code"),
            Kind::RefreshToken => store
                .create_refresh_token(TID, APP, ALICE, SCOPE, 3600)
                .await
                .expect("refresh token"),
            Kind::DeviceCode => {
                let issued = store
                    .create_device_code(TID, APP, SCOPE)
                    .await
                    .expect("device code");
                let approved = store.resolve_device_code(&issued.user_code, Some(ALICE));
                assert!(approved.await.expect("approve"));
                issued.device_code
            }
        }
    }
}

async fn redeem(state: HttpState, kind: Kind, ticket: String) -> StatusCode {
    let tenant = state.store.resolve_tenant(TID).await.unwrap().unwrap();
    let field = match kind {
        Kind::AuthCode => "code",
        Kind::RefreshToken => "refresh_token",
        Kind::DeviceCode => "device_code",
    };
    let form = HashMap::from([
        (field.to_owned(), ticket),
        ("client_id".to_owned(), APP.to_owned()),
        ("redirect_uri".to_owned(), BACK.to_owned()),
    ]);
    let headers = HeaderMap::new();
    match kind {
        Kind::AuthCode => {
            handle_authorization_code_grant(&state, &tenant, &headers, &form, None, None).await
        }
        Kind::RefreshToken => {
            handle_refresh_token_grant(&state, &tenant, &headers, &form, None).await
        }
        Kind::DeviceCode => handle_device_code_grant(&state, &tenant, &headers, &form, None).await,
    }
    .status()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_panics_at_any_step_can_be_tried_again() {
    let lab = Lab::new().await;
    let mut lost = Vec::new();
    for kind in KINDS {
        for reading in 1.. {
            let ticket = lab.ticket(kind).await;
            lab.clock.arm(reading);
            let first = tokio::spawn(redeem(lab.state.clone(), kind, ticket.clone())).await;
            lab.clock.arm(0);
            match first {
                Ok(status) => {
                    assert_eq!(status, StatusCode::OK, "{kind:?}");
                    assert!(reading > 2, "{kind:?} hardly read the clock");
                    break;
                }
                Err(error) => assert!(error.is_panic()),
            }
            let second = redeem(lab.state.clone(), kind, ticket).await;
            if second != StatusCode::OK {
                lost.push(format!("{kind:?} after a panic at clock reading {reading}"));
            }
        }
    }
    assert!(lost.is_empty(), "can't be tried again: {lost:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_or_token_still_works_only_once_when_two_requests_race() {
    let lab = Lab::new().await;
    for kind in KINDS {
        for _ in 0..20 {
            let ticket = lab.ticket(kind).await;
            let [one, two] =
                [(); 2].map(|()| tokio::spawn(redeem(lab.state.clone(), kind, ticket.clone())));
            let answers = [one.await.unwrap(), two.await.unwrap()];
            let given = answers.iter().filter(|&&s| s == StatusCode::OK).count();
            assert_eq!(given, 1, "{kind:?}: {answers:?}");
            assert_eq!(
                redeem(lab.state.clone(), kind, ticket).await,
                StatusCode::BAD_REQUEST
            );
        }
    }
}
