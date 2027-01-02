//! Codes and refresh tokens work once. A sign-in uses them up last, so one that stops halfway
//! can be tried again.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use axum::body::to_bytes;
use axum::http::{HeaderMap, StatusCode};
use azguard::http::HttpState;
use azguard::http_grants::{
    handle_authorization_code_grant, handle_device_code_grant, handle_refresh_token_grant,
};
use azguard::http_guard::OwnAddress;
use azguard::seed::apply_seed_file;
use azguard::store::GuardStore;
use azguard::store_enterprise::RevocationSubject;
use azguard::store_grants::{
    AuthCodeOutcome, DevicePollOutcome, NewAuthCode, REFRESH_TOKEN_KEEP_SECS, RefreshOutcome,
};
use azuniverse_clock::Clock;
use azuniverse_runtime::exec;
use azuniverse_store::Location;
use std::collections::HashMap;
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::runtime::Handle;
use tokio::task::block_in_place;

const TID: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const APP: &str = "88888888-8888-4888-8888-888888888888";
const ALICE: &str = "33333333-3333-4333-8333-333333333333";
const BACK: &str = "http://127.0.0.1:3000/callback";
const SCOPE: &str = "openid offline_access";
const OTHER_TID: &str = "11111111-1111-4111-8111-111111111111";
const OTHER_APP: &str = "99999999-9999-4999-8999-999999999999";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SEED: &str = r#"
[[tenants]]
id = "72f988bf-86f1-41af-91ab-2d7cd011db47"
name = "contoso-local"
domain = "contoso.local"

[[tenants]]
id = "11111111-1111-4111-8111-111111111111"
name = "fabrikam-local"
domain = "fabrikam.local"

[[apps]]
tenant = "contoso-local"
client_id = "88888888-8888-4888-8888-888888888888"
display_name = "app"

[[apps]]
tenant = "contoso-local"
client_id = "99999999-9999-4999-8999-999999999999"
display_name = "other app"

[[apps]]
tenant = "fabrikam-local"
client_id = "88888888-8888-4888-8888-888888888888"
display_name = "same app, other tenant"

[[users]]
tenant = "contoso-local"
oid = "33333333-3333-4333-8333-333333333333"
upn = "alice@contoso.local"
name = "Alice Local"
"#;

type Event = Box<dyn FnOnce() + Send>;

/// Runs an event when it is read for the nth time. Every step of a sign-in reads the clock.
#[derive(Default)]
struct StepClock {
    next: Mutex<Option<(usize, Event)>>,
    ahead_secs: AtomicU64,
}

impl StepClock {
    fn at_reading(&self, nth: usize, event: impl FnOnce() + Send + 'static) {
        *self.next.lock().unwrap() = Some((nth, Box::new(event)));
    }

    fn advance(&self, secs: u64) {
        self.ahead_secs.fetch_add(secs, Ordering::SeqCst);
    }

    /// Whether the event ran. If not, it no longer will.
    fn event_ran(&self) -> bool {
        self.next.lock().unwrap().take().is_none()
    }
}

impl Clock for StepClock {
    fn now(&self) -> SystemTime {
        let due = {
            let mut next = self.next.lock().unwrap();
            if let Some((left, _)) = next.as_mut() {
                *left -= 1;
            }
            next.take_if(|(left, _)| *left == 0)
        };
        if let Some((_, event)) = due {
            event();
        }
        UNIX_EPOCH + Duration::from_secs(1_767_225_600 + self.ahead_secs.load(Ordering::SeqCst))
    }
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    AuthCode,
    RefreshToken,
    DeviceCode,
}

const KINDS: [Kind; 3] = [Kind::AuthCode, Kind::RefreshToken, Kind::DeviceCode];

async fn seed(store: &GuardStore) {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("seed.toml");
    std::fs::write(&file, SEED).expect("write seed");
    apply_seed_file(store, &file).await.expect("seed");
}

struct Lab {
    clock: Arc<StepClock>,
    state: HttpState,
}

impl Lab {
    async fn new() -> Self {
        let clock = Arc::<StepClock>::default();
        let shared: Arc<dyn Clock> = clock.clone();
        let store = GuardStore::open(Location::Memory, Arc::clone(&shared), exec::spawner())
            .await
            .expect("open");
        seed(&store).await;
        let state = HttpState {
            store,
            clock: shared,
            default_base_url: "http://127.0.0.1:10050".to_owned(),
            managed_identity_secret: None,
            managed_identity_roles: Vec::new(),
            graph_shim: false,
            faults: None,
            own_address: OwnAddress::new(false, 10050),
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
                    code_challenge: Some(CHALLENGE.to_owned()),
                    code_challenge_method: Some("S256".to_owned()),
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

/// How a request differs from the right one.
#[derive(Clone, Copy, Debug)]
enum Wrong {
    Nothing,
    Tenant,
    Field(&'static str, &'static str),
    ProvenClient,
}

async fn redeem(state: HttpState, kind: Kind, ticket: String) -> StatusCode {
    redeem_with(&state, kind, &ticket, Wrong::Nothing).await.0
}

/// Returns the status, and the error code or an empty string.
async fn redeem_with(
    state: &HttpState,
    kind: Kind,
    ticket: &str,
    wrong: Wrong,
) -> (StatusCode, String) {
    let tid = if matches!(wrong, Wrong::Tenant) {
        OTHER_TID
    } else {
        TID
    };
    let tenant = state.store.resolve_tenant(tid).await.unwrap().unwrap();
    let field = match kind {
        Kind::AuthCode => "code",
        Kind::RefreshToken => "refresh_token",
        Kind::DeviceCode => "device_code",
    };
    let mut form = HashMap::from(
        [
            (field, ticket),
            ("client_id", APP),
            ("redirect_uri", BACK),
            ("code_verifier", VERIFIER),
        ]
        .map(|(name, value)| (name.to_owned(), value.to_owned())),
    );
    if let Wrong::Field(name, value) = wrong {
        form.insert(name.to_owned(), value.to_owned());
    }
    let proven = matches!(wrong, Wrong::ProvenClient).then_some(OTHER_APP);
    let headers = HeaderMap::new();
    let answer = match kind {
        Kind::AuthCode => {
            handle_authorization_code_grant(state, &tenant, &headers, &form, None, None).await
        }
        Kind::RefreshToken => {
            handle_refresh_token_grant(state, &tenant, &headers, &form, None).await
        }
        Kind::DeviceCode => handle_device_code_grant(state, &tenant, &headers, &form, proven).await,
    };
    let status = answer.status();
    let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    (
        status,
        body["error"].as_str().unwrap_or_default().to_owned(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_that_panics_at_any_step_can_be_tried_again() {
    let lab = Lab::new().await;
    let mut lost = Vec::new();
    for kind in KINDS {
        for reading in 1.. {
            let ticket = lab.ticket(kind).await;
            lab.clock
                .at_reading(reading, || resume_unwind(Box::new("expected")));
            let first = tokio::spawn(redeem(lab.state.clone(), kind, ticket.clone())).await;
            lab.clock.event_ran();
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

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_code_or_token_is_used_up() {
    let cases = [
        (Kind::AuthCode, Wrong::Tenant),
        (Kind::AuthCode, Wrong::Field("client_id", OTHER_APP)),
        (
            Kind::AuthCode,
            Wrong::Field("redirect_uri", "http://127.0.0.1:3000/other"),
        ),
        (Kind::AuthCode, Wrong::Field("code_verifier", "")),
        (Kind::AuthCode, Wrong::Field("code_verifier", "wrong")),
        (Kind::RefreshToken, Wrong::Tenant),
        (Kind::RefreshToken, Wrong::Field("client_id", OTHER_APP)),
        (Kind::DeviceCode, Wrong::Tenant),
        (Kind::DeviceCode, Wrong::ProvenClient),
    ];
    let lab = Lab::new().await;
    for (kind, wrong) in cases {
        let ticket = lab.ticket(kind).await;
        let (status, _) = redeem_with(&lab.state, kind, &ticket, wrong).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind:?} {wrong:?}");
        let again = redeem_with(&lab.state, kind, &ticket, Wrong::Nothing).await;
        assert_eq!(again.1, "invalid_grant", "{kind:?} after {wrong:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_user_or_app_uses_the_code_or_token_up() {
    let lab = Lab::new().await;
    let store = &lab.state.store;
    let mut wrong = Vec::new();
    for (kind, deleted) in [
        (Kind::AuthCode, "user"),
        (Kind::RefreshToken, "user"),
        (Kind::RefreshToken, "app"),
        (Kind::DeviceCode, "user"),
        (Kind::DeviceCode, "app"),
    ] {
        let ticket = lab.ticket(kind).await;
        let gone = if deleted == "user" {
            store.delete_user(Some(TID), ALICE).await
        } else {
            store.delete_application(Some(TID), APP).await
        };
        assert!(gone.unwrap());
        let refused = redeem_with(&lab.state, kind, &ticket, Wrong::Nothing).await;
        seed(store).await;
        let restored = redeem_with(&lab.state, kind, &ticket, Wrong::Nothing).await;
        for (when, answer) in [("deleted", refused), ("restored", restored)] {
            if answer != (StatusCode::BAD_REQUEST, "invalid_grant".to_owned()) {
                wrong.push(format!("{kind:?}, {deleted} {when}: {answer:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn approving_a_device_code_during_a_poll_never_loses_it() {
    let lab = Lab::new().await;
    for reading in 1.. {
        let store = lab.state.store.clone();
        let issued = store.create_device_code(TID, APP, SCOPE).await.unwrap();
        lab.clock.at_reading(reading, move || {
            let approve = store.resolve_device_code(&issued.user_code, Some(ALICE));
            assert!(block_in_place(|| Handle::current().block_on(approve)).unwrap());
        });
        let poll = |state, code| tokio::spawn(redeem(state, Kind::DeviceCode, code));
        let first = poll(lab.state.clone(), issued.device_code.clone())
            .await
            .unwrap();
        if !lab.clock.event_ran() {
            assert!(reading > 2, "the poll hardly read the clock");
            break;
        }
        if first != StatusCode::OK {
            assert_eq!(first, StatusCode::BAD_REQUEST, "at clock reading {reading}");
            let second = poll(lab.state.clone(), issued.device_code).await.unwrap();
            assert_eq!(second, StatusCode::OK, "at clock reading {reading}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_during_a_refresh_stops_it() {
    let lab = Lab::new().await;
    for reading in 1.. {
        let ticket = lab.ticket(Kind::RefreshToken).await;
        lab.clock.advance(10);
        let now = lab.clock.now_millis() / 1000;
        let store = lab.state.store.clone();
        lab.clock.at_reading(reading, move || {
            let revoke = store.record_revocation(TID, RevocationSubject::Oid, ALICE, now, None);
            block_in_place(|| Handle::current().block_on(revoke)).unwrap();
        });
        let state = lab.state.clone();
        let (status, error) = tokio::spawn(async move {
            redeem_with(&state, Kind::RefreshToken, &ticket, Wrong::Nothing).await
        })
        .await
        .unwrap();
        if !lab.clock.event_ran() {
            assert_eq!(status, StatusCode::OK);
            assert!(reading > 2, "the refresh hardly read the clock");
            break;
        }
        assert_eq!(error, "interaction_required", "at clock reading {reading}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn used_refresh_tokens_are_kept_until_their_session_is_over() {
    const TTL: i64 = 3600;
    let lab = Lab::new().await;
    let store = &lab.state.store;
    let sign_in = || async {
        store
            .create_refresh_token(TID, APP, ALICE, SCOPE, TTL)
            .await
            .unwrap()
    };
    let rotate =
        |token: String| async move { store.rotate_refresh_token(&token, TTL).await.unwrap() };

    let first = sign_in().await;
    let abandoned = sign_in().await;
    let mut newest = first.clone();
    // Long after the first token has expired, its session is still in use.
    for _ in 0..60 {
        lab.clock.advance(TTL as u64);
        let RefreshOutcome::Rotated(next) = rotate(newest).await else {
            panic!("the session ended early");
        };
        newest = next.new_refresh_token;
    }
    sign_in().await;
    assert!(matches!(rotate(abandoned).await, RefreshOutcome::NotFound));
    assert!(matches!(
        rotate(first).await,
        RefreshOutcome::ReusedAndFamilyRevoked
    ));
    assert!(matches!(
        rotate(newest.clone()).await,
        RefreshOutcome::ReusedAndFamilyRevoked
    ));

    lab.clock.advance((TTL + REFRESH_TOKEN_KEEP_SECS) as u64);
    sign_in().await;
    assert!(matches!(
        rotate(newest.clone()).await,
        RefreshOutcome::ReusedAndFamilyRevoked
    ));
    lab.clock.advance(TTL as u64);
    sign_in().await;
    assert!(matches!(rotate(newest).await, RefreshOutcome::NotFound));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_stops_refresh_tokens_from_the_same_second_but_not_new_ones() {
    for (subject, id) in [
        (RevocationSubject::Oid, ALICE.to_uppercase()),
        (RevocationSubject::Appid, APP.to_owned()),
    ] {
        let lab = Lab::new().await;
        let now = lab.clock.now_millis() / 1000;
        let refresh = async |token: &str| {
            redeem_with(&lab.state, Kind::RefreshToken, token, Wrong::Nothing).await
        };
        let before = lab.ticket(Kind::RefreshToken).await;
        let revoke = lab
            .state
            .store
            .record_revocation(TID, subject, &id, now, None);
        revoke.await.unwrap();
        assert_eq!(
            refresh(&before).await.1,
            "interaction_required",
            "{subject:?}"
        );

        let after = lab.ticket(Kind::RefreshToken).await;
        assert_eq!(refresh(&after).await.0, StatusCode::OK, "{subject:?}");
    }
}

/// Each kind of new code also cleans up, because some sign-ins never ask for a refresh token.
#[tokio::test(flavor = "multi_thread")]
async fn codes_are_deleted_a_day_after_they_have_expired() {
    for trigger in [Kind::AuthCode, Kind::DeviceCode] {
        let lab = Lab::new().await;
        let store = &lab.state.store;
        let used = lab.ticket(Kind::AuthCode).await;
        let unused = lab.ticket(Kind::AuthCode).await;
        let device = lab.ticket(Kind::DeviceCode).await;
        assert_eq!(
            redeem(lab.state.clone(), Kind::AuthCode, used.clone()).await,
            200
        );

        lab.clock.advance(86_400);
        lab.ticket(trigger).await;
        let outcomes = (
            store.consume_auth_code(&used).await.unwrap(),
            store.consume_auth_code(&unused).await.unwrap(),
            store.find_device_code(&device).await.unwrap(),
        );
        assert!(
            matches!(
                outcomes,
                (
                    AuthCodeOutcome::AlreadyUsed,
                    AuthCodeOutcome::Expired,
                    DevicePollOutcome::Expired
                )
            ),
            "{trigger:?}: {outcomes:?}"
        );

        lab.clock.advance(3600);
        lab.ticket(trigger).await;
        for code in [&used, &unused] {
            let outcome = store.consume_auth_code(code).await.unwrap();
            assert!(
                matches!(outcome, AuthCodeOutcome::NotFound),
                "{trigger:?}: {outcome:?}"
            );
        }
        let outcome = store.find_device_code(&device).await.unwrap();
        assert!(
            matches!(outcome, DevicePollOutcome::NotFound),
            "{trigger:?}: {outcome:?}"
        );
    }
}
