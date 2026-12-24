//! The two-step recovery code on the Klavidor API: made when the authenticator is confirmed, shown
//! to a signed-in device, and entered as the second step, which switches every method off.

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{
    App, Client, PASSWORD, Reply, Req, Session, b64, register_and_sign_in, sign_in_reply,
    test_device, totp_now, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{TwoStepRuntime, two_step_router};
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::two_step::TwoStepSettings;
use kemlock_domain::UserId;
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::Duration;

const EMAIL: &str = "sam@example.org";
const CODE: &str = "/kem/v1/account/two-factor/recovery-code";
const RECOVER: &str = "/kem/v1/auth/two-factor/recovery";

struct Rig {
    app: App,
    router: Router,
    devices: AtomicUsize,
}

fn rig() -> Rig {
    rig_on(App::new(true))
}

fn rig_on(app: App) -> Rig {
    let runtime = TwoStepRuntime {
        challenges: FakePasskeys::default(),
        notices: Notices::logging(),
        settings: TwoStepSettings::default(),
    };
    let router = app
        .router
        .clone()
        .merge(two_step_router(app.api.clone(), runtime));
    Rig {
        app,
        router,
        devices: AtomicUsize::new(0),
    }
}

impl Rig {
    /// A device with an address of its own, so the per-address limits of one test don't add up.
    fn device(&self) -> Client {
        let n = self.devices.fetch_add(1, Ordering::Relaxed);
        let mut client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        client.peer = Some(SocketAddr::from((
            [10, 3, 0, u8::try_from(n % 250).unwrap_or(0) + 1],
            40_000,
        )));
        client
    }

    /// An account with an authenticator app turned on through the API's own two calls: its first
    /// device, that device's session and the app's secret.
    async fn account_with_authenticator(&self) -> (Client, Session, String) {
        let first = self.device();
        let session = register_and_sign_in(&first, EMAIL).await;
        let enrol = first
            .send(
                "POST",
                "/kem/v1/account/two-factor/totp",
                Req {
                    access_token: Some(&session.access_token),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
        let secret = enrol.json()["secret"]
            .as_str()
            .expect("a secret")
            .to_owned();
        let proof = password_proof(&first, &PASSWORD, true).await;
        let confirmed = first
            .post_authed(
                "/kem/v1/account/two-factor/totp/confirm",
                &session.access_token,
                json!({"code": totp_now(&self.app, &secret), "proof": proof}),
            )
            .await;
        assert_eq!(confirmed.status, StatusCode::NO_CONTENT);
        (first, session, secret)
    }

    /// A new device that signed in with the password and was asked for its second step.
    async fn asked(&self) -> (Client, Value) {
        let device = self.device();
        let first = sign_in_reply(&device, EMAIL, test_device()).await;
        assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
        let first = first.json();
        assert_eq!(first["status"], "two_factor_required");
        (device, first["challenge"].clone())
    }
}

/// Asks for the code; the account's proof is not the recovery code (that is for sign-in).
async fn recovery_code(client: &Client, session: &Session, proof: Option<&str>) -> Reply {
    let body = proof.map_or_else(|| json!({}), |proof| json!({"proof": proof}));
    client.post_authed(CODE, &session.access_token, body).await
}

/// The master password as a fresh proof: the two OPAQUE messages of a new login with the same
/// device key, as `{"password": {...}}`.
async fn password_proof(client: &Client, password: &[u8; 32], finalize: bool) -> Value {
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(password).expect("client login start");
    let started = client
        .post(
            "/kem/v1/auth/opaque/start",
            json!({"email": EMAIL, "request": b64(&request)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let finalization = if finalize {
        let response = unb64(started["response"].as_str().expect("response"));
        kemlock_crypto::opaque::client_login_finish(state, password, &response)
            .expect("client login finish")
            .0
    } else {
        vec![9u8; 64]
    };
    json!({"password": {"loginState": started["loginState"], "finalization": b64(&finalization)}})
}

/// Asks for the code with a proof of any kind.
async fn recovery_code_with(client: &Client, session: &Session, proof: Value) -> Reply {
    client
        .post_authed(CODE, &session.access_token, json!({"proof": proof}))
        .await
}

#[tokio::test]
async fn confirming_the_authenticator_makes_a_recovery_code_a_signed_in_device_can_read() {
    let rig = rig();
    let first = rig.device();
    let session = register_and_sign_in(&first, EMAIL).await;
    // A session alone can't read a code, or make one; and no bearer token, no answer.
    let none = recovery_code(&first, &session, None).await;
    assert_eq!(none.status, StatusCode::BAD_REQUEST, "{:?}", none.json());
    assert_eq!(
        first.post(CODE, json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );

    // Enrolling alone makes none: the code comes when the app proves it was set up.
    let enrol = first
        .send(
            "POST",
            "/kem/v1/account/two-factor/totp",
            Req {
                access_token: Some(&session.access_token),
                ..Req::default()
            },
        )
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = password_proof(&first, &PASSWORD, true).await;
    first
        .post_authed(
            "/kem/v1/account/two-factor/totp/confirm",
            &session.access_token,
            json!({"code": totp_now(&rig.app, &secret), "proof": proof}),
        )
        .await;

    // A session alone can't read it: the code proves removals and additions.
    let bare = recovery_code(&first, &session, None).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let shown = recovery_code(&first, &session, Some(&totp_now(&rig.app, &secret)))
        .await
        .json();
    let code = shown["code"].as_str().expect("a code").to_owned();
    // The recovery code is no proof that it may be shown, and an authenticator code works once.
    let by_code = recovery_code(&first, &session, Some(&code)).await;
    assert_eq!(
        by_code.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        by_code.json()
    );
    let replayed = recovery_code(&first, &session, Some(&totp_now(&rig.app, &secret))).await;
    assert_eq!(
        replayed.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replayed.json()
    );
    let code = code.as_str();
    assert_eq!(code.len(), 32, "{code}");
    assert!(
        code.bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)),
        "{code}"
    );
}

#[tokio::test]
async fn the_recovery_code_answers_the_second_step_switches_the_methods_off_and_is_spent() {
    let rig = rig();
    let (first, session, secret) = rig.account_with_authenticator().await;
    let code = recovery_code(&first, &session, Some(&totp_now(&rig.app, &secret)))
        .await
        .json()["code"]
        .as_str()
        .expect("a code")
        .to_owned();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    assert_eq!(rig.app.store.two_factor_of(user).len(), 1);

    let (device, challenge) = rig.asked().await;
    // Another device key can't use the challenge; a wrong code changes nothing.
    let thief = rig.device();
    let stolen = thief
        .post(RECOVER, json!({"challenge": challenge, "code": code}))
        .await;
    assert_eq!(stolen.status, StatusCode::UNAUTHORIZED);
    let wrong = device
        .post(
            RECOVER,
            json!({"challenge": challenge, "code": "A".repeat(32)}),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{:?}", wrong.json());
    assert_eq!(rig.app.store.two_factor_of(user).len(), 1);

    // Spaces and case don't matter.
    let typed = format!("{} {}", code[..12].to_lowercase(), &code[12..]);
    let signed = device
        .post(RECOVER, json!({"challenge": challenge, "code": typed}))
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let second = Session::from_tokens(&signed.json());
    assert_eq!(second.user_id, session.user_id);
    assert!(rig.app.store.two_factor_of(user).is_empty());

    // The code is spent, and the password alone signs in now.
    let replay = device
        .post(RECOVER, json!({"challenge": challenge, "code": code}))
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
    // A session alone still reads nothing; the password makes a new code, not the spent one.
    let bare = recovery_code(&device, &second, None).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let fresh = recovery_code_with(&device, &second, proof).await;
    assert_eq!(fresh.status, StatusCode::OK, "{:?}", fresh.json());
    assert_ne!(fresh.json()["code"], json!(code));
    assert!(fresh.json()["code"].is_string());
    let again = sign_in_reply(&rig.device(), EMAIL, test_device()).await;
    assert_eq!(again.json()["status"], "signed_in");
}

#[tokio::test]
async fn a_code_made_before_any_step_is_replaced_when_the_first_step_turns_on() {
    let rig = rig();
    let device = rig.device();
    let session = register_and_sign_in(&device, EMAIL).await;

    // With no second step on, the master password alone makes a code, and the ask is logged.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let made = recovery_code_with(&device, &session, proof).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    let early = made.json()["code"].as_str().expect("a code").to_owned();
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .any(|e| e.action == "account.recovery_code_made")
    );

    // Turning the authenticator on makes a new code: the early one proves nothing.
    let enrol = device
        .send(
            "POST",
            "/kem/v1/account/two-factor/totp",
            Req {
                access_token: Some(&session.access_token),
                ..Req::default()
            },
        )
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = password_proof(&device, &PASSWORD, true).await;
    let confirmed = device
        .post_authed(
            "/kem/v1/account/two-factor/totp/confirm",
            &session.access_token,
            json!({"code": totp_now(&rig.app, &secret), "proof": proof}),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::NO_CONTENT);
    let shown = recovery_code(&device, &session, Some(&totp_now(&rig.app, &secret)))
        .await
        .json();
    let late = shown["code"].as_str().expect("a code").to_owned();
    assert_ne!(late, early, "the code of the open account is replaced");
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .any(|e| e.action == "account.recovery_code_shown")
    );
}

#[tokio::test]
async fn the_master_password_shows_the_recovery_code_and_makes_one_on_the_first_ask() {
    let rig = rig();
    let device = rig.device();
    let session = register_and_sign_in(&device, EMAIL).await;
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    assert!(
        rig.app.store.two_factor_of(user).is_empty(),
        "no second step"
    );

    // No mail, no authenticator, no key: the password is the proof, and the account has no code
    // yet, so one is made.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let made = recovery_code_with(&device, &session, proof).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    let code = made.json()["code"].as_str().expect("a code").to_owned();
    assert_eq!(code.len(), 32, "{code}");

    // The next ask shows the same code, on another fresh password proof.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let again = recovery_code_with(&device, &session, proof).await;
    assert_eq!(again.json()["code"], json!(code));

    // A wrong password is refused and makes nothing known.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, false).await;
    let wrong = recovery_code_with(&device, &session, proof).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{:?}", wrong.json());
    assert!(wrong.json().get("code").is_none());

    // A login state is good once: the same proof again is refused.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let first = recovery_code_with(&device, &session, proof.clone()).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    let replay = recovery_code_with(&device, &session, proof).await;
    assert_eq!(
        replay.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replay.json()
    );

    // A body that mixes the kinds of proof is not read as either.
    let mixed = recovery_code_with(
        &device,
        &session,
        json!({"password": {"loginState": "a", "finalization": "b"}, "webauthn": {}}),
    )
    .await;
    assert!(mixed.status.is_client_error(), "{:?}", mixed.status);
}

/// Keeps what it is asked to mail.
#[derive(Default)]
struct Mailbox(std::sync::Mutex<Vec<Notice>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("lock").push(notice);
        })
    }
}

#[tokio::test]
async fn making_or_showing_the_recovery_code_mails_the_owner() {
    let mailbox = std::sync::Arc::new(Mailbox::default());
    let rig = rig_on(App::mailing(true, mailbox.clone()));
    let device = rig.device();
    let session = register_and_sign_in(&device, EMAIL).await;
    let shown = || {
        mailbox
            .0
            .lock()
            .expect("lock")
            .iter()
            .filter_map(|n| match n {
                Notice::RecoveryCodeShown(s) => Some(s.clone()),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert!(shown().is_empty());

    // The account has no code, so the first ask makes one, and the mail says so.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let made = recovery_code_with(&device, &session, proof).await;
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.json());
    let notices = shown();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].to.as_str(), EMAIL);
    assert!(notices[0].made);

    // The next ask shows it as it is.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, true).await;
    let again = recovery_code_with(&device, &session, proof).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.json());
    let notices = shown();
    assert_eq!(notices.len(), 2);
    assert!(!notices[1].made);

    // A refused ask mails nothing.
    rig.app.clock.advance(Duration::minutes(2));
    let proof = password_proof(&device, &PASSWORD, false).await;
    let wrong = recovery_code_with(&device, &session, proof).await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    assert_eq!(shown().len(), 2);
}
