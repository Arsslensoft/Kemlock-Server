//! The emailed-code second step through the router, in-process, with a real DPoP client and a
//! pretend mail sender. The setups are rows written the way the server stores them
//! (JSON, sealed). YubiKey OTPs and Duo are gone: their routes answer 404, and a row left from
//! before is on but never offered at sign-in.

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{
    App, Client, Reply, Req, Session, b64, register_and_sign_in, sign_in_reply, test_device, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{
    PasskeyRuntime, TwoStepApiDoc, TwoStepRuntime, passkeys_router, two_step_router,
};
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::ports::{Clock, SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo};
use kemlock_app::sealed::PURPOSE_TOTP;
use kemlock_app::two_step::{
    MailReady, PURPOSE_DUO, PURPOSE_EMAIL, PURPOSE_YUBIKEY, RecoveryCodeRepo, TwoStepSettings,
};
use kemlock_domain::UserId;
use kemlock_domain::privacy::SignInOutcome;
use kemlock_domain::unlock::ApprovalId;
use kemlock_identity::WebAuthnRp;
use kemlock_identity::authenticator::SoftwareAuthenticator;
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use utoipa::OpenApi;

const EMAIL: &str = "sam@example.org";

/// What was mailed: setup and sign-in codes, proofs for turning a step off, and the notices that a
/// step changed (method, on).
#[derive(Clone, Default)]
struct Mailbox(
    Arc<Mutex<Vec<(String, String)>>>,
    Arc<Mutex<Vec<String>>>,
    Arc<Mutex<Vec<(&'static str, bool)>>>,
);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            match notice {
                Notice::TwoStepCode(code) => self
                    .0
                    .lock()
                    .expect("the lock")
                    .push((code.to.as_str().to_owned(), code.code.clone())),
                Notice::ProtectedAction(p) => self.1.lock().expect("the lock").push(p.code.clone()),
                Notice::TwoStepChanged(c) => {
                    self.2.lock().expect("the lock").push((c.method, c.on));
                }
                _ => {}
            }
        })
    }
}

impl Mailbox {
    fn last(&self) -> (String, String) {
        self.0
            .lock()
            .expect("the lock")
            .last()
            .cloned()
            .expect("a code was mailed")
    }

    fn last_proof(&self) -> String {
        self.1
            .lock()
            .expect("the lock")
            .last()
            .cloned()
            .expect("a proof was mailed")
    }

    fn changes(&self) -> Vec<(&'static str, bool)> {
        self.2.lock().expect("the lock").clone()
    }

    fn count(&self) -> usize {
        self.0.lock().expect("the lock").len()
    }
}

/// An outbox whose mail can be switched on and off, as SMTP saved in the admin console is.
#[derive(Clone)]
struct Switchable(Mailbox, Arc<AtomicBool>);

impl Outbox for Switchable {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        self.0.deliver(notice)
    }

    fn sends_mail(&self) -> bool {
        self.1.load(Ordering::Relaxed)
    }
}

struct Rig {
    app: App,
    router: Router,
    mailbox: Mailbox,
    calls: AtomicUsize,
}

fn rig() -> Rig {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let runtime = TwoStepRuntime {
        challenges: FakePasskeys::default(),
        notices: Notices::with_outbox(Arc::new(mailbox.clone())),
        settings: TwoStepSettings {
            email_enabled: true,
            ..TwoStepSettings::default()
        },
    };
    let router = app
        .router
        .clone()
        .merge(two_step_router(app.api.clone(), runtime));
    Rig {
        app,
        router,
        mailbox,
        calls: AtomicUsize::new(0),
    }
}

impl Rig {
    fn device(&self) -> Client {
        Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        )
    }

    /// One request from an address of its own, so the per-address limits of one test don't add up.
    async fn call(&self, client: &Client, uri: &str, body: Value) -> Reply {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let peer = SocketAddr::from((
            [
                10,
                2,
                u8::try_from(n / 250).unwrap_or(0),
                u8::try_from(n % 250).unwrap_or(0) + 1,
            ],
            40_000,
        ));
        client
            .send(
                "POST",
                uri,
                Req {
                    body: Some(body),
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await
    }

    /// The account, signed in on a first device, with the method set up as the server stores it.
    async fn account_with(&self, method: TwoFactorMethod, purpose: &str, json: &str) -> Session {
        let first = self.device();
        let session = register_and_sign_in(&first, EMAIL).await;
        let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
        self.app
            .store
            .put(&TwoFactor {
                user,
                method,
                sealed_secret: self.app.crypto.seal(purpose, json.as_bytes()),
                enabled: true,
                created_at: self.app.clock.now(),
            })
            .await
            .expect("the row is stored");
        session
    }

    /// A new device that signed in with the password and was asked for its second step: the
    /// device and the challenge.
    async fn asked(&self, methods: Value) -> (Client, Value) {
        let device = self.device();
        let first = sign_in_reply(&device, EMAIL, test_device()).await;
        assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
        let first = first.json();
        assert_eq!(first["status"], "two_factor_required");
        assert_eq!(first["methods"], methods);
        (device, first["challenge"].clone())
    }
}

#[tokio::test]
async fn an_emailed_code_answers_the_second_step() {
    let rig = rig();
    let first = rig
        .account_with(
            TwoFactorMethod::Email,
            PURPOSE_EMAIL,
            r#"{"email":"old.address@example.org","last_token":null,"token_sent":1700000000,"attempts":0}"#,
        )
        .await;
    let (device, challenge) = rig.asked(json!(["email"])).await;

    let sent = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email/send",
            json!({"challenge": challenge}),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);
    let (to, code) = rig.mailbox.last();
    assert_eq!(to, "old.address@example.org");

    // Another device key can't use the challenge, nor a made-up challenge anything.
    let thief = rig.device();
    let stolen = rig
        .call(
            &thief,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(stolen.status, StatusCode::UNAUTHORIZED);

    let wrong = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": "wrong!"}),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{:?}", wrong.json());
    let signed = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let second = Session::from_tokens(&signed.json());
    assert_eq!(second.user_id, first.user_id);
    assert_ne!(second.device_id, first.device_id);
    // A code is good once.
    let replay = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn codes_are_not_mailed_without_limit() {
    let rig = rig();
    rig.account_with(
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let (device, challenge) = rig.asked(json!(["email"])).await;
    let mut last = StatusCode::NO_CONTENT;
    for _ in 0..40 {
        last = rig
            .call(
                &device,
                "/kem/v1/auth/two-factor/email/send",
                json!({"challenge": challenge}),
            )
            .await
            .status;
        if last == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    assert!(rig.mailbox.count() < 40);
}

#[tokio::test]
async fn wrong_answers_count_against_the_account_and_slow_it_down() {
    let rig = rig();
    rig.account_with(
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let (device, challenge) = rig.asked(json!(["email"])).await;
    let sent = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email/send",
            json!({"challenge": challenge}),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);
    let (_, code) = rig.mailbox.last();
    for _ in 0..5 {
        let reply = rig
            .call(
                &device,
                "/kem/v1/auth/two-factor/email",
                json!({"challenge": challenge, "code": "wrong!"}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    // The sixth is turned away before it is looked at, whatever the code.
    let blocked = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(blocked.status, StatusCode::TOO_MANY_REQUESTS);
}

const LIST: &str = "/kem/v1/account/two-step";

#[tokio::test]
async fn the_account_lists_its_own_second_steps() {
    let rig = rig();
    let device = rig.device();
    let session = register_and_sign_in(&device, EMAIL).await;
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));

    // No bearer token, no answer; with one, an account without a second step lists none.
    assert_eq!(device.get(LIST).await.status, StatusCode::UNAUTHORIZED);
    let none = device.get_authed(LIST, &session.access_token).await;
    assert_eq!(none.status, StatusCode::OK, "{:?}", none.json());
    assert_eq!(none.json(), json!({"methods": [], "recoveryCodes": false}));

    // An email step that is on, and a leftover YubiKey row that is off.
    for (method, purpose, enabled, row) in [
        (
            TwoFactorMethod::Email,
            PURPOSE_EMAIL,
            true,
            r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
        ),
        (
            TwoFactorMethod::YubiKey,
            PURPOSE_YUBIKEY,
            false,
            r#"{"keys":["cccccccccccc"],"nfc":false}"#,
        ),
    ] {
        rig.app
            .store
            .put(&TwoFactor {
                user,
                method,
                sealed_secret: rig.app.crypto.seal(purpose, row.as_bytes()),
                enabled,
                created_at: rig.app.clock.now(),
            })
            .await
            .expect("the row is stored");
    }
    let listed = device.get_authed(LIST, &session.access_token).await;
    assert_eq!(listed.status, StatusCode::OK, "{:?}", listed.json());
    assert_eq!(
        listed.json(),
        json!({
            "methods": [
                {"method": "email", "enabled": true},
                {"method": "yubikey", "enabled": false},
            ],
            "recoveryCodes": false,
        })
    );
    let body = String::from_utf8_lossy(&listed.body).into_owned();
    assert!(!body.contains("a@b.example"), "no secret is listed");

    // The recovery code shows as held, not as its text.
    rig.app
        .store
        .put_recovery_code_if_absent(user, b"sealed", rig.app.clock.now())
        .await
        .expect("the code is stored");
    let held = device.get_authed(LIST, &session.access_token).await;
    assert_eq!(held.json()["recoveryCodes"], true);

    // Another account sees only its own.
    let other_device = rig.device();
    let other = register_and_sign_in(&other_device, "other@example.org").await;
    let theirs = other_device.get_authed(LIST, &other.access_token).await;
    assert_eq!(
        theirs.json(),
        json!({"methods": [], "recoveryCodes": false})
    );
}

#[tokio::test]
async fn the_emailed_code_is_offered_while_the_mailer_is_set_up() {
    let mailbox = Mailbox::default();
    let mailing = Arc::new(AtomicBool::new(false));
    let outbox = Switchable(mailbox.clone(), mailing.clone());
    let app = App::mailing(true, Arc::new(outbox.clone()));
    let notices = Notices::with_outbox(Arc::new(outbox));
    let runtime = TwoStepRuntime {
        challenges: FakePasskeys::default(),
        notices: notices.clone(),
        // No `KEMLOCK_EMAIL_2FA`: the offer follows the mailer.
        settings: TwoStepSettings {
            email_follows_mailer: true,
            email_mail: MailReady::of(&notices),
            ..TwoStepSettings::default()
        },
    };
    let router = app
        .router
        .clone()
        .merge(two_step_router(app.api.clone(), runtime));
    let device = Client::new(router, app.clock.clone(), DpopSigner::es256());
    let session = register_and_sign_in(&device, EMAIL).await;
    let offered = |reply: Reply| reply.json()["emailOffered"].clone();

    // The server starts with no SMTP: nothing is offered, and a setup is refused.
    let off = device.get_authed(SETUP, &session.access_token).await;
    assert_eq!(off.status, StatusCode::OK, "{:?}", off.json());
    assert_eq!(offered(off), json!(false));

    // SMTP saved in the admin console afterwards turns it on, with no restart.
    mailing.store(true, Ordering::Relaxed);
    let on = device.get_authed(SETUP, &session.access_token).await;
    assert_eq!(offered(on), json!(true));

    // And taking it away turns it off again.
    mailing.store(false, Ordering::Relaxed);
    let off = device.get_authed(SETUP, &session.access_token).await;
    assert_eq!(offered(off), json!(false));
}

#[tokio::test]
async fn reading_the_second_steps_does_not_spend_the_sign_in_budget() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    // The web reads both on every tab return; from one address that is far more than the 10 a
    // minute sign-ins get, and none of it may be refused.
    for round in 0..20 {
        for uri in [LIST, SETUP] {
            let read = device.get_authed(uri, &session.access_token).await;
            assert_eq!(read.status, StatusCode::OK, "{uri} #{round}");
        }
    }
}

#[tokio::test]
async fn the_routes_are_in_the_openapi_document() {
    let doc = serde_json::to_value(TwoStepApiDoc::openapi()).expect("serialises");
    for path in [
        "/kem/v1/auth/two-factor/email/send",
        "/kem/v1/auth/two-factor/email",
    ] {
        assert!(doc["paths"][path]["post"].is_object(), "{path}");
    }
    for path in [
        "/kem/v1/auth/two-factor/yubikey",
        "/kem/v1/auth/two-factor/duo",
        "/kem/v1/auth/two-factor/duo/start",
    ] {
        assert!(doc["paths"][path].is_null(), "{path} is gone");
    }
    assert!(doc["paths"]["/kem/v1/account/two-step"]["get"].is_object());
    assert!(doc["paths"]["/kem/v1/account/two-factor/totp"]["delete"].is_object());
}

// ---------------------------------------------------------------------------------------------
// Setting a second step up, and turning it off, from a signed-in device.

const FACTOR: &str = "/kem/v1/account/two-factor";
const SETUP: &str = "/kem/v1/account/two-step/setup";

impl Rig {
    /// A signed-in call from an address of its own.
    async fn authed(
        &self,
        client: &Client,
        method: &str,
        uri: &str,
        token: &str,
        body: Option<Value>,
    ) -> Reply {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let peer = SocketAddr::from((
            [
                10,
                3,
                u8::try_from(n / 250).unwrap_or(0),
                u8::try_from(n % 250).unwrap_or(0) + 1,
            ],
            40_000,
        ));
        client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(token),
                    body,
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await
    }

    /// An account with no second step, signed in.
    async fn plain(&self) -> (Client, Session) {
        let device = self.device();
        let session = register_and_sign_in(&device, EMAIL).await;
        (device, session)
    }

    fn actions(&self) -> Vec<&'static str> {
        self.app.store.events().iter().map(|e| e.action).collect()
    }
}

#[tokio::test]
async fn the_setup_read_says_what_is_set_up_and_what_the_server_offers() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    assert_eq!(device.get(SETUP).await.status, StatusCode::UNAUTHORIZED);
    let shown = rig
        .authed(&device, "GET", SETUP, &session.access_token, None)
        .await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    assert_eq!(shown.json(), json!({"email": null, "emailOffered": true}));
    // Only the emailed code is read: the YubiKey and Duo fields are gone.
    let body = shown.json();
    let keys = body.as_object().expect("an object");
    for gone in ["yubikey", "yubikeyOffered", "duo", "duoServerKeys"] {
        assert!(!keys.contains_key(gone), "{gone} is no longer answered");
    }
    assert_eq!(keys.len(), 2);
}

#[tokio::test]
async fn an_emailed_code_is_set_up_with_the_code_and_turned_off_only_with_a_proof() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let uri = format!("{FACTOR}/email");
    let confirm = format!("{uri}/confirm");

    // A wrong code does not turn it on.
    let begun = rig
        .authed(
            &device,
            "POST",
            &uri,
            token,
            Some(json!({"address": "mfa@example.org"})),
        )
        .await;
    assert_eq!(begun.status, StatusCode::NO_CONTENT);
    let wrong = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"address": "mfa@example.org", "code": "nope"})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.problem(), "code-wrong");

    let (_, code) = rig.mailbox.last();
    // Turning on the first step takes a fresh proof too: the master password, with none on yet.
    let bare = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"address": "mfa@example.org", "code": code})),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    assert!(rig.mailbox.changes().is_empty());
    let proof = common::password_proof(&device, EMAIL).await;
    let confirmed = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"address": "mfa@example.org", "code": code, "proof": proof})),
        )
        .await;
    assert_eq!(
        confirmed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        confirmed.json()
    );
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], "mfa@example.org");
    assert_eq!(rig.mailbox.changes(), vec![("email", true)]);
    assert!(rig.actions().contains(&"account.two_step_added"));

    // It can not be re-pointed while it is on, nor turned off with a session alone.
    let repoint = rig
        .authed(
            &device,
            "POST",
            &uri,
            token,
            Some(json!({"address": "thief@example.org"})),
        )
        .await;
    assert_eq!(repoint.status, StatusCode::CONFLICT);
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(
        shown.json()["email"],
        "mfa@example.org",
        "the live row is untouched"
    );
    let bare = rig.authed(&device, "DELETE", &uri, token, None).await;
    assert!(
        bare.status.is_client_error(),
        "no proof, no removal: {:?}",
        bare.status
    );
    let guess = rig
        .authed(
            &device,
            "DELETE",
            &uri,
            token,
            Some(json!({"proof": "123456"})),
        )
        .await;
    assert_eq!(guess.status, StatusCode::BAD_REQUEST);
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], "mfa@example.org");

    // With the mailed code it goes, once.
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT, "{:?}", asked.json());
    let proof = rig.mailbox.last_proof();
    let off = rig
        .authed(
            &device,
            "DELETE",
            &uri,
            token,
            Some(json!({"proof": proof})),
        )
        .await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{:?}", off.json());
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], Value::Null);
    assert_eq!(
        rig.mailbox.changes(),
        vec![("email", true), ("email", false)]
    );
    assert!(rig.actions().contains(&"account.two_step_removed"));
    let again = rig
        .authed(
            &device,
            "DELETE",
            &uri,
            token,
            Some(json!({"proof": proof})),
        )
        .await;
    assert_eq!(
        again.status,
        StatusCode::BAD_REQUEST,
        "a proof is good once"
    );
}

#[tokio::test]
async fn a_second_step_beside_another_needs_a_proof_and_a_method_is_not_replaced() {
    let rig = rig();
    rig.account_with(
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old.address@example.org","last_token":null,"token_sent":1700000000,"attempts":0}"#,
    )
    .await;
    // Another device of the same account: the password, then the emailed code.
    let (device, challenge) = rig.asked(json!(["email"])).await;
    let sent = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email/send",
            json!({"challenge": challenge}),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);
    let (_, code) = rig.mailbox.last();
    let signed = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let session = Session::from_tokens(&signed.json());
    let token = session.access_token.as_str();
    // The authenticator app is a second method: without a proof it is refused; the emailed code is
    // on, so pointing it elsewhere is refused (409) even then.
    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let refused = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/totp/confirm"),
            token,
            Some(json!({"code": common::totp_now(&rig.app, &secret)})),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    let repoint = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email"),
            token,
            Some(json!({"address": "thief@example.org"})),
        )
        .await;
    assert_eq!(repoint.status, StatusCode::CONFLICT, "{:?}", repoint.json());
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(
        shown.json()["email"],
        "old.address@example.org",
        "replacing was refused"
    );
    let listed = rig.authed(&device, "GET", LIST, token, None).await;
    assert!(
        !listed.json()["methods"].as_array().is_some_and(|m| m
            .iter()
            .any(|e| e["method"] == "totp" && e["enabled"] == true)),
        "no authenticator app without a proof: {:?}",
        listed.json()
    );
}

#[tokio::test]
async fn the_emailed_code_needs_a_proof_when_another_step_came_on_in_between() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let begun = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email"),
            token,
            Some(json!({"address": "mfa@example.org"})),
        )
        .await;
    assert_eq!(begun.status, StatusCode::NO_CONTENT);
    let (_, code) = rig.mailbox.last();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::YubiKey,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_YUBIKEY, br#"{"keys":["cccccccccccc"],"nfc":false}"#),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");
    let confirmed = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email/confirm"),
            token,
            Some(json!({"address": "mfa@example.org", "code": code})),
        )
        .await;
    assert_eq!(
        confirmed.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        confirmed.json()
    );
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], Value::Null);
}

#[tokio::test]
async fn at_most_five_setup_codes_are_mailed_in_a_while() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let uri = format!("{FACTOR}/email");
    for n in 0..5 {
        let begun = rig
            .authed(
                &device,
                "POST",
                &uri,
                &session.access_token,
                Some(json!({"address": "mfa@example.org"})),
            )
            .await;
        assert_eq!(begun.status, StatusCode::NO_CONTENT, "code {n}");
    }
    let sixth = rig
        .authed(
            &device,
            "POST",
            &uri,
            &session.access_token,
            Some(json!({"address": "mfa@example.org"})),
        )
        .await;
    assert_eq!(sixth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rig.mailbox.count(), 5);
}

#[tokio::test]
async fn the_new_routes_are_in_the_openapi_document() {
    let doc = serde_json::to_value(TwoStepApiDoc::openapi()).expect("serialises");
    for (path, method) in [
        ("/kem/v1/account/two-step/setup", "get"),
        ("/kem/v1/account/two-factor/proof", "post"),
        ("/kem/v1/account/two-factor/email", "post"),
        ("/kem/v1/account/two-factor/email", "delete"),
        ("/kem/v1/account/two-factor/email/confirm", "post"),
    ] {
        assert!(doc["paths"][path][method].is_object(), "{method} {path}");
    }
    for path in [
        "/kem/v1/account/two-factor/yubikey",
        "/kem/v1/account/two-factor/duo",
    ] {
        assert!(doc["paths"][path].is_null(), "{path} is gone");
    }
}

#[tokio::test]
async fn a_second_step_is_added_beside_another_after_a_fresh_proof_that_works_once() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    // A YubiKey row left from before is on already: it still counts as a second step.
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::YubiKey,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_YUBIKEY, br#"{"keys":["cccccccccccc"],"nfc":false}"#),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");

    // Mailing the first code turns nothing on, so it needs no proof.
    let begun = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email"),
            token,
            Some(json!({"address": "mfa@example.org"})),
        )
        .await;
    assert_eq!(begun.status, StatusCode::NO_CONTENT, "{:?}", begun.json());
    let (_, code) = rig.mailbox.last();
    let confirm = format!("{FACTOR}/email/confirm");
    let body = |proof: Option<&str>| match proof {
        Some(proof) => json!({"address": "mfa@example.org", "code": code, "proof": proof}),
        None => json!({"address": "mfa@example.org", "code": code}),
    };

    // No proof, and a wrong one: refused, and nothing is on.
    let bare = rig
        .authed(&device, "POST", &confirm, token, Some(body(None)))
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let wrong = rig
        .authed(&device, "POST", &confirm, token, Some(body(Some("000000"))))
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], Value::Null);
    assert!(rig.mailbox.changes().is_empty());

    // The mailed proof adds it.
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT, "{:?}", asked.json());
    let proof = rig.mailbox.last_proof();
    let added = rig
        .authed(&device, "POST", &confirm, token, Some(body(Some(&proof))))
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT, "{:?}", added.json());
    let shown = rig.authed(&device, "GET", SETUP, token, None).await;
    assert_eq!(shown.json()["email"], "mfa@example.org");
    let listed = rig.authed(&device, "GET", LIST, token, None).await;
    assert!(
        listed.json()["methods"].as_array().is_some_and(|m| m
            .iter()
            .any(|e| e["method"] == "yubikey" && e["enabled"] == true)),
        "the leftover row is untouched: {:?}",
        listed.json()
    );
    assert_eq!(rig.mailbox.changes(), vec![("email", true)]);
    assert!(rig.actions().contains(&"account.two_step_added"));

    // The proof is spent: it adds nothing else (the authenticator app here), and a missing one is
    // refused too.
    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let totp_confirm = format!("{FACTOR}/totp/confirm");
    let replayed = rig
        .authed(
            &device,
            "POST",
            &totp_confirm,
            token,
            Some(json!({"code": common::totp_now(&rig.app, &secret), "proof": proof})),
        )
        .await;
    assert_eq!(
        replayed.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replayed.json()
    );
    // A fresh one adds it beside both.
    rig.app.clock.advance(time::Duration::seconds(31));
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    let added = rig
        .authed(
            &device,
            "POST",
            &totp_confirm,
            token,
            Some(json!({
                "code": common::totp_now(&rig.app, &secret),
                "proof": rig.mailbox.last_proof(),
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT, "{:?}", added.json());
    assert_eq!(rig.mailbox.changes(), vec![("email", true), ("totp", true)]);

    // A method that is on is not replaced, proof or not: it is removed first.
    let repoint = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email"),
            token,
            Some(json!({"address": "thief@example.org"})),
        )
        .await;
    assert_eq!(repoint.status, StatusCode::CONFLICT, "{:?}", repoint.json());
}

#[tokio::test]
async fn a_request_that_fails_its_own_checks_does_not_spend_the_proof() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::YubiKey,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_YUBIKEY, br#"{"keys":["cccccccccccc"],"nfc":false}"#),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    let proof = rig.mailbox.last_proof();

    // A wrong setup code fails before the proof is looked at.
    let begun = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/email"),
            token,
            Some(json!({"address": "mfa@example.org"})),
        )
        .await;
    assert_eq!(begun.status, StatusCode::NO_CONTENT);
    let (_, code) = rig.mailbox.last();
    let confirm = format!("{FACTOR}/email/confirm");
    let wrong = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"address": "mfa@example.org", "code": "nope", "proof": proof})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());
    assert_eq!(wrong.problem(), "code-wrong");

    // The proof is still good, once, for the request that is right.
    let added = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"address": "mfa@example.org", "code": code, "proof": proof})),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT, "{:?}", added.json());
}

#[tokio::test]
async fn a_wrong_totp_code_does_not_spend_the_proof() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::YubiKey,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_YUBIKEY, br#"{"keys":["cccccccccccc"],"nfc":false}"#),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");

    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    let proof = rig.mailbox.last_proof();

    // A wrong TOTP code fails before the proof is spent.
    let confirm = format!("{FACTOR}/totp/confirm");
    let wrong = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"code": "nope", "proof": proof})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());
    assert_eq!(wrong.problem(), "code-wrong");

    // The same proof still works on retry with the right TOTP code.
    let added = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({
                "code": common::totp_now(&rig.app, &secret),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT, "{:?}", added.json());
    let listed = rig
        .authed(&device, "GET", "/kem/v1/account/two-step", token, None)
        .await;
    assert!(
        listed.json()["methods"].as_array().is_some_and(|m| m
            .iter()
            .any(|e| e["method"] == "totp" && e["enabled"] == true)),
        "{:?}",
        listed.json()
    );
}

#[tokio::test]
async fn an_authenticator_app_is_added_beside_another_step_with_a_mailed_proof() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::YubiKey,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_YUBIKEY, br#"{"keys":["cccccccccccc"],"nfc":false}"#),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");
    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let confirm = format!("{FACTOR}/totp/confirm");
    let code = common::totp_now(&rig.app, &secret);

    let bare = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"code": code})),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    let added = rig
        .authed(
            &device,
            "POST",
            &confirm,
            token,
            Some(json!({"code": code, "proof": rig.mailbox.last_proof()})),
        )
        .await;
    assert_eq!(added.status, StatusCode::NO_CONTENT, "{:?}", added.json());
    let listed = rig
        .authed(&device, "GET", "/kem/v1/account/two-step", token, None)
        .await;
    assert!(
        listed.json()["methods"].as_array().is_some_and(|m| m
            .iter()
            .any(|e| e["method"] == "totp" && e["enabled"] == true)),
        "{:?}",
        listed.json()
    );
}

#[tokio::test]
async fn the_authenticator_app_is_turned_off_with_a_proof() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let totp = format!("{FACTOR}/totp");

    // Nothing to turn off is a 404, before a proof is asked.
    let none = rig
        .authed(
            &device,
            "DELETE",
            &totp,
            token,
            Some(json!({"proof": "000000"})),
        )
        .await;
    assert_eq!(none.status, StatusCode::NOT_FOUND, "{:?}", none.json());

    let enrol = rig.authed(&device, "POST", &totp, token, None).await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = common::password_proof(&device, EMAIL).await;
    let on = rig
        .authed(
            &device,
            "POST",
            &format!("{totp}/confirm"),
            token,
            Some(json!({"code": common::totp_now(&rig.app, &secret), "proof": proof})),
        )
        .await;
    assert_eq!(on.status, StatusCode::NO_CONTENT, "{:?}", on.json());

    // A wrong proof leaves it on.
    let wrong = rig
        .authed(
            &device,
            "DELETE",
            &totp,
            token,
            Some(json!({"proof": "not-a-code"})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());
    let listed = rig
        .authed(&device, "GET", "/kem/v1/account/two-step", token, None)
        .await;
    assert!(
        listed.json()["methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|e| e["method"] == "totp"))
    );

    // A mailed code is the proof; the row goes, the change is recorded and announced.
    let asked = rig
        .authed(&device, "POST", &format!("{FACTOR}/proof"), token, None)
        .await;
    assert_eq!(asked.status, StatusCode::NO_CONTENT);
    let off = rig
        .authed(
            &device,
            "DELETE",
            &totp,
            token,
            Some(json!({"proof": rig.mailbox.last_proof()})),
        )
        .await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{:?}", off.json());
    let listed = rig
        .authed(&device, "GET", "/kem/v1/account/two-step", token, None)
        .await;
    assert!(
        !listed.json()["methods"]
            .as_array()
            .is_some_and(|m| m.iter().any(|e| e["method"] == "totp"))
    );
    assert!(rig.actions().contains(&"account.two_step_removed"));
    assert!(rig.mailbox.changes().contains(&("totp", false)));
}

// ---------------------------------------------------------------------------------------------
// YubiKey OTP and Duo are gone: no routes, no setup fields, and a row left from before is on but
// never offered.

impl Rig {
    /// A row of `method` for `user`, as an older server left it.
    async fn seed(
        &self,
        user: UserId,
        method: TwoFactorMethod,
        purpose: &str,
        json: &str,
        enabled: bool,
    ) {
        self.app
            .store
            .put(&TwoFactor {
                user,
                method,
                sealed_secret: self.app.crypto.seal(purpose, json.as_bytes()),
                enabled,
                created_at: self.app.clock.now(),
            })
            .await
            .expect("the row is stored");
    }
}

const LEGACY_YUBIKEY: &str = r#"{"keys":["cccccccccccc"],"nfc":false}"#;
const EMAIL_ROW: &str = r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#;

#[tokio::test]
async fn the_yubikey_and_duo_routes_are_gone() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();

    // Setting up and taking off, signed in.
    for method in ["PUT", "DELETE"] {
        for uri in [format!("{FACTOR}/yubikey"), format!("{FACTOR}/duo")] {
            let gone = rig
                .authed(&device, method, &uri, token, Some(json!({})))
                .await;
            assert_eq!(gone.status, StatusCode::NOT_FOUND, "{method} {uri}");
        }
    }
    // Answering the second step, with a challenge from a sign-in that asks for one.
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.seed(user, TwoFactorMethod::Email, PURPOSE_EMAIL, EMAIL_ROW, true)
        .await;
    let (asked, challenge) = rig.asked(json!(["email"])).await;
    for uri in [
        "/kem/v1/auth/two-factor/yubikey",
        "/kem/v1/auth/two-factor/duo",
        "/kem/v1/auth/two-factor/duo/start",
    ] {
        let gone = rig
            .call(&asked, uri, json!({"challenge": challenge, "code": "x"}))
            .await;
        assert_eq!(gone.status, StatusCode::NOT_FOUND, "POST {uri}");
    }
}

#[tokio::test]
async fn a_leftover_yubikey_or_duo_row_is_never_offered_at_sign_in() {
    for (method, purpose, row) in [
        (TwoFactorMethod::YubiKey, PURPOSE_YUBIKEY, LEGACY_YUBIKEY),
        // An empty setup, as an older server kept for an account on the global Duo integration.
        (TwoFactorMethod::Duo, PURPOSE_DUO, ""),
    ] {
        // Beside an emailed code that is on, only the emailed code is listed.
        let rig = rig();
        let session = rig.account_with(method, purpose, row).await;
        let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
        // On its own, the account still owes a second step, with none to offer.
        let (_device, challenge) = rig.asked(json!([])).await;
        assert!(challenge.is_string(), "{method:?}: {challenge:?}");

        rig.seed(user, TwoFactorMethod::Email, PURPOSE_EMAIL, EMAIL_ROW, true)
            .await;
        rig.asked(json!(["email"])).await;
    }
}

#[tokio::test]
async fn the_recovery_code_is_the_way_in_when_only_a_leftover_row_is_on() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    // An authenticator app gives the account its recovery code.
    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = common::password_proof(&device, EMAIL).await;
    let on = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/totp/confirm"),
            token,
            Some(json!({"code": common::totp_now(&rig.app, &secret), "proof": proof})),
        )
        .await;
    assert_eq!(on.status, StatusCode::NO_CONTENT, "{:?}", on.json());
    let shown = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/recovery-code"),
            token,
            Some(json!({"proof": common::totp_now(&rig.app, &secret)})),
        )
        .await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    let code = shown.json()["code"].as_str().expect("a code").to_owned();

    // Leftover rows beside the app are not listed at sign-in; with the app gone, none is.
    rig.seed(
        user,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        LEGACY_YUBIKEY,
        true,
    )
    .await;
    rig.seed(user, TwoFactorMethod::Duo, PURPOSE_DUO, "", true)
        .await;
    let (_beside, _) = rig.asked(json!(["totp"])).await;
    TwoFactorRepo::remove(&rig.app.store, user, TwoFactorMethod::Totp)
        .await
        .expect("the app is removed");
    let (device, challenge) = rig.asked(json!([])).await;

    // The recovery code answers it, switches the leftover rows off with the rest, and is spent.
    let wrong = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/recovery",
            json!({"challenge": challenge, "code": "A".repeat(32)}),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED, "{:?}", wrong.json());
    let signed = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/recovery",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    assert!(rig.app.store.two_factor_of(user).is_empty());
    // Both answers are in the sign-in log, the wrong one and the one that got in.
    let logged: Vec<_> = rig
        .app
        .store
        .sign_ins()
        .into_iter()
        .filter(|row| row.method == "two-factor")
        .map(|row| row.outcome)
        .collect();
    assert_eq!(logged, [SignInOutcome::Failure, SignInOutcome::Success]);
    let again = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/recovery",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(again.status, StatusCode::UNAUTHORIZED);
    let plain = sign_in_reply(&rig.device(), EMAIL, test_device()).await;
    assert_eq!(plain.json()["status"], "signed_in", "{:?}", plain.json());
}

// ---------------------------------------------------------------------------------------------
// Approved devices inherit the approver's auth_time (no fresher than the session that approved).

fn rig_with_passkeys() -> Rig {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let runtime = TwoStepRuntime {
        challenges: FakePasskeys::default(),
        notices: Notices::with_outbox(Arc::new(mailbox.clone())),
        settings: TwoStepSettings {
            email_enabled: true,
            ..TwoStepSettings::default()
        },
    };
    let webauthn = WebAuthnRp::new(common::DOMAIN).expect("a relying party");
    let passkeys = PasskeyRuntime::new(
        FakePasskeys::default(),
        Arc::new(webauthn),
        app.store.clone(),
    );
    let router = app
        .router
        .clone()
        .merge(two_step_router(app.api.clone(), runtime))
        .merge(passkeys_router(app.api.clone(), passkeys));
    Rig {
        app,
        router,
        mailbox,
        calls: AtomicUsize::new(0),
    }
}

fn make_unprovable(rig: &Rig, session: &Session) {
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    let mut account = rig.app.store.user(user).expect("the account");
    account.opaque_record = None;
    account.wrapped_root_key = Vec::new();
    rig.app.store.put_user(account);
}

fn token_auth_time(access_token: &str) -> i64 {
    let payload = access_token.split('.').nth(1).expect("a JWT payload");
    let claims: Value = serde_json::from_slice(&unb64(payload)).expect("JSON claims");
    claims["atm"].as_i64().expect("atm claim")
}

async fn approve_new_device(
    rig: &Rig,
    open: &Client,
    open_session: &Session,
    clear_approver_auth_time: bool,
) -> (Client, Session) {
    let new_device = rig.device();
    let asked = rig
        .call(
            &new_device,
            "/kem/v1/auth/device/request",
            json!({
                "email": EMAIL,
                "publicKey": b64(&[9u8; 1600]),
                "device": {"name": "Firefox on Linux", "kind": "kemlock-web"},
            }),
        )
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{:?}", asked.json());
    let id = asked.json()["requestId"]
        .as_str()
        .expect("requestId")
        .to_owned();

    let approved = rig
        .authed(
            open,
            "POST",
            &format!("/kem/v1/devices/approvals/{id}"),
            &open_session.access_token,
            Some(json!({
                "decision": "approve",
                "sealedKey": b64(&[0x5b_u8; 1 + 1600 + 12 + 64 + 16]),
            })),
        )
        .await;
    assert_eq!(
        approved.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        approved.json()
    );

    if clear_approver_auth_time {
        let approval_id: ApprovalId = id.parse().expect("a UUID");
        let mut stored = rig
            .app
            .store
            .auth_request(approval_id)
            .expect("the request is stored");
        stored.approver_auth_time = None;
        rig.app.store.put_auth_request(stored);
    }

    let challenge = rig
        .call(
            &new_device,
            "/kem/v1/auth/device/challenge",
            json!({"requestId": id}),
        )
        .await;
    assert_eq!(challenge.status, StatusCode::OK, "{:?}", challenge.json());
    let verified = rig
        .call(
            &new_device,
            "/kem/v1/auth/device/verify",
            json!({"challenge": challenge.json()["challenge"]}),
        )
        .await;
    assert_eq!(verified.status, StatusCode::OK, "{:?}", verified.json());
    (new_device, Session::from_tokens(&verified.json()))
}

async fn try_proofless_first_passkey(rig: &Rig, client: &Client, session: &Session) -> Reply {
    let started = rig
        .authed(
            client,
            "POST",
            "/kem/v1/account/passkeys/options",
            &session.access_token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let mut auth = SoftwareAuthenticator::new("kemlock.test", common::DOMAIN);
    let credential = auth.create(&options);
    rig.authed(
        client,
        "POST",
        "/kem/v1/account/passkeys",
        &session.access_token,
        Some(json!({"name": "Laptop", "credential": credential})),
    )
    .await
}

#[tokio::test]
async fn a_stale_approver_cannot_let_an_approved_device_add_a_first_passkey() {
    let rig = rig_with_passkeys();
    let (open, open_session) = rig.plain().await;
    make_unprovable(&rig, &open_session);
    let approver_atm = token_auth_time(&open_session.access_token);

    // Ten minutes pass: refresh keeps the session alive, but its auth_time is ten minutes old.
    rig.app.clock.advance(time::Duration::minutes(10));
    let refreshed = rig
        .call(
            &open,
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": open_session.refresh_token}),
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{:?}", refreshed.json());
    let open_session = Session::from_tokens(&refreshed.json());
    assert_eq!(token_auth_time(&open_session.access_token), approver_atm);

    // The stale session approves a new device; the new device inherits the stale auth_time.
    let (approved_device, approved_session) =
        approve_new_device(&rig, &open, &open_session, false).await;
    assert_eq!(
        token_auth_time(&approved_session.access_token),
        approver_atm
    );

    // Adding the first passkey without a proof is refused with `sign-in-again`.
    let reply = try_proofless_first_passkey(&rig, &approved_device, &approved_session).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.json());
    assert_eq!(reply.problem(), "sign-in-again", "{:?}", reply.json());
}

#[tokio::test]
async fn a_pre_migration_approval_cannot_add_a_first_passkey_without_proof() {
    let rig = rig_with_passkeys();
    let (open, open_session) = rig.plain().await;
    make_unprovable(&rig, &open_session);

    // Pre-migration approval row with NULL `approver_auth_time` gets auth_time = 0 (never fresh).
    let (approved_device, approved_session) =
        approve_new_device(&rig, &open, &open_session, true).await;
    assert_eq!(token_auth_time(&approved_session.access_token), 0);

    let reply = try_proofless_first_passkey(&rig, &approved_device, &approved_session).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.json());
    assert_eq!(reply.problem(), "sign-in-again", "{:?}", reply.json());
}

#[tokio::test]
async fn a_fresh_approver_lets_an_approved_device_add_a_first_passkey() {
    let rig = rig_with_passkeys();
    let (open, open_session) = rig.plain().await;
    make_unprovable(&rig, &open_session);
    let approver_atm = token_auth_time(&open_session.access_token);

    let (approved_device, approved_session) =
        approve_new_device(&rig, &open, &open_session, false).await;
    assert_eq!(
        token_auth_time(&approved_session.access_token),
        approver_atm
    );

    let reply = try_proofless_first_passkey(&rig, &approved_device, &approved_session).await;
    assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
}

#[tokio::test]
async fn a_first_step_is_not_turned_on_without_its_recovery_code() {
    let rig = rig();
    let (device, session) = rig.plain().await;
    let token = session.access_token.as_str();
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    let enrol = rig
        .authed(&device, "POST", &format!("{FACTOR}/totp"), token, None)
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();

    rig.app.store.set_recovery_code_fails(true);
    let proof = common::password_proof(&device, EMAIL).await;
    let failed = rig
        .authed(
            &device,
            "POST",
            &format!("{FACTOR}/totp/confirm"),
            token,
            Some(json!({"code": common::totp_now(&rig.app, &secret), "proof": proof})),
        )
        .await;
    assert!(failed.status.is_server_error(), "{:?}", failed.json());
    assert!(
        rig.app
            .store
            .two_factor_of(user)
            .iter()
            .all(|row| !row.enabled),
        "the step stays off, to try again"
    );
}

// ---------------------------------------------------------------------------------------------
// The challenge's life, and what every route answers past it.

/// Every route that takes a two-step challenge, with a body it would read.
fn challenge_routes(challenge: &Value) -> [(&'static str, Value); 6] {
    [
        (
            "/kem/v1/auth/two-factor",
            json!({"challenge": challenge, "method": "totp", "code": "000000"}),
        ),
        (
            "/kem/v1/auth/two-factor/email/send",
            json!({"challenge": challenge}),
        ),
        (
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": "000000"}),
        ),
        (
            "/kem/v1/auth/two-factor/recovery",
            json!({"challenge": challenge, "code": "A".repeat(32)}),
        ),
        (
            "/kem/v1/auth/two-factor/webauthn/options",
            json!({"challenge": challenge}),
        ),
        (
            "/kem/v1/auth/two-factor/webauthn",
            json!({"challenge": challenge, "credential": {}}),
        ),
    ]
}

async fn every_route_says(rig: &Rig, device: &Client, challenge: &Value, problem: &str) {
    for (uri, body) in challenge_routes(challenge) {
        let reply = rig.call(device, uri, body).await;
        assert_eq!(
            reply.status,
            StatusCode::BAD_REQUEST,
            "{uri}: {:?}",
            reply.json()
        );
        assert_eq!(reply.problem(), problem, "{uri}: {:?}", reply.json());
    }
}

#[tokio::test]
async fn a_mailed_code_can_be_used_after_six_minutes_and_not_after_the_code_ran_out() {
    let rig = rig_with_passkeys();
    rig.account_with(
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let (device, challenge) = rig.asked(json!(["email"])).await;
    let (late_device, late_challenge) = rig.asked(json!(["email"])).await;
    let sent = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email/send",
            json!({"challenge": challenge}),
        )
        .await;
    assert_eq!(sent.status, StatusCode::NO_CONTENT);
    let (_, code) = rig.mailbox.last();

    rig.app.clock.advance(time::Duration::minutes(6));
    let signed = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": challenge, "code": code}),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());

    rig.app.clock.advance(time::Duration::minutes(14));
    every_route_says(&rig, &late_device, &late_challenge, "challenge-expired").await;
}

#[tokio::test]
async fn an_app_codes_challenge_expires_after_five_minutes_and_a_tampered_one_is_just_invalid() {
    let rig = rig_with_passkeys();
    rig.account_with(
        TwoFactorMethod::Totp,
        PURPOSE_TOTP,
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    )
    .await;
    let (device, challenge) = rig.asked(json!(["totp"])).await;

    let mut bytes = unb64(challenge.as_str().expect("a challenge"));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    every_route_says(&rig, &device, &json!(b64(&bytes)), "invalid-request").await;

    rig.app.clock.advance(time::Duration::minutes(5));
    every_route_says(&rig, &device, &challenge, "challenge-expired").await;
    // Tampering with an expired one says no more than tampering with a fresh one.
    every_route_says(&rig, &device, &json!(b64(&bytes)), "invalid-request").await;
}

#[tokio::test]
async fn a_wrong_code_after_a_right_password_says_so_and_nothing_else_changes() {
    let rig = rig();
    let session = rig
        .account_with(
            TwoFactorMethod::Email,
            PURPOSE_EMAIL,
            r#"{"email":"a@b.example","last_token":null,"token_sent":0,"attempts":0}"#,
        )
        .await;
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::Totp,
            sealed_secret: rig
                .app
                .crypto
                .seal(PURPOSE_TOTP, b"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the row is stored");

    // A wrong password is answered as before.
    let device = rig.device();
    let (_, request) =
        kemlock_crypto::opaque::client_login_start(&common::PASSWORD).expect("client login start");
    let started = rig
        .call(
            &device,
            "/kem/v1/auth/opaque/start",
            json!({"email": EMAIL, "request": b64(&request)}),
        )
        .await;
    let refused = rig
        .call(
            &device,
            "/kem/v1/auth/opaque/finish",
            json!({
                "email": EMAIL,
                "loginState": started.json()["loginState"],
                "finalization": b64(&[7; 64]),
                "device": test_device(),
            }),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refused.problem(), "unauthorized");

    let first = sign_in_reply(&device, EMAIL, test_device()).await;
    let challenge = first.json()["challenge"].clone();
    // So is a challenge somebody changed.
    let mut bytes = unb64(challenge.as_str().expect("a challenge"));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    let tampered = rig
        .call(
            &device,
            "/kem/v1/auth/two-factor/email",
            json!({"challenge": b64(&bytes), "code": "wrong!"}),
        )
        .await;
    assert_eq!(tampered.status, StatusCode::BAD_REQUEST);
    assert_eq!(tampered.problem(), "invalid-request");

    // Every route that takes a code.
    let email = "/kem/v1/auth/two-factor/email";
    let recovery = "/kem/v1/auth/two-factor/recovery";
    for (uri, body) in [
        (
            "/kem/v1/auth/two-factor",
            json!({"challenge": challenge, "method": "totp", "code": "wrong!"}),
        ),
        (email, json!({"challenge": challenge, "code": "wrong!"})),
        (
            recovery,
            json!({"challenge": challenge, "code": "A".repeat(32)}),
        ),
    ] {
        let reply = rig.call(&device, uri, body).await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(reply.problem(), "code-wrong", "{uri}");
    }
    // Another device key learns nothing of the code.
    let thief = rig.device();
    for uri in [email, recovery] {
        let reply = rig
            .call(
                &thief,
                uri,
                json!({"challenge": challenge, "code": "wrong!"}),
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{uri}");
        assert_eq!(reply.problem(), "unauthorized", "{uri}");
    }
    // Five tries are used up.
    let waiting = rig
        .call(
            &device,
            email,
            json!({"challenge": challenge, "code": "wrong!"}),
        )
        .await;
    assert_eq!(waiting.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(waiting.problem(), "rate-limited");
}
