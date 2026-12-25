//! The profile routes through the router, in-process, with a real DPoP client and real OPAQUE: the
//! name, the master password and the sign-in address, from the browser's side.
//!
//! The browser's key worker makes the new master key, the new OPAQUE record and the new wrap of the
//! root key. Here the client's half of OPAQUE is `kemlock-crypto`'s, and the wrap is a filler of the
//! right length, since the server never opens it.

mod common;

use axum::http::StatusCode;
use axum::{Extension, Router};
use common::{
    App, Client, PASSWORD, Reply, Req, Session, b64, register, register_and_sign_in,
    register_and_sign_in_with, test_device, unb64,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{ProfileApiDoc, profile_router};
use kemlock_app::federation_view::{
    BoxFut, FederationView, Resolution, SharedView, SiblingSet, VaultServers,
};
use kemlock_app::notices::{BoxFuture, Notice, Outbox};
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::profile::ProfileRepo;
use kemlock_app::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_crypto::bundle::Bundle;
use kemlock_crypto::first_password::{self, FirstPassword};
use kemlock_crypto::sig::SignerKey;
use kemlock_crypto::{kx1, sig1};
use kemlock_domain::{DeviceId, ItemId, Owner, User, UserId, UserResilience};
use serde_json::{Value, json};
use std::cell::Cell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use time::Duration;
use utoipa::OpenApi;

use common::fakes::profile::FakeProfile;

const EMAIL: &str = "sam@example.org";
const NEW_EMAIL: &str = "sam@example.com";
/// The master key of the password a person changes to.
const NEW_PASSWORD: [u8; 32] = [6u8; 32];

/// An address no other request of this run comes from: the limits that count tries per address
/// (a few sign-ins a minute) then never stop a test that signs in many times.
fn next_peer() -> SocketAddr {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    SocketAddr::from(([10, 1, (n >> 8) as u8, (n & 0xff) as u8], 5000))
}

/// The mail the server sent.
#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<Notice>>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.0.lock().expect("the lock").push(notice);
        })
    }
}

impl Mailbox {
    /// The token of the last link mailed to `to`.
    fn link_token(&self, to: &str) -> String {
        self.0
            .lock()
            .expect("the lock")
            .iter()
            .rev()
            .find_map(|notice| match notice {
                Notice::EmailChange(n) if n.to.as_str() == to => Some(n.token.clone()),
                _ => None,
            })
            .expect("a link was mailed")
    }

    /// How many links were mailed, whatever address they went to.
    fn links(&self) -> usize {
        self.0
            .lock()
            .expect("the lock")
            .iter()
            .filter(|notice| matches!(notice, Notice::EmailChange(_)))
            .count()
    }

    /// Whether `to` was told it has an account already.
    fn told_taken(&self, to: &str) -> bool {
        self.0
            .lock()
            .expect("the lock")
            .iter()
            .any(|notice| matches!(notice, Notice::EmailTaken(n) if n.to.as_str() == to))
    }

    /// Whether `old` was told that the address of the account became `new`.
    fn told_changed(&self, old: &str, new: &str) -> bool {
        self.0.lock().expect("the lock").iter().any(|notice| {
            matches!(notice, Notice::EmailChanged(n)
                if n.to.as_str() == old && n.new_address.as_str() == new)
        })
    }

    /// Whether `to` was told that the master password changed, and the other devices' fate.
    fn told_password(&self, to: &str, others_signed_out: bool) -> bool {
        self.0.lock().expect("the lock").iter().any(|notice| {
            matches!(notice, Notice::PasswordChanged(n)
                if n.to.as_str() == to && n.others_signed_out == others_signed_out)
        })
    }

    fn told_old_address(&self, old: &str, new: &str) -> bool {
        self.0.lock().expect("the lock").iter().any(|notice| {
            matches!(notice, Notice::EmailChangeRequested(n)
                if n.to.as_str() == old && n.new_address.as_str() == new)
        })
    }
}

struct Rig {
    app: App,
    router: Router,
    repo: FakeProfile,
    mailbox: Mailbox,
}

fn rig() -> Rig {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repo = FakeProfile::over(&app.store);
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), repo.clone()));
    Rig {
        app,
        router,
        repo,
        mailbox,
    }
}

struct Person {
    client: Client,
    session: Session,
    id: UserId,
    email: String,
    /// The master key of the account's password now.
    password: Cell<[u8; 32]>,
}

impl Rig {
    fn client(&self) -> Client {
        let mut client = Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        );
        client.peer = Some(next_peer());
        client
    }

    async fn person(&self, email: &str) -> Person {
        let client = self.client();
        let session = register_and_sign_in(&client, email).await;
        let id = UserId(session.user_id.parse().expect("a user id"));
        Person {
            client,
            session,
            id,
            email: email.to_owned(),
            password: Cell::new(PASSWORD),
        }
    }

    /// Both OPAQUE login messages over HTTP for `email` with `password`, as a new device. `None`
    /// when the client can't finish the exchange, which is what a wrong password usually does.
    async fn try_sign_in(&self, email: &str, password: &[u8]) -> Option<Reply> {
        let client = self.client();
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(password).expect("client login start");
        let started = client
            .post(
                "/kem/v1/auth/opaque/start",
                json!({"email": email, "request": b64(&request)}),
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let started = started.json();
        let response = unb64(started["response"].as_str().expect("response"));
        let (finalization, _session_key, _export_key) =
            kemlock_crypto::opaque::client_login_finish(state, password, &response).ok()?;
        Some(
            client
                .post(
                    "/kem/v1/auth/opaque/finish",
                    json!({
                        "email": email,
                        "loginState": started["loginState"],
                        "finalization": b64(&finalization),
                        "device": test_device(),
                    }),
                )
                .await,
        )
    }

    async fn signs_in(&self, email: &str, password: &[u8]) -> bool {
        match self.try_sign_in(email, password).await {
            Some(reply) => reply.status == StatusCode::OK,
            None => false,
        }
    }
}

impl Person {
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> Reply {
        self.client
            .send(
                method,
                uri,
                Req {
                    access_token: Some(self.session.access_token.as_str()),
                    body,
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await
    }

    /// The two OPAQUE messages of a fresh login with the account's password, as the web vault
    /// sends them to re-authenticate.
    async fn reauth_body(&self) -> Value {
        let password = self.password.get();
        let (state, request) =
            kemlock_crypto::opaque::client_login_start(&password).expect("client login start");
        let started = self
            .client
            .send(
                "POST",
                "/kem/v1/auth/opaque/start",
                Req {
                    body: Some(json!({"email": self.email, "request": b64(&request)})),
                    peer: Some(next_peer()),
                    ..Req::default()
                },
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let started = started.json();
        let response = unb64(started["response"].as_str().expect("response"));
        let (finalization, _session_key, _export_key) =
            kemlock_crypto::opaque::client_login_finish(state, &password, &response)
                .expect("client login finish");
        json!({"loginState": started["loginState"], "finalization": b64(&finalization)})
    }

    /// The `upload` of a registration of `NEW_PASSWORD` and the ticket that came with the
    /// server's first message, made for the account's own address, or for `email`.
    async fn registration(&self, email: Option<&str>) -> (String, String) {
        let (state, request) = kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD)
            .expect("client registration start");
        let mut body = json!({"request": b64(&request)});
        if let Some(email) = email {
            body["email"] = json!(email);
        }
        let reply = self
            .call("POST", "/kem/v1/account/credentials/start", Some(body))
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        let answer = reply.json();
        let response = unb64(answer["response"].as_str().expect("response"));
        let ticket = answer["ticket"].as_str().expect("a ticket").to_owned();
        let (upload, _export_key) =
            kemlock_crypto::opaque::client_registration_finish(state, &NEW_PASSWORD, &response)
                .expect("client registration finish");
        (b64(&upload), ticket)
    }

    /// The body of `PUT /account/password`, re-authenticated.
    async fn password_body(&self, sign_out_others: bool) -> Value {
        let mut body = self.reauth_body().await;
        let (upload, ticket) = self.registration(None).await;
        body["upload"] = json!(upload);
        body["ticket"] = json!(ticket);
        body["kdf"] = kdf();
        body["wrappedRootKey"] = json!(b64(&[0x44u8; WRAPPED_ROOT_KEY_LEN]));
        body["signOutOthers"] = json!(sign_out_others);
        body
    }

    /// The body of `POST /account/email`, re-authenticated.
    async fn email_body(&self, email: &str) -> Value {
        let mut body = self.reauth_body().await;
        let (upload, ticket) = self.registration(Some(email)).await;
        body["email"] = json!(email);
        body["upload"] = json!(upload);
        body["ticket"] = json!(ticket);
        body["kdf"] = kdf();
        body["wrappedRootKey"] = json!(b64(&[0x44u8; WRAPPED_ROOT_KEY_LEN]));
        body
    }
}

fn kdf() -> Value {
    json!({"memoryKib": 65536, "iterations": 3, "parallelism": 4, "salt": b64(&[8u8; 16])})
}

/// A refresh with `token`, from `client`'s device key. A plain function: a closure can't return the
/// future of a call that borrows its arguments.
async fn refresh(client: &Client, token: &str) -> Reply {
    client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": token}),
        )
        .await
}

fn actions(rig: &Rig) -> Vec<&'static str> {
    rig.app.store.events().iter().map(|e| e.action).collect()
}

// ---- the profile and the name ----

#[tokio::test]
async fn the_profile_is_shown_and_the_name_changes() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;

    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    assert!(shown.header("dpop-nonce").is_some());
    let profile = shown.json();
    assert_eq!(profile["userId"], sam.session.user_id);
    assert_eq!(profile["email"], EMAIL);
    assert_eq!(profile["name"], "Sam");
    assert_eq!(profile["sso"], false);
    assert_eq!(profile["hasPassword"], true);
    assert_eq!(profile["twoStep"], false);
    assert_eq!(profile["mail"], true);
    assert!(profile["pendingEmail"].is_null());

    let renamed = sam
        .call(
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"name": "  Sam Rivera "})),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK, "{:?}", renamed.json());
    assert_eq!(renamed.json()["name"], "Sam Rivera");
    let again = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(again.json()["name"], "Sam Rivera");

    let cleared = sam
        .call(
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"name": ""})),
        )
        .await;
    assert_eq!(cleared.status, StatusCode::OK);
    assert!(cleared.json()["name"].is_null());
    assert!(actions(&rig).contains(&"account.name_changed"));
}

#[tokio::test]
async fn a_name_that_is_too_long_is_refused_and_a_stranger_is_turned_away() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;

    let long = sam
        .call(
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"name": "x".repeat(101)})),
        )
        .await;
    assert_eq!(long.status, StatusCode::BAD_REQUEST);
    assert_eq!(long.problem(), "invalid-request");
    let unknown = sam
        .call(
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"name": "Sam", "email": "x@example.org"})),
        )
        .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);

    let anonymous = rig
        .client()
        .send("GET", "/kem/v1/account/profile", Req::default())
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_single_sign_on_account_keeps_its_name_and_address_and_may_change_its_password() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    rig.repo.link_sso(sam.id);

    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["sso"], true);
    let renamed = sam
        .call(
            "PATCH",
            "/kem/v1/account/profile",
            Some(json!({"name": "Someone Else"})),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::FORBIDDEN);
    assert_eq!(renamed.problem(), "sso-managed");

    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD).expect("start");
    let address = sam
        .call(
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request), "email": NEW_EMAIL})),
        )
        .await;
    assert_eq!(address.status, StatusCode::FORBIDDEN);
    assert_eq!(address.problem(), "sso-managed");
    let email = sam
        .call(
            "POST",
            "/kem/v1/account/email",
            Some(sam.email_body_unchecked()),
        )
        .await;
    assert_eq!(email.status, StatusCode::FORBIDDEN);
    assert_eq!(email.problem(), "sso-managed");

    // The password stays the account's own to change.
    let body = sam.password_body(false).await;
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
}

impl Person {
    /// An email body that fails before anything is checked: for a route that must refuse first.
    fn email_body_unchecked(&self) -> Value {
        json!({
            "email": NEW_EMAIL,
            "loginState": "AAAA",
            "finalization": "AAAA",
            "upload": "AAAA",
            "ticket": "AAAA",
            "kdf": kdf(),
            "wrappedRootKey": b64(&[0x44u8; WRAPPED_ROOT_KEY_LEN]),
        })
    }
}

// ---- the master password ----

#[tokio::test]
async fn asking_to_change_the_password_counts_as_a_guess_until_it_runs_out() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    rig.app.api.limits.guesses.set_limit(3);
    // Someone with the session alone has the answers and not the password. All from one address:
    // `call` takes a new one each time.
    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&[9u8; 32]).expect("start");
    let from = next_peer();
    for n in 1..=4 {
        let reply = sam
            .client
            .send(
                "POST",
                "/kem/v1/account/credentials/start",
                Req {
                    access_token: Some(sam.session.access_token.as_str()),
                    body: Some(json!({"request": b64(&request)})),
                    peer: Some(from),
                    ..Req::default()
                },
            )
            .await;
        if n <= 3 {
            assert_eq!(reply.status, StatusCode::OK, "{n}: {:?}", reply.json());
        } else {
            assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(reply.problem(), "rate-limited");
        }
    }
}

#[tokio::test]
async fn a_new_password_signs_in_and_the_old_one_does_not() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.password_body(false).await;

    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(body.clone()))
        .await;

    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert!(
        changed.json()["tokens"].is_null(),
        "no new tokens: the stamp stayed"
    );
    assert!(rig.signs_in(EMAIL, &NEW_PASSWORD).await);
    assert!(
        !rig.signs_in(EMAIL, &PASSWORD).await,
        "the old password is over"
    );
    // The session that asked goes on, and the account's stamp is the same.
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.status, StatusCode::OK);
    assert!(actions(&rig).contains(&"account.password_changed"));
    // The account's address was told, and nothing else was mailed.
    assert!(rig.mailbox.told_password(EMAIL, false));
    assert_eq!(rig.mailbox.links(), 0);
    // The same proof can't be used twice.
    let again = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{:?}", again.json());
}

#[tokio::test]
async fn a_password_change_that_says_nothing_signs_the_other_devices_out() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let mut body = sam.password_body(false).await;
    body.as_object_mut()
        .expect("an object")
        .remove("signOutOthers");
    let mut nudges = rig.app.hub.subscribe();

    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;

    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert!(
        changed.json()["tokens"].is_object(),
        "the stamp was replaced, so this device got new tokens: {:?}",
        changed.body
    );
    assert!(rig.mailbox.told_password(EMAIL, true));
    // The others are told to look, so they close at once.
    assert!(nudges.try_recv().is_ok());
}

#[tokio::test]
async fn the_password_stays_when_the_old_one_is_wrong_or_the_records_are_bad() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;

    let mut wrong = sam.password_body(false).await;
    wrong["finalization"] = json!(b64(&[9u8; 64]));
    let refused = sam
        .call("PUT", "/kem/v1/account/password", Some(wrong))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        refused.json()
    );

    let mut odd_kdf = sam.password_body(false).await;
    odd_kdf["kdf"]["iterations"] = json!(4);
    let bad = sam
        .call("PUT", "/kem/v1/account/password", Some(odd_kdf))
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let mut short_wrap = sam.password_body(false).await;
    short_wrap["wrappedRootKey"] = json!(b64(&[1u8; 10]));
    let bad = sam
        .call("PUT", "/kem/v1/account/password", Some(short_wrap))
        .await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let missing = sam
        .call("PUT", "/kem/v1/account/password", Some(json!({})))
        .await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);

    assert!(rig.signs_in(EMAIL, &PASSWORD).await);
    assert!(!rig.signs_in(EMAIL, &NEW_PASSWORD).await);
    assert!(!rig.mailbox.told_password(EMAIL, false));
}

#[tokio::test]
async fn a_registration_is_good_only_for_what_it_was_made_for() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let (reply, _id) = register(&rig.client(), "kim@example.org", None).await;
    assert_eq!(reply.status, StatusCode::CREATED);
    let put = |body: Value| sam.call("PUT", "/kem/v1/account/password", Some(body));
    let post = |body: Value| sam.call("POST", "/kem/v1/account/email", Some(body));

    // No ticket, a ticket that is no ticket, and one with a byte changed.
    let mut missing = sam.password_body(false).await;
    missing.as_object_mut().expect("an object").remove("ticket");
    let refused = put(missing).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.problem(), "invalid-request");
    let mut garbage = sam.password_body(false).await;
    garbage["ticket"] = json!(b64(&[1u8; 60]));
    assert_eq!(put(garbage).await.status, StatusCode::BAD_REQUEST);
    let mut tampered = sam.password_body(false).await;
    let mut bytes = unb64(tampered["ticket"].as_str().expect("a ticket"));
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    tampered["ticket"] = json!(b64(&bytes));
    assert_eq!(put(tampered).await.status, StatusCode::BAD_REQUEST);

    // A ticket from another device of the same account is for that device's key.
    let other = rig.person_signing_in_again(&sam).await;
    let (_, others_ticket) = other.registration(None).await;
    let mut from_other = sam.password_body(false).await;
    from_other["ticket"] = json!(others_ticket);
    assert_eq!(put(from_other).await.status, StatusCode::BAD_REQUEST);

    // An address's registration is not a password's, nor another address's, nor the other way
    // round: and the answer is the same whether or not the address has an account.
    let (_, address_ticket) = sam.registration(Some(NEW_EMAIL)).await;
    let mut for_address = sam.password_body(false).await;
    for_address["ticket"] = json!(address_ticket);
    assert_eq!(put(for_address).await.status, StatusCode::BAD_REQUEST);
    let (_, password_ticket) = sam.registration(None).await;
    for address in [NEW_EMAIL, "kim@example.org"] {
        let mut for_password = sam.email_body(address).await;
        for_password["ticket"] = json!(password_ticket);
        assert_eq!(post(for_password).await.status, StatusCode::BAD_REQUEST);
    }
    let mut elsewhere = sam.email_body(NEW_EMAIL).await;
    elsewhere["email"] = json!("sam@example.net");
    assert_eq!(post(elsewhere).await.status, StatusCode::BAD_REQUEST);

    // A ticket runs out with the login state's lifetime, and is refused before the password is
    // spent: the same proof is still good for a fresh registration.
    let late = sam.password_body(false).await;
    rig.app.clock.advance(Duration::minutes(6));
    let stale = put(late).await;
    assert_eq!(stale.status, StatusCode::BAD_REQUEST);
    assert_eq!(stale.problem(), "invalid-request");
    // A fresh registration and a fresh proof are good, on the same session.
    let again = sam.password_body(false).await;
    assert_eq!(put(again).await.status, StatusCode::OK);
}

#[tokio::test]
async fn signing_the_other_devices_out_keeps_the_device_that_asked() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let other = rig.client();
    let other_session = {
        let signed = common::sign_in_reply(&other, EMAIL, test_device()).await;
        assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
        Session::from_tokens(&signed.json()["tokens"])
    };

    // Without the box ticked every device goes on, access tokens and refresh tokens alike.
    let kept = sam.password_body(false).await;
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(kept))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    assert!(changed.json()["tokens"].is_null());
    let theirs = other
        .get_authed("/kem/v1/account/profile", &other_session.access_token)
        .await;
    assert_eq!(theirs.status, StatusCode::OK, "{:?}", theirs.json());
    let still = refresh(&other, &other_session.refresh_token).await;
    assert_eq!(still.status, StatusCode::OK, "{:?}", still.json());
    let other_session = Session::from_tokens(&still.json());

    // With it ticked the stamp is replaced in the same write: the other device's access token is
    // refused at once, its refresh token is, and so is this device's old pair. The answer carries
    // this device's new one, bound to the same key and device.
    sam.password.set(NEW_PASSWORD);
    let ticked = sam.password_body(true).await;
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(ticked))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.body);
    let renewed = Session::from_tokens(&changed.json()["tokens"]);
    assert_eq!(renewed.device_id, sam.session.device_id);
    assert_eq!(renewed.user_id, sam.session.user_id);
    assert_ne!(renewed.access_token, sam.session.access_token);

    let theirs = other
        .get_authed("/kem/v1/account/profile", &other_session.access_token)
        .await;
    assert_eq!(
        theirs.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        theirs.json()
    );
    let gone = refresh(&other, &other_session.refresh_token).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    let old_access = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(
        old_access.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        old_access.json()
    );
    let old_refresh = refresh(&sam.client, &sam.session.refresh_token).await;
    assert_eq!(old_refresh.status, StatusCode::UNAUTHORIZED);

    let mine = sam
        .client
        .get_authed("/kem/v1/account/profile", &renewed.access_token)
        .await;
    assert_eq!(mine.status, StatusCode::OK, "{:?}", mine.json());
    let rotated = refresh(&sam.client, &renewed.refresh_token).await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.json());
    assert!(rig.mailbox.told_password(EMAIL, true));
}

#[tokio::test]
async fn a_write_of_another_request_in_between_is_a_conflict_that_changes_nothing() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.password_body(true).await;

    rig.repo.interfere_once();
    let lost = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;

    assert_eq!(lost.status, StatusCode::CONFLICT, "{:?}", lost.json());
    assert_eq!(lost.problem(), "account-changed");
    assert!(
        rig.signs_in(EMAIL, &PASSWORD).await,
        "the password is as it was"
    );
    // The session that asked still has its tokens, and asking again goes through.
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    let again = sam.password_body(false).await;
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(again))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json());
}

// ---- the second step ----

/// The secret of an authenticator app (RFC 6238's) and the same in base32, as an app holds it.
const TOTP_SECRET: &[u8] = b"12345678901234567890";
const TOTP_SECRET_BASE32: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

/// Turns the account's authenticator app on, the way an older server wrote it.
async fn turn_totp_on(rig: &Rig, user: UserId) {
    use kemlock_app::ports::{Clock, SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo};
    rig.app
        .store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::Totp,
            sealed_secret: rig
                .app
                .crypto
                .seal(kemlock_app::sealed::PURPOSE_TOTP, TOTP_SECRET),
            enabled: true,
            created_at: rig.app.clock.now(),
        })
        .await
        .expect("the second step is stored");
}

/// The code the authenticator app shows now.
fn code(rig: &Rig) -> String {
    common::totp_now(&rig.app, TOTP_SECRET_BASE32)
}

/// The wrap of the account's root key the server holds.
fn wrap_of(rig: &Rig, user: UserId) -> Vec<u8> {
    rig.app
        .store
        .user(user)
        .expect("the account")
        .wrapped_root_key
}

#[tokio::test]
async fn with_a_second_step_on_changing_the_password_asks_its_proof_beside_the_password() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    turn_totp_on(&rig, sam.id).await;
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["twoStep"], true);
    let before = wrap_of(&rig, sam.id);

    // No proof, or a blank one: refused before the password is spent.
    let body = sam.password_body(false).await;
    let bare = sam
        .call("PUT", "/kem/v1/account/password", Some(body.clone()))
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    assert_eq!(bare.problem(), "invalid-request");
    let mut blank = body.clone();
    blank["proof"] = json!("   ");
    let refused = sam
        .call("PUT", "/kem/v1/account/password", Some(blank))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // A wrong code is refused, and nothing is written.
    let mut wrong = sam.password_body(false).await;
    wrong["proof"] = json!("000000");
    let refused = sam
        .call("PUT", "/kem/v1/account/password", Some(wrong))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    assert_eq!(wrap_of(&rig, sam.id), before);

    // The first body went unspent by the two refusals before the password: with the proof it works.
    let mut good = body;
    good["proof"] = json!(code(&rig));
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(good.clone()))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json());
    assert_eq!(wrap_of(&rig, sam.id), vec![0x44u8; WRAPPED_ROOT_KEY_LEN]);
    assert!(actions(&rig).contains(&"account.password_changed"));
    // And a code, like the login state it came with, is good once.
    let again = sam
        .call("PUT", "/kem/v1/account/password", Some(good))
        .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{:?}", again.json());
}

#[tokio::test]
async fn with_a_second_step_on_changing_the_address_asks_its_proof_too() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    turn_totp_on(&rig, sam.id).await;

    let body = sam.email_body(NEW_EMAIL).await;
    let bare = sam
        .call("POST", "/kem/v1/account/email", Some(body.clone()))
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    assert_eq!(bare.problem(), "invalid-request");
    assert!(
        rig.repo.pending(sam.id).is_none(),
        "nothing is kept without the proof"
    );

    let mut wrong = sam.email_body(NEW_EMAIL).await;
    wrong["proof"] = json!("000000");
    let refused = sam.call("POST", "/kem/v1/account/email", Some(wrong)).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    assert!(rig.repo.pending(sam.id).is_none());

    let mut good = body;
    good["proof"] = json!(code(&rig));
    let asked = sam.call("POST", "/kem/v1/account/email", Some(good)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    assert_eq!(asked.json()["pendingEmail"], NEW_EMAIL);
    assert!(rig.repo.pending(sam.id).is_some());
}

#[tokio::test]
async fn with_no_second_step_no_proof_is_asked_and_one_sent_is_not_read() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;

    let mut body = sam.password_body(false).await;
    body["proof"] = json!("123456");
    let changed = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;
    assert_eq!(changed.status, StatusCode::OK, "{:?}", changed.json());
    sam.password.set(NEW_PASSWORD);

    let mut asked = sam.email_body(NEW_EMAIL).await;
    asked["proof"] = json!("not a code");
    let reply = sam.call("POST", "/kem/v1/account/email", Some(asked)).await;
    assert_eq!(reply.status, StatusCode::ACCEPTED, "{:?}", reply.json());
}

#[tokio::test]
async fn an_account_with_no_password_is_refused() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let account = rig.app.store.user(sam.id).expect("the account");
    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD).expect("start");
    let start = || {
        sam.call(
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request)})),
        )
    };

    rig.app.store.put_user(User {
        opaque_record: None,
        wrapped_root_key: Vec::new(),
        ..account
    });
    let none = start().await;
    assert_eq!(none.status, StatusCode::FORBIDDEN);
    assert_eq!(none.problem(), "no-password");
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["hasPassword"], false);
}

// ---- the sign-in address ----

#[tokio::test]
async fn an_address_changes_when_its_link_is_opened_and_every_session_ends() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.email_body(NEW_EMAIL).await;

    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;

    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    assert_eq!(asked.json()["pendingEmail"], NEW_EMAIL);
    assert!(asked.json()["expiresAt"].as_str().is_some());
    // Nothing has changed yet: the old address and password still sign in, and the profile says
    // what waits.
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["email"], EMAIL);
    assert_eq!(shown.json()["pendingEmail"], NEW_EMAIL);
    assert!(rig.signs_in(EMAIL, &PASSWORD).await);
    assert!(rig.mailbox.told_old_address(EMAIL, NEW_EMAIL));
    let token = rig.mailbox.link_token(NEW_EMAIL);

    // Opening the link needs no session: it is opened from the mail client.
    let mut nudges = rig.app.hub.subscribe();
    let opened = rig
        .client()
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{:?}", opened.json());
    assert_eq!(opened.json()["email"], NEW_EMAIL);
    // Open pages are told to ask for changes, so they learn at once that they are signed out.
    assert!(nudges.try_recv().is_ok());

    assert!(rig.signs_in(NEW_EMAIL, &NEW_PASSWORD).await);
    assert!(
        !rig.signs_in(EMAIL, &PASSWORD).await,
        "the old address is over"
    );
    assert!(!rig.signs_in(NEW_EMAIL, &PASSWORD).await);
    // The old address was told, and the access token of the session that asked is refused at once.
    assert!(rig.mailbox.told_changed(EMAIL, NEW_EMAIL));
    let old_access = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(
        old_access.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        old_access.json()
    );
    // Every session ended.
    let refreshed = sam
        .client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": sam.session.refresh_token}),
        )
        .await;
    assert_eq!(refreshed.status, StatusCode::UNAUTHORIZED);
    let events = actions(&rig);
    assert!(events.contains(&"account.email_change_requested"));
    assert!(events.contains(&"account.email_changed"));
    // The mail and the events carry no address of the account in their targets.
    assert!(
        rig.app
            .store
            .events()
            .iter()
            .all(|e| !e.target.as_deref().is_some_and(|t| t.contains('@')))
    );
}

#[tokio::test]
async fn a_link_is_good_once_and_runs_out() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    let token = rig.mailbox.link_token(NEW_EMAIL);
    let anyone = rig.client();

    let wrong = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": "nope"}))
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.problem(), "email-change-invalid");

    // A day later the link no longer opens, and the profile no longer shows the ask.
    rig.app.clock.advance(Duration::hours(25));
    let late = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST);
    assert_eq!(late.problem(), "email-change-invalid");

    // A fresh ask, opened once: the second opening is as good as an unknown token.
    let sam = rig.person_signing_in_again(&sam).await;
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    let token = rig.mailbox.link_token(NEW_EMAIL);
    let opened = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(opened.status, StatusCode::OK, "{:?}", opened.json());
    let twice = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);
    assert_eq!(twice.problem(), "email-change-invalid");
}

#[tokio::test]
async fn confirming_a_stale_or_pre_migration_email_change_answers_409_email_change_stale() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    let token = rig.mailbox.link_token(NEW_EMAIL);

    // Pre-migration pending row (null credential versions) -> 409 email-change-stale.
    let mut legacy = rig.repo.pending(sam.id).expect("pending");
    legacy.opaque_epoch = None;
    legacy.auth_protocol_version = None;
    legacy.secret_key_version = None;
    rig.repo
        .put_email_change(&legacy)
        .await
        .expect("store legacy");
    let anyone = rig.client();
    let reply = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.json());
    assert_eq!(reply.problem(), "email-change-stale");
    assert!(rig.repo.pending(sam.id).is_none());

    // A fresh request whose epoch is superseded by a higher account epoch -> 409 email-change-stale.
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    let token = rig.mailbox.link_token(NEW_EMAIL);
    rig.app
        .store
        .set_resilience(
            sam.id,
            UserResilience {
                opaque_epoch: 2,
                ..UserResilience::default()
            },
        )
        .await
        .expect("bump epoch");
    let reply = anyone
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT, "{:?}", reply.json());
    assert_eq!(reply.problem(), "email-change-stale");
    assert!(rig.repo.pending(sam.id).is_none());
}

#[tokio::test]
async fn a_ticket_whose_epoch_rotated_answers_400_sign_in_again() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let body = sam.password_body(false).await;
    assert_eq!(rig.app.crypto.password.rotate_epoch(), 2);

    let reply = sam
        .call("PUT", "/kem/v1/account/password", Some(body))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{:?}", reply.json());
    assert_eq!(reply.problem(), "sign-in-again");
}

impl Rig {
    /// The same account on a new device, after a day has gone by and the old tokens ran out.
    async fn person_signing_in_again(&self, was: &Person) -> Person {
        let client = self.client();
        let signed = common::sign_in_reply(&client, &was.email, test_device()).await;
        assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
        Person {
            client,
            session: Session::from_tokens(&signed.json()["tokens"]),
            id: was.id,
            email: was.email.clone(),
            password: Cell::new(PASSWORD),
        }
    }
}

#[tokio::test]
async fn an_address_someone_has_is_answered_like_a_free_one_and_an_ask_can_be_taken_back() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let other = rig.client();
    let (reply, _id) = register(&other, "kim@example.org", None).await;
    assert_eq!(reply.status, StatusCode::CREATED);

    let (_state, request) =
        kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD).expect("start");
    let start = |email: &'static str| {
        sam.call(
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request), "email": email})),
        )
    };
    let taken = start("kim@example.org").await;
    let free = start(NEW_EMAIL).await;
    assert_eq!(taken.status, StatusCode::OK, "{:?}", taken.json());
    assert_eq!(free.status, StatusCode::OK, "{:?}", free.json());
    let (taken_json, free_json) = (taken.json(), free.json());
    let keys = |json: &Value| {
        let mut keys: Vec<String> = json
            .as_object()
            .expect("an object")
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    };
    assert_eq!(keys(&taken_json), keys(&free_json));
    assert_eq!(
        taken_json["response"].as_str().map(str::len),
        free_json["response"].as_str().map(str::len)
    );
    assert_eq!(
        taken_json["ticket"].as_str().map(str::len),
        free_json["ticket"].as_str().map(str::len)
    );
    let own = sam
        .call(
            "POST",
            "/kem/v1/account/credentials/start",
            Some(json!({"request": b64(&request), "email": EMAIL})),
        )
        .await;
    assert_eq!(own.status, StatusCode::BAD_REQUEST);

    // Asking for the address that has an account: 202, the same body, the same pending change on
    // the profile, the same news to the old address; the address is told it has an account, with
    // no link, and no link was mailed to anyone.
    let for_taken = sam.email_body("kim@example.org").await;
    let asked_taken = sam
        .call("POST", "/kem/v1/account/email", Some(for_taken))
        .await;
    assert_eq!(
        asked_taken.status,
        StatusCode::ACCEPTED,
        "{:?}",
        asked_taken.json()
    );
    assert_eq!(asked_taken.json()["pendingEmail"], "kim@example.org");
    assert!(asked_taken.json()["expiresAt"].as_str().is_some());
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["pendingEmail"], "kim@example.org");
    assert!(rig.mailbox.told_old_address(EMAIL, "kim@example.org"));
    assert!(rig.mailbox.told_taken("kim@example.org"));
    assert_eq!(rig.mailbox.links(), 0);
    // Nothing opens it: no one was given a token.
    let guess = rig
        .client()
        .post("/kem/v1/account/email/confirm", json!({"token": "decoy"}))
        .await;
    assert_eq!(guess.status, StatusCode::BAD_REQUEST);
    assert_eq!(guess.problem(), "email-change-invalid");
    let kim_still = rig.app.store.user_by_email("kim@example.org").expect("kim");
    assert_ne!(kim_still.id, sam.id);

    // An ask taken back leaves a link that opens nothing; asking nothing is fine too.
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    let token = rig.mailbox.link_token(NEW_EMAIL);
    let cancelled = sam.call("DELETE", "/kem/v1/account/email", None).await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    let again = sam.call("DELETE", "/kem/v1/account/email", None).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    assert!(rig.repo.pending(sam.id).is_none());
    let opened = rig
        .client()
        .post("/kem/v1/account/email/confirm", json!({"token": token}))
        .await;
    assert_eq!(opened.status, StatusCode::BAD_REQUEST);
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert!(shown.json()["pendingEmail"].is_null());
}

/// An outbox whose mail never goes out, as the log-only sender of a server with no SMTP.
struct NoMail;

impl Outbox for NoMail {
    fn deliver(&self, _notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async {})
    }

    fn sends_mail(&self) -> bool {
        false
    }
}

#[tokio::test]
async fn an_address_is_not_changed_on_a_server_that_sends_no_mail() {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(NoMail));
    let repo = FakeProfile::over(&app.store);
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), repo.clone()));
    let rig = Rig {
        app,
        router,
        repo,
        mailbox,
    };
    let sam = rig.person(EMAIL).await;

    // The profile says so, for the page to hide the change.
    let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
    assert_eq!(shown.json()["mail"], false);

    // The ask is refused before the password is looked at: a wrong one still says "mail-off", not
    // "unauthorized", so nothing was spent and nothing is left pending.
    let mut body = sam.email_body(NEW_EMAIL).await;
    body["finalization"] = json!(b64(&[9u8; 64]));
    let refused = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.json());
    assert_eq!(refused.problem(), "mail-off");
    assert!(rig.repo.pending(sam.id).is_none());
}

#[tokio::test]
async fn a_wrong_password_changes_no_address() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let mut body = sam.email_body(NEW_EMAIL).await;
    body["finalization"] = json!(b64(&[9u8; 64]));

    let refused = sam.call("POST", "/kem/v1/account/email", Some(body)).await;

    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        refused.json()
    );
    assert!(rig.repo.pending(sam.id).is_none());
    assert!(rig.signs_in(EMAIL, &PASSWORD).await);
}

#[tokio::test]
async fn three_asks_an_hour_per_account_whether_or_not_the_address_is_free() {
    let rig = rig();
    let sam = rig.person(EMAIL).await;
    let other = rig.client();
    let (reply, _id) = register(&other, "kim@example.org", None).await;
    assert_eq!(reply.status, StatusCode::CREATED);

    // Three asks, one of them for an address that has an account, and each answered the same.
    for address in [NEW_EMAIL, "kim@example.org", "sam@example.net"] {
        let body = sam.email_body(address).await;
        let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
        assert_eq!(
            asked.status,
            StatusCode::ACCEPTED,
            "{address}: {:?}",
            asked.json()
        );
    }

    // The fourth is turned away, before the password is spent, whichever address it is for.
    for address in ["kim@example.org", "sam@example.org.uk"] {
        let body = sam.email_body(address).await;
        let fourth = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
        assert_eq!(
            fourth.status,
            StatusCode::TOO_MANY_REQUESTS,
            "{:?}",
            fourth.json()
        );
        assert_eq!(fourth.problem(), "rate-limited");
        assert!(fourth.header("retry-after").is_some());
    }
    // Another account has its own count.
    let kim = rig.person("lee@example.org").await;
    let body = kim.email_body("lee@example.com").await;
    let asked = kim.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
    // And an hour later the first account may ask again.
    rig.app.clock.advance(Duration::hours(2));
    let sam = rig.person_signing_in_again(&sam).await;
    let body = sam.email_body(NEW_EMAIL).await;
    let asked = sam.call("POST", "/kem/v1/account/email", Some(body)).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED, "{:?}", asked.json());
}

// ---- the document ----

#[tokio::test]
async fn the_openapi_document_names_the_profile_routes() {
    let rig = rig();
    let own = serde_json::to_value(ProfileApiDoc::openapi()).expect("a document");
    let served = rig.app.client().get("/kem/v1/openapi.json").await.json();
    for (path, method) in [
        ("/kem/v1/account/profile", "get"),
        ("/kem/v1/account/profile", "patch"),
        ("/kem/v1/account/credentials/start", "post"),
        ("/kem/v1/account/password", "put"),
        ("/kem/v1/account/email", "post"),
        ("/kem/v1/account/email", "delete"),
        ("/kem/v1/account/email/confirm", "post"),
    ] {
        assert!(own["paths"][path][method].is_object(), "{method} {path}");
        assert!(
            served["paths"][path][method].is_object(),
            "{method} {path} is in the one document"
        );
    }
}

/// A federation view that says whether this server became the account's home.
struct Adopted(bool);

impl FederationView for Adopted {
    fn vault_servers(&self, _vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn siblings(&self, _owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn resolve_siblings(
        &self,
        _owner: Owner,
        _item: ItemId,
        _resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async { Ok(0) })
    }

    fn is_replica_account(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.0) })
    }

    fn became_home(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.0) })
    }
}

#[tokio::test]
async fn only_an_account_taken_over_without_a_password_takes_a_first_one() {
    for adopted in [false, true] {
        let mailbox = Mailbox::default();
        let app = App::mailing(true, Arc::new(mailbox.clone()));
        let repo = FakeProfile::over(&app.store);
        let view: SharedView = Arc::new(Adopted(adopted));
        let router = app
            .router
            .clone()
            .merge(profile_router(app.api.clone(), repo.clone()))
            .layer(Extension(view));
        let rig = Rig {
            app,
            router,
            repo,
            mailbox,
        };
        let sam = rig.person(EMAIL).await;
        let (_state, request) =
            kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD).expect("start");
        let start = json!({"request": b64(&request)});

        // With a password, nobody takes a first one.
        let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
        assert_eq!(shown.json()["canSetFirstPassword"], false);
        let with = sam
            .call(
                "POST",
                "/kem/v1/account/password/first/start",
                Some(start.clone()),
            )
            .await;
        if adopted {
            assert_eq!(with.status, StatusCode::CONFLICT, "{:?}", with.json());
        } else {
            assert_eq!(with.status, StatusCode::FORBIDDEN, "{:?}", with.json());
        }

        let mut account = rig.app.store.user(sam.id).expect("the account");
        account.opaque_record = None;
        UserRepo::update(&rig.app.store, &account)
            .await
            .expect("the password is gone");
        // The profile says which accounts may, so the others aren't offered it.
        let shown = sam.call("GET", "/kem/v1/account/profile", None).await;
        assert_eq!(shown.json()["canSetFirstPassword"], adopted);
        let without = sam
            .call("POST", "/kem/v1/account/password/first/start", Some(start))
            .await;
        if !adopted {
            assert_eq!(without.problem(), "no-password");
            continue;
        }
        assert_eq!(without.status, StatusCode::OK, "{:?}", without.json());

        // A code is not a key in the person's hand.
        let refused = sam
            .call(
                "POST",
                "/kem/v1/account/password/first",
                Some(json!({
                    "upload": b64(&[0; 192]),
                    "kdf": kdf(),
                    "wrappedRootKey": b64(&[2; WRAPPED_ROOT_KEY_LEN]),
                    "ticket": without.json()["ticket"],
                    "proof": "123456",
                })),
            )
            .await;
        assert_eq!(
            refused.status,
            StatusCode::BAD_REQUEST,
            "{:?}",
            refused.json()
        );
        assert!(
            rig.app
                .store
                .user(sam.id)
                .expect("the account")
                .opaque_record
                .is_none()
        );
    }
}

/// An account that began here and came back without its password; the flag says whether the
/// calling device registered here.
struct Returned(AtomicBool);

impl FederationView for Returned {
    fn vault_servers(&self, _vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    fn siblings(&self, _owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn resolve_siblings(
        &self,
        _owner: Owner,
        _item: ItemId,
        _resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async { Ok(0) })
    }

    fn is_replica_account(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }

    fn became_home(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(true) })
    }

    fn may_sign_in_by_key<'a>(
        &'a self,
        _user: UserId,
        _device: DeviceId,
        _jkt: &'a str,
    ) -> BoxFut<'a, Result<bool, StoreError>> {
        Box::pin(async move { Ok(self.0.load(Ordering::SeqCst)) })
    }
}

#[tokio::test]
async fn an_account_with_nothing_to_prove_takes_a_first_password_with_its_keys() {
    let mailbox = Mailbox::default();
    let app = App::mailing(true, Arc::new(mailbox.clone()));
    let repo = FakeProfile::over(&app.store);
    let returned = Arc::new(Returned(AtomicBool::new(false)));
    let view: SharedView = returned.clone();
    let router = app
        .router
        .clone()
        .merge(profile_router(app.api.clone(), repo.clone()))
        .layer(Extension(view));
    let rig = Rig {
        app,
        router,
        repo,
        mailbox,
    };
    let key = sig1::SigningKey::generate();
    let client = rig.client();
    let session = register_and_sign_in_with(&client, EMAIL, |user| {
        let bundle = Bundle {
            account_id: user.0.into_bytes(),
            key_version: 1,
            kx1_public: kx1::PublicKey::from_bytes(&[7; kx1::PUBLIC_KEY_LEN]).expect("a key"),
            sig_public: key.public_key().expect("a public key").into(),
        };
        (bundle.to_bytes(), bundle.sign(&key).expect("signs"))
    })
    .await;
    let id = UserId(session.user_id.parse().expect("a user id"));
    let sam = Person {
        client,
        session,
        id,
        email: EMAIL.to_owned(),
        password: Cell::new(PASSWORD),
    };
    let mut account = rig.app.store.user(sam.id).expect("the account");
    account.opaque_record = None;
    UserRepo::update(&rig.app.store, &account)
        .await
        .expect("the password is gone");

    let (state, request) =
        kemlock_crypto::opaque::client_registration_start(&NEW_PASSWORD).expect("start");
    let started = sam
        .call(
            "POST",
            "/kem/v1/account/password/first/start",
            Some(json!({"request": b64(&request)})),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let response = unb64(started.json()["response"].as_str().expect("response"));
    let (upload, _export_key) =
        kemlock_crypto::opaque::client_registration_finish(state, &NEW_PASSWORD, &response)
            .expect("client registration finish");
    let ticket = unb64(started.json()["ticket"].as_str().expect("a ticket"));
    let wrapped = [2u8; WRAPPED_ROOT_KEY_LEN];
    let signed_by = |signer: &sig1::SigningKey| {
        // What `kdf()` sends, and the versions of an account that has neither Secret Key nor
        // `opaque2`, which the request leaves out.
        let message = first_password::message(&FirstPassword {
            ticket: &ticket,
            upload: &upload,
            wrapped_root_key: &wrapped,
            salt: &[8; 16],
            memory_kib: 65536,
            iterations: 3,
            parallelism: 4,
            secret_key_version: 0,
            auth_protocol_version: 1,
        });
        let signature = signer
            .sign_sig(sig1::context::FIRST_PASSWORD, &message)
            .expect("signs");
        json!({
            "upload": b64(&upload),
            "kdf": kdf(),
            "wrappedRootKey": b64(&wrapped),
            "ticket": b64(&ticket),
            "keyProof": b64(&signature),
        })
    };
    let first = "/kem/v1/account/password/first";

    // A device another server put on the account proves nothing, even with the keys.
    let refused = sam.call("POST", first, Some(signed_by(&key))).await;
    assert_eq!(refused.problem(), "no-password");
    // Nor does one registered here without them.
    returned.0.store(true, Ordering::SeqCst);
    let other = sig1::SigningKey::generate();
    let refused = sam.call("POST", first, Some(signed_by(&other))).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // Nothing of what is stored can be changed under the signature.
    let flipped = |bytes: &[u8]| {
        let mut bytes = bytes.to_vec();
        bytes[0] ^= 1;
        json!(b64(&bytes))
    };
    let changes = [
        ("ticket", None, flipped(&ticket)),
        ("upload", None, flipped(&upload)),
        ("wrappedRootKey", None, flipped(&wrapped)),
        ("kdf", Some("salt"), flipped(&[8; 16])),
        ("kdf", Some("memoryKib"), json!(65537)),
        ("kdf", Some("iterations"), json!(4)),
        ("kdf", Some("parallelism"), json!(5)),
        ("secretKeyVersion", None, json!(1)),
        ("authProtocolVersion", None, json!(2)),
    ];
    for (field, inner, value) in changes {
        let mut body = signed_by(&key);
        match inner {
            Some(inner) => body[field][inner] = value,
            None => body[field] = value,
        }
        let refused = sam.call("POST", first, Some(body)).await;
        let problem = refused.json();
        assert!(
            problem["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("key proof does not verify")),
            "{field} {inner:?}: {problem}"
        );
    }
    // A version left out is signed as what the account has: one that came back with a Secret Key
    // keeps it, so the same signature no longer says what would be stored.
    rig.app
        .store
        .set_resilience(
            sam.id,
            UserResilience {
                secret_key_version: 1,
                ..UserResilience::default()
            },
        )
        .await
        .expect("a Secret Key");
    let refused = sam.call("POST", first, Some(signed_by(&key))).await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    rig.app
        .store
        .set_resilience(sam.id, UserResilience::default())
        .await
        .expect("none again");

    let set = sam.call("POST", first, Some(signed_by(&key))).await;
    assert_eq!(set.status, StatusCode::NO_CONTENT, "{:?}", set.json());
    let after = rig.app.store.user(sam.id).expect("the account");
    assert!(after.opaque_record.is_some());
}
