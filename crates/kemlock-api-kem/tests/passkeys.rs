//! The passkey and security key routes through the router, in-process: the real WebAuthn relying
//! party (`kemlock-identity`) against a software authenticator, over the fakes of the other ports,
//! with a real DPoP client.

mod common;
#[path = "../../kemlock-app/tests/passkey_fakes/mod.rs"]
mod passkey_fakes;
#[path = "../../kemlock-app/tests/sso_fakes/mod.rs"]
mod sso_fakes;

use axum::Router;
use axum::http::StatusCode;
use common::{
    App, Client, Reply, Req, Session, b64, register_and_sign_in, sign_in_reply, test_device,
    totp_now,
};
use kemlock_api_kem::testing::DpopSigner;
use kemlock_api_kem::{PasskeyRuntime, PasskeysApiDoc, passkeys_router};
use kemlock_app::ports::TwoFactorRepo;
use kemlock_app::register::FIRST_KEY_VERSION;
use kemlock_app::sso::{SpaceMembership, SpaceRole};
use kemlock_app::two_step::RecoveryCodeRepo;
use kemlock_domain::{SpaceId, UserId};
use kemlock_identity::WebAuthnRp;
use kemlock_identity::authenticator::SoftwareAuthenticator;
use passkey_fakes::FakePasskeys;
use serde_json::{Value, json};
use sso_fakes::FakeMembership;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use time::Duration;
use utoipa::OpenApi;

const WRAP: [u8; 92] = [0x5a; 92];

struct Pk {
    app: App,
    router: Router,
    membership: FakeMembership,
    calls: AtomicUsize,
}

fn pk() -> Pk {
    let app = App::new(true);
    let membership = FakeMembership::default();
    let webauthn = WebAuthnRp::new(common::DOMAIN).expect("a relying party");
    let runtime = PasskeyRuntime::new(
        FakePasskeys::default(),
        Arc::new(webauthn),
        membership.clone(),
    );
    let router = app
        .router
        .clone()
        .merge(passkeys_router(app.api.clone(), runtime));
    Pk {
        app,
        router,
        membership,
        calls: AtomicUsize::new(0),
    }
}

fn authenticator() -> SoftwareAuthenticator {
    SoftwareAuthenticator::new("kemlock.test", common::DOMAIN)
}

fn device_body() -> Value {
    json!({"name": "Pixel", "kind": "kemlock-android"})
}

impl Pk {
    /// A device with its own DPoP key, talking to the merged router.
    fn device(&self) -> Client {
        Client::new(
            self.router.clone(),
            self.app.clock.clone(),
            DpopSigner::es256(),
        )
    }

    /// A signed-in device: the account registered, then signed in with the password.
    async fn signed_in(&self, email: &str) -> (Client, Session) {
        let client = self.device();
        let session = register_and_sign_in(&client, email).await;
        (client, session)
    }

    /// One request from an address of its own, so the per-address limits of one test don't add up.
    async fn call(
        &self,
        client: &Client,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> Reply {
        let n = self.calls.fetch_add(1, Ordering::Relaxed);
        let peer = SocketAddr::from((
            [
                10,
                1,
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
                    access_token: token,
                    body,
                    peer: Some(peer),
                    ..Req::default()
                },
            )
            .await
    }

    /// `auth/two-factor/webauthn/options` for a sign-in's second step.
    async fn key_options(&self, client: &Client, body: Value) -> Reply {
        self.call(
            client,
            "POST",
            "/kem/v1/auth/two-factor/webauthn/options",
            None,
            Some(body),
        )
        .await
    }

    /// The master password as a fresh proof for the account of `session`: both OPAQUE login
    /// messages, made with `client`'s DPoP key. It is good once, and only while no second step is
    /// on.
    async fn password_proof(&self, client: &Client, session: &Session) -> Value {
        let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
        let email = self.app.store.user(user).expect("the account").email;
        let (state, request) = kemlock_crypto::opaque::client_login_start(&common::PASSWORD)
            .expect("client login start");
        let started = self
            .call(
                client,
                "POST",
                "/kem/v1/auth/opaque/start",
                None,
                Some(json!({"email": email.as_str(), "request": b64(&request)})),
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let started = started.json();
        let response = common::unb64(started["response"].as_str().expect("response"));
        let (finalization, _session_key, _export_key) =
            kemlock_crypto::opaque::client_login_finish(state, &common::PASSWORD, &response)
                .expect("client login finish");
        json!({"password": {
            "loginState": started["loginState"],
            "finalization": b64(&finalization),
        }})
    }

    async fn passkeys(&self, client: &Client, session: &Session) -> Value {
        let reply = self
            .call(
                client,
                "GET",
                "/kem/v1/account/passkeys",
                Some(&session.access_token),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        reply.json()["passkeys"].clone()
    }

    /// Registers a passkey, optionally with its PRF copy of the root key. Returns its id and the
    /// authenticator that made it.
    async fn new_passkey(
        &self,
        client: &Client,
        session: &Session,
        name: &str,
        prf: Option<Value>,
    ) -> (String, SoftwareAuthenticator) {
        self.new_passkey_with(client, session, name, prf, None)
            .await
    }

    /// [`Pk::new_passkey`] with a fresh proof, which an account with a second step on needs. With
    /// none given, the master password is the proof.
    async fn new_passkey_with(
        &self,
        client: &Client,
        session: &Session,
        name: &str,
        prf: Option<Value>,
        proof: Option<Value>,
    ) -> (String, SoftwareAuthenticator) {
        let proof = match proof {
            Some(proof) => proof,
            None => self.password_proof(client, session).await,
        };
        let (reply, authenticator) = self
            .register_passkey(client, session, name, prf, Some(proof))
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{:?}", reply.json());
        let id = reply.json()["id"].as_str().expect("an id").to_owned();
        (id, authenticator)
    }

    /// Asks for creation options and answers them as `register passkey` does, with the proof given
    /// (or none): the reply, and the authenticator that made the credential.
    async fn register_passkey(
        &self,
        client: &Client,
        session: &Session,
        name: &str,
        prf: Option<Value>,
        proof: Option<Value>,
    ) -> (Reply, SoftwareAuthenticator) {
        let started = self
            .call(
                client,
                "POST",
                "/kem/v1/account/passkeys/options",
                Some(&session.access_token),
                None,
            )
            .await;
        assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
        let options = started.json()["options"].clone();
        let mut authenticator = authenticator();
        let credential = authenticator.create(&options);
        let mut body = json!({"name": name, "credential": credential});
        if let Some(prf) = prf {
            body["prf"] = prf;
        }
        if let Some(proof) = proof {
            body["proof"] = proof;
        }
        let reply = self
            .call(
                client,
                "POST",
                "/kem/v1/account/passkeys",
                Some(&session.access_token),
                Some(body),
            )
            .await;
        (reply, authenticator)
    }

    /// The body of `passkey/verify` for a fresh challenge: options asked for, and answered.
    async fn passkey_answer(
        &self,
        client: &Client,
        authenticator: &mut SoftwareAuthenticator,
    ) -> Value {
        let asked = self
            .call(client, "POST", "/kem/v1/auth/passkey/options", None, None)
            .await;
        assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
        let asked = asked.json();
        let credential = authenticator.get(&asked["options"]);
        json!({
            "challenge": asked["challenge"],
            "credential": credential,
            "device": device_body(),
        })
    }

    async fn verify(&self, client: &Client, body: Value) -> Reply {
        self.call(
            client,
            "POST",
            "/kem/v1/auth/passkey/verify",
            None,
            Some(body),
        )
        .await
    }

    /// Asks and answers: the reply to `passkey/verify`.
    async fn passkey_sign_in(
        &self,
        client: &Client,
        authenticator: &mut SoftwareAuthenticator,
    ) -> Reply {
        let body = self.passkey_answer(client, authenticator).await;
        self.verify(client, body).await
    }
}

// ---------------------------------------------------------------------------------------------
// Signing in with a passkey

#[tokio::test]
async fn a_passkey_does_not_sign_in_to_a_web_vault_the_admin_turned_off() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (_, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    pk.app.api.live.set_allow_web_vault(false);

    let web = pk.device();
    let mut body = pk.passkey_answer(&web, &mut authenticator).await;
    body["device"] = json!({"name": "Browser", "kind": "kemlock-web"});
    let refused = pk.verify(&web, body).await;
    assert_eq!(
        refused.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        refused.json()
    );
    assert_eq!(
        refused.json()["type"],
        "urn:kemlock:problem:web-vault-disabled"
    );
}

#[tokio::test]
async fn a_passkey_with_prf_signs_in_a_new_device_and_hands_back_its_copy() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let prf = json!({"wrappedKey": b64(&WRAP), "keyVersion": FIRST_KEY_VERSION});
    let (id, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", Some(prf)).await;

    let listed = pk.passkeys(&d1, &s1).await;
    assert_eq!(listed[0]["id"], id.as_str());
    assert_eq!(listed[0]["name"], "Laptop");
    assert_eq!(listed[0]["prf"], true);
    assert_eq!(listed[0]["prfKeyVersion"], FIRST_KEY_VERSION);
    assert!(listed[0]["lastUsedAt"].is_null());

    // A device that has no session asks for options, which name nothing about an account.
    let d2 = pk.device();
    let asked = pk
        .call(&d2, "POST", "/kem/v1/auth/passkey/options", None, None)
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    assert_eq!(asked.json()["options"]["allowCredentials"], json!([]));
    assert_eq!(asked.json()["options"]["userVerification"], "required");
    assert_eq!(asked.json()["options"]["rpId"], "kemlock.test");

    let signed = pk.passkey_sign_in(&d2, &mut authenticator).await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let json = signed.json();
    assert_eq!(json["tokens"]["tokenType"], "DPoP");
    assert_eq!(json["passkeyId"], id.as_str());
    assert_eq!(json["prf"]["wrappedKey"], b64(&WRAP));
    assert_eq!(json["prf"]["keyVersion"], FIRST_KEY_VERSION);
    assert_eq!(json["keyVersion"], FIRST_KEY_VERSION);

    // The tokens are good, and the passkey records its use.
    let s2 = Session::from_tokens(&json["tokens"]);
    assert_eq!(s2.user_id, s1.user_id);
    assert_ne!(s2.device_id, s1.device_id);
    let listed = pk.passkeys(&d2, &s2).await;
    assert!(listed[0]["lastUsedAt"].is_string(), "{listed}");
}

#[tokio::test]
async fn a_passkey_without_prf_signs_in_but_opens_nothing_until_it_is_given_a_copy() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (id, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;

    let d2 = pk.device();
    let signed = pk.passkey_sign_in(&d2, &mut authenticator).await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    assert!(signed.json()["prf"].is_null());
    assert_eq!(pk.passkeys(&d1, &s1).await[0]["prf"], false);

    let put = |body: Value| {
        let uri = format!("/kem/v1/account/passkeys/{id}/prf");
        let (pk, d1, s1) = (&pk, &d1, &s1);
        async move {
            pk.call(d1, "PUT", &uri, Some(&s1.access_token), Some(body))
                .await
        }
    };
    // The account has a master password, so even a first copy takes a fresh proof: a session
    // alone stores nothing.
    let bare_first = put(json!({"wrappedKey": b64(&WRAP), "keyVersion": FIRST_KEY_VERSION})).await;
    assert_eq!(
        bare_first.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        bare_first.json()
    );
    assert_eq!(pk.passkeys(&d1, &s1).await[0]["prf"], false);
    // The wrong length, and a key version the account isn't at.
    let proof = pk.password_proof(&d1, &s1).await;
    let short = put(json!({
        "wrappedKey": b64(&WRAP[..91]),
        "keyVersion": FIRST_KEY_VERSION,
        "proof": proof,
    }))
    .await;
    assert_eq!(short.status, StatusCode::BAD_REQUEST, "{:?}", short.json());
    let proof = pk.password_proof(&d1, &s1).await;
    let stale = put(json!({
        "wrappedKey": b64(&WRAP),
        "keyVersion": FIRST_KEY_VERSION + 1,
        "proof": proof,
    }))
    .await;
    assert_eq!(stale.status, StatusCode::CONFLICT, "{:?}", stale.json());
    assert_eq!(stale.problem(), "key-version-stale");
    assert_eq!(stale.json()["currentKeyVersion"], FIRST_KEY_VERSION);
    let proof = pk.password_proof(&d1, &s1).await;
    let stored = put(json!({
        "wrappedKey": b64(&WRAP),
        "keyVersion": FIRST_KEY_VERSION,
        "proof": proof,
    }))
    .await;
    assert_eq!(stored.status, StatusCode::NO_CONTENT, "{:?}", stored.json());

    let again = pk.passkey_sign_in(&d2, &mut authenticator).await;
    assert_eq!(again.status, StatusCode::OK, "{:?}", again.json());
    assert_eq!(again.json()["prf"]["wrappedKey"], b64(&WRAP));

    // Replacing the copy it has now takes a fresh proof: a stolen session could lock its owner out
    // of unlocking with the passkey.
    let other = [0x6b; 92];
    let bare = put(json!({"wrappedKey": b64(&other), "keyVersion": FIRST_KEY_VERSION})).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let proof = pk.password_proof(&d1, &s1).await;
    let replaced = put(json!({
        "wrappedKey": b64(&other),
        "keyVersion": FIRST_KEY_VERSION,
        "proof": proof,
    }))
    .await;
    assert_eq!(
        replaced.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        replaced.json()
    );
    assert_eq!(pk.passkeys(&d1, &s1).await[0]["prf"], true);
    let signed = pk.passkey_sign_in(&d2, &mut authenticator).await;
    assert_eq!(signed.json()["prf"]["wrappedKey"], b64(&other));
}

#[tokio::test]
async fn a_challenge_is_good_once_and_only_for_the_key_that_asked() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (_, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;

    // Answered by a device with another DPoP key.
    let asker = pk.device();
    let body = pk.passkey_answer(&asker, &mut authenticator).await;
    let thief = pk.device();
    let stolen = pk.verify(&thief, body).await;
    assert_eq!(
        stolen.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        stolen.json()
    );

    // A right answer is accepted once, and the same body sent again is a replay.
    let body = pk.passkey_answer(&asker, &mut authenticator).await;
    let first = pk.verify(&asker, body.clone()).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    let replay = pk.verify(&asker, body).await;
    assert_eq!(replay.status, StatusCode::BAD_REQUEST);
    assert_eq!(replay.problem(), "invalid-request");
}

#[tokio::test]
async fn an_answer_from_an_authenticator_the_server_never_saw_is_refused() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    pk.new_passkey(&d1, &s1, "Laptop", None).await;

    let mut stranger = authenticator();
    let refused = pk.passkey_sign_in(&pk.device(), &mut stranger).await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        refused.json()
    );
    assert_eq!(refused.problem(), "unauthorized");
}

#[tokio::test]
async fn a_challenge_that_is_not_ours_or_is_old_is_refused() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (_, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let client = pk.device();

    let mut body = pk.passkey_answer(&client, &mut authenticator).await;
    body["challenge"] = json!(b64(&[1, 2, 3]));
    let forged = pk.verify(&client, body).await;
    assert_eq!(forged.status, StatusCode::BAD_REQUEST);
    assert_eq!(forged.problem(), "invalid-request");

    let body = pk.passkey_answer(&client, &mut authenticator).await;
    pk.app.clock.advance(Duration::minutes(6));
    let late = pk.verify(&client, body).await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST, "{:?}", late.json());
    assert_eq!(late.problem(), "challenge-expired", "{:?}", late.json());

    // Not an object, and a member that isn't ours.
    let mut body = pk.passkey_answer(&client, &mut authenticator).await;
    body["credential"] = json!("text");
    assert_eq!(
        pk.verify(&client, body).await.status,
        StatusCode::BAD_REQUEST
    );
    let mut body = pk.passkey_answer(&client, &mut authenticator).await;
    body["extra"] = json!(1);
    assert_eq!(
        pk.verify(&client, body).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn require_sso_blocks_a_member_and_spares_the_admins_of_the_space() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (_, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let user: UserId = s1.user_id.parse().expect("a UUID");
    let space = SpaceId::random();
    let membership = |role| {
        vec![SpaceMembership {
            space,
            role,
            require_sso: true,
        }]
    };

    pk.membership.put(user, membership(SpaceRole::Member));
    let blocked = pk.passkey_sign_in(&pk.device(), &mut authenticator).await;
    assert_eq!(
        blocked.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        blocked.json()
    );
    assert_eq!(blocked.problem(), "sso-required");
    assert_eq!(blocked.json()["spaceId"], space.to_string());
    assert!(blocked.json().get("tokens").is_none());

    pk.membership.put(user, membership(SpaceRole::Admin));
    let admin = pk.passkey_sign_in(&pk.device(), &mut authenticator).await;
    assert_eq!(admin.status, StatusCode::OK, "{:?}", admin.json());
}

// ---------------------------------------------------------------------------------------------
// An account's passkeys

#[tokio::test]
async fn passkeys_are_renamed_and_deleted_by_their_owner() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (d2, s2) = pk.signed_in("ada@example.org").await;
    let (id, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let token = Some(s1.access_token.as_str());
    let uri = format!("/kem/v1/account/passkeys/{id}");

    let renamed = pk
        .call(
            &d1,
            "PATCH",
            &uri,
            token,
            Some(json!({"name": "  Home desktop "})),
        )
        .await;
    assert_eq!(
        renamed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        renamed.json()
    );
    assert_eq!(pk.passkeys(&d1, &s1).await[0]["name"], "Home desktop");
    let nameless = pk
        .call(&d1, "PATCH", &uri, token, Some(json!({"name": " "})))
        .await;
    assert_eq!(nameless.status, StatusCode::BAD_REQUEST);

    // Another account's passkey is not found, not forbidden.
    let other = Some(s2.access_token.as_str());
    let foreign = pk
        .call(&d2, "PATCH", &uri, other, Some(json!({"name": "Mine"})))
        .await;
    assert_eq!(foreign.status, StatusCode::NOT_FOUND);
    let their_proof = pk.password_proof(&d2, &s2).await;
    let theirs = pk
        .call(
            &d2,
            "DELETE",
            &uri,
            other,
            Some(json!({"proof": their_proof})),
        )
        .await;
    assert_eq!(theirs.status, StatusCode::NOT_FOUND);
    let bad_id = pk
        .call(
            &d1,
            "DELETE",
            "/kem/v1/account/passkeys/not-a-uuid",
            token,
            Some(json!({"proof": "000000"})),
        )
        .await;
    assert_eq!(bad_id.status, StatusCode::BAD_REQUEST);

    // A session alone can't delete it: a fresh proof is asked for, and nothing goes without it.
    let bare = pk.call(&d1, "DELETE", &uri, token, None).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    let blank = pk
        .call(&d1, "DELETE", &uri, token, Some(json!({"proof": "  "})))
        .await;
    assert_eq!(blank.status, StatusCode::BAD_REQUEST, "{:?}", blank.json());
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(1)
    );

    // Deleted, it signs nobody in.
    let proof = pk.password_proof(&d1, &s1).await;
    let deleted = pk
        .call(&d1, "DELETE", &uri, token, Some(json!({"proof": proof})))
        .await;
    assert_eq!(
        deleted.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        deleted.json()
    );
    let proof = pk.password_proof(&d1, &s1).await;
    assert_eq!(
        pk.call(&d1, "DELETE", &uri, token, Some(json!({"proof": proof})))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));
    let refused = pk.passkey_sign_in(&pk.device(), &mut authenticator).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_account_has_at_most_five_passkeys() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    for i in 0..5 {
        pk.new_passkey(&d1, &s1, &format!("key {i}"), None).await;
    }
    let sixth = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys/options",
            Some(&s1.access_token),
            None,
        )
        .await;
    assert_eq!(sixth.status, StatusCode::BAD_REQUEST, "{:?}", sixth.json());
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(5)
    );
}

#[tokio::test]
async fn registering_a_passkey_needs_a_session_a_name_and_a_right_answer() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());

    let anonymous = pk
        .call(&d1, "GET", "/kem/v1/account/passkeys", None, None)
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let started = pk
        .call(&d1, "POST", "/kem/v1/account/passkeys/options", token, None)
        .await;
    let options = started.json()["options"].clone();
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    let mut elsewhere = SoftwareAuthenticator::new("kemlock.test", "https://evil.test");
    let proof = pk.password_proof(&d1, &s1).await;
    let wrong = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({
                "name": "Phish",
                "credential": elsewhere.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());
    // The wrong answer used the challenge up.
    let mut honest = authenticator();
    let proof = pk.password_proof(&d1, &s1).await;
    let late = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({
                "name": "Laptop",
                "credential": honest.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST, "{:?}", late.json());
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));
}

#[tokio::test]
async fn a_refused_passkey_registration_does_not_spend_the_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(&d1, "POST", "/kem/v1/account/passkeys/options", token, None)
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let mut elsewhere = SoftwareAuthenticator::new("kemlock.test", "https://evil.test");
    let proof = pk.password_proof(&d1, &s1).await;
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({
                "name": "Phish",
                "credential": elsewhere.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // A new registration with a genuine answer takes the same one-time proof.
    let (added, _) = pk
        .register_passkey(&d1, &s1, "Laptop", None, Some(proof))
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.json());
}

#[tokio::test]
async fn a_passkey_registered_already_is_refused_before_the_proof_is_spent() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let (_, mut held) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let started = pk
        .call(&d1, "POST", "/kem/v1/account/passkeys/options", token, None)
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let proof = pk.password_proof(&d1, &s1).await;
    let again = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({
                "name": "Twice",
                "credential": held.create(&started.json()["options"]),
                "proof": proof,
            })),
        )
        .await;
    // The options exclude the account's own passkeys, so the answer itself is refused.
    assert_eq!(again.status, StatusCode::BAD_REQUEST, "{:?}", again.json());

    let (added, _) = pk
        .register_passkey(&d1, &s1, "Phone", None, Some(proof))
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.json());
}

#[tokio::test]
async fn a_passkey_is_added_only_on_a_fresh_proof_even_with_no_second_step_on() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;

    // A stolen session alone can't add a way in that survives a password change.
    let (bare, _) = pk.register_passkey(&d1, &s1, "Mine", None, None).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));
    let (blank, _) = pk
        .register_passkey(&d1, &s1, "Mine", None, Some(json!("  ")))
        .await;
    assert_eq!(blank.status, StatusCode::BAD_REQUEST, "{:?}", blank.json());
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));

    // The master password, proved again, adds it.
    let proof = pk.password_proof(&d1, &s1).await;
    let (added, _) = pk
        .register_passkey(&d1, &s1, "Mine", None, Some(proof.clone()))
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.json());

    // The same proof is spent: a second passkey on it is refused.
    let (replayed, _) = pk
        .register_passkey(&d1, &s1, "Again", None, Some(proof))
        .await;
    assert_eq!(
        replayed.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replayed.json()
    );
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(1)
    );
}

#[tokio::test]
async fn a_first_security_key_is_added_only_on_a_fresh_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    let options = started.json()["options"].clone();
    let credential = authenticator().create(&options);
    let bare = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({"name": "Yubi", "credential": credential})),
        )
        .await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());
    // Nothing is on: a password sign-in gives tokens.
    let signed = sign_in_reply(&pk.device(), "sam@example.org", test_device())
        .await
        .json();
    assert_eq!(signed["status"], "signed_in");

    // The refusal left the registration in progress: the password proves it.
    let proof = pk.password_proof(&d1, &s1).await;
    let added = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({"name": "Yubi", "credential": credential, "proof": proof})),
        )
        .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.json());
}

#[tokio::test]
async fn an_account_with_nothing_to_prove_with_registers_its_first_passkey_on_its_session() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sso@example.org").await;
    // An account single sign-on made: no master password, no second step, no passkey yet.
    let user = UserId(uuid::Uuid::parse_str(&s1.user_id).expect("a UUID"));
    let mut account = pk.app.store.user(user).expect("the account");
    account.opaque_record = None;
    account.wrapped_root_key = Vec::new();
    pk.app.store.put_user(account);

    let (first, _) = pk.register_passkey(&d1, &s1, "Laptop", None, None).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.json());
    // With a passkey that can prove it, the next one needs that proof.
    let (second, _) = pk.register_passkey(&d1, &s1, "Phone", None, None).await;
    assert_eq!(
        second.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        second.json()
    );
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(1)
    );
}

/// An account single sign-on made: no master password, no second step, no passkey yet.
fn make_unprovable(pk: &Pk, session: &Session) {
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    let mut account = pk.app.store.user(user).expect("the account");
    account.opaque_record = None;
    account.wrapped_root_key = Vec::new();
    pk.app.store.put_user(account);
}

#[tokio::test]
async fn an_account_with_nothing_to_prove_with_gets_no_second_step_from_a_session_alone() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sso@example.org").await;
    make_unprovable(&pk, &s1);
    let token = Some(s1.access_token.as_str());

    // A security key: the credential is good, and there is still no proof to ask for.
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let mut key = authenticator();
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({"name": "Yubi", "credential": key.create(&options)})),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    assert_eq!(
        refused.problem(),
        "add-passkey-first",
        "{:?}",
        refused.json()
    );
    assert!(
        refused.json()["detail"]
            .as_str()
            .is_some_and(|d| d.contains("add a passkey first")),
        "{:?}",
        refused.json()
    );

    // The authenticator app, with a right code.
    let enrol = pk
        .call(&d1, "POST", "/kem/v1/account/two-factor/totp", token, None)
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let totp = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/totp/confirm",
            token,
            Some(json!({"code": totp_now(&pk.app, &secret)})),
        )
        .await;
    assert_eq!(totp.status, StatusCode::BAD_REQUEST, "{:?}", totp.json());
    assert_eq!(totp.problem(), "add-passkey-first", "{:?}", totp.json());
    assert!(
        totp.json()["detail"]
            .as_str()
            .is_some_and(|d| d.contains("add a passkey first")),
        "{:?}",
        totp.json()
    );
    // No second step is on (this app doesn't mount the two-step routes: the store is read)
    let user = UserId(uuid::Uuid::parse_str(&s1.user_id).expect("a UUID"));
    let on = TwoFactorRepo::list(&pk.app.store, user)
        .await
        .expect("the read")
        .into_iter()
        .filter(|row| row.enabled)
        .count();
    assert_eq!(on, 0);

    // The passkey comes first; after it the account can prove itself, so a step takes a proof.
    let (first, _) = pk.register_passkey(&d1, &s1, "Laptop", None, None).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.json());
}

#[tokio::test]
async fn an_account_with_only_passkeys_stores_a_first_prf_copy_without_a_proof_but_never_a_second()
{
    let pk = pk();
    let (d1, s1) = pk.signed_in("sso@example.org").await;
    make_unprovable(&pk, &s1);
    let (first, _) = pk.register_passkey(&d1, &s1, "Laptop", None, None).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.json());
    let id = first.json()["id"].as_str().expect("an id").to_owned();
    let uri = format!("/kem/v1/account/passkeys/{id}/prf");
    let token = Some(s1.access_token.as_str());
    let copy = |bytes: &[u8]| json!({"wrappedKey": b64(bytes), "keyVersion": FIRST_KEY_VERSION});

    // No master password and no second step: nothing the session could prove it with that the
    // passkey does not already open, and the first copy goes in.
    let stored = pk.call(&d1, "PUT", &uri, token, Some(copy(&WRAP))).await;
    assert_eq!(stored.status, StatusCode::NO_CONTENT, "{:?}", stored.json());
    // A second one would replace it: that needs a proof, and a bare try is refused.
    let replaced = pk
        .call(&d1, "PUT", &uri, token, Some(copy(&[0x6b; 92])))
        .await;
    assert_eq!(
        replaced.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replaced.json()
    );
}

#[tokio::test]
async fn the_first_passkey_of_an_account_with_nothing_to_prove_with_needs_a_fresh_session() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sso@example.org").await;
    make_unprovable(&pk, &s1);
    // The sign-in is six minutes old, still inside the token's life but not fresh.
    pk.app.clock.advance(Duration::minutes(6));
    let (late, _) = pk.register_passkey(&d1, &s1, "Laptop", None, None).await;
    assert_eq!(late.status, StatusCode::BAD_REQUEST, "{:?}", late.json());
    assert_eq!(late.problem(), "sign-in-again", "{:?}", late.json());
    assert!(
        late.json()["detail"]
            .as_str()
            .is_some_and(|d| d.contains("not fresh")),
        "{:?}",
        late.json()
    );
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(0)
    );
}

// ---------------------------------------------------------------------------------------------
// Security keys

/// Registers a security key for the account through the enrolment routes.
async fn enrol_key(
    pk: &Pk,
    client: &Client,
    session: &Session,
    name: &str,
) -> SoftwareAuthenticator {
    let token = Some(session.access_token.as_str());
    let started = pk
        .call(
            client,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    assert_eq!(
        options["authenticatorSelection"]["userVerification"],
        "discouraged"
    );
    let mut authenticator = authenticator();
    let proof = pk.password_proof(client, session).await;
    let confirmed = pk
        .call(
            client,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({
                "name": name,
                "credential": authenticator.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());
    assert_eq!(confirmed.json()["enabled"], true);
    authenticator
}

#[tokio::test]
async fn the_first_security_key_gives_the_account_a_recovery_code() {
    let pk = pk();
    let (client, session) = pk.signed_in("sam@example.org").await;
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    assert!(
        pk.app
            .store
            .recovery_code(user)
            .await
            .expect("the read")
            .is_none(),
        "no code before the first second step"
    );
    enrol_key(&pk, &client, &session, "Yubi").await;
    assert!(
        pk.app
            .store
            .recovery_code(user)
            .await
            .expect("the read")
            .is_some(),
        "turning on a security key makes the recovery code"
    );
}

#[tokio::test]
async fn listing_the_security_keys_does_not_spend_the_sign_in_budget() {
    let pk = pk();
    let (client, session) = pk.signed_in("sam@example.org").await;
    // The web lists them on every tab return; from one address that is far more than the 10 a
    // minute sign-ins get, and none of it may be refused.
    for round in 0..30 {
        let listed = client
            .get_authed("/kem/v1/account/two-factor/webauthn", &session.access_token)
            .await;
        assert_eq!(listed.status, StatusCode::OK, "read #{round}");
    }
}

#[tokio::test]
async fn a_security_key_answers_the_second_step_of_a_password_sign_in() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = enrol_key(&pk, &d1, &s1, "Yubi").await;

    // A new device signs in with the password and is asked for the second step.
    let d2 = pk.device();
    let first = sign_in_reply(&d2, "sam@example.org", test_device()).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());
    let first = first.json();
    assert_eq!(first["status"], "two_factor_required");
    assert_eq!(first["methods"], json!(["webauthn"]));
    let challenge = first["challenge"].clone();

    let asked = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn/options",
            None,
            Some(json!({"challenge": challenge})),
        )
        .await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let options = asked.json()["options"].clone();
    assert_eq!(options["allowCredentials"][0]["type"], "public-key");
    assert_eq!(
        options["extensions"]["appid"],
        "https://kemlock.test/app-id.json"
    );
    assert_eq!(options["userVerification"], "discouraged");

    let answer = json!({"challenge": challenge, "credential": key.get(&options)});
    let signed = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn",
            None,
            Some(answer.clone()),
        )
        .await;
    assert_eq!(signed.status, StatusCode::OK, "{:?}", signed.json());
    let s2 = Session::from_tokens(&signed.json());
    assert_eq!(s2.user_id, s1.user_id);
    assert_ne!(s2.device_id, s1.device_id);

    // The same answer again finds no challenge to answer.
    let replay = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn",
            None,
            Some(answer),
        )
        .await;
    assert_eq!(
        replay.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        replay.json()
    );
}

#[tokio::test]
async fn the_second_step_refuses_another_device_key_a_wrong_key_and_a_made_up_challenge() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = enrol_key(&pk, &d1, &s1, "Yubi").await;
    let d2 = pk.device();
    let first = sign_in_reply(&d2, "sam@example.org", test_device())
        .await
        .json();
    let challenge = first["challenge"].clone();
    assert_eq!(
        pk.key_options(&pk.device(), json!({"challenge": challenge}))
            .await
            .status,
        StatusCode::UNAUTHORIZED,
        "a device with another DPoP key"
    );
    assert_eq!(
        pk.key_options(&d2, json!({"challenge": b64(&[1, 2, 3])}))
            .await
            .status,
        StatusCode::BAD_REQUEST
    );

    // An answer from a key the account doesn't have is refused and uses the challenge up.
    let asked = pk.key_options(&d2, json!({"challenge": challenge})).await;
    let options = asked.json()["options"].clone();
    let mut stranger = authenticator();
    let wrong = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn",
            None,
            Some(json!({"challenge": challenge, "credential": stranger.get(&options)})),
        )
        .await;
    assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    let late = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn",
            None,
            Some(json!({"challenge": challenge, "credential": key.get(&options)})),
        )
        .await;
    assert_eq!(late.status, StatusCode::UNAUTHORIZED, "{:?}", late.json());
}

#[tokio::test]
async fn a_security_key_beside_an_authenticator_app_needs_a_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let enrol = pk
        .call(&d1, "POST", "/kem/v1/account/two-factor/totp", token, None)
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = pk.password_proof(&d1, &s1).await;
    let confirmed = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/totp/confirm",
            token,
            Some(json!({"code": totp_now(&pk.app, &secret), "proof": proof})),
        )
        .await;
    assert_eq!(
        confirmed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        confirmed.json()
    );

    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({"name": "Yubi", "credential": authenticator().create(&options)})),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
}

#[tokio::test]
async fn a_passkey_beside_an_authenticator_app_needs_a_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let enrol = pk
        .call(&d1, "POST", "/kem/v1/account/two-factor/totp", token, None)
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let proof = pk.password_proof(&d1, &s1).await;
    let confirmed = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/totp/confirm",
            token,
            Some(json!({"code": totp_now(&pk.app, &secret), "proof": proof})),
        )
        .await;
    assert_eq!(
        confirmed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        confirmed.json()
    );

    // A stolen session alone can't add a passkey, which signs in without the password or the
    // second step.
    let started = pk
        .call(&d1, "POST", "/kem/v1/account/passkeys/options", token, None)
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let credential = authenticator().create(&options);
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({"name": "Laptop", "credential": credential})),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));

    // The refusal left the registration in progress: a current code finishes it.
    let added = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/passkeys",
            token,
            Some(json!({
                "name": "Laptop",
                "credential": credential,
                "proof": totp_now(&pk.app, &secret),
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::CREATED, "{:?}", added.json());
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(1)
    );
}

#[tokio::test]
async fn a_security_key_that_isnt_ours_is_not_registered() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    let options = started.json()["options"].clone();
    let mut elsewhere = SoftwareAuthenticator::new("evil.test", common::DOMAIN);
    let proof = pk.password_proof(&d1, &s1).await;
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({
                "name": "Phish",
                "credential": elsewhere.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
    // Still no second step: a password sign-in gives tokens.
    let signed = sign_in_reply(&pk.device(), "sam@example.org", test_device())
        .await
        .json();
    assert_eq!(signed["status"], "signed_in");
}

#[tokio::test]
async fn a_refused_security_key_registration_does_not_spend_the_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = started.json()["options"].clone();
    let mut elsewhere = SoftwareAuthenticator::new("evil.test", common::DOMAIN);
    let proof = pk.password_proof(&d1, &s1).await;
    let refused = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({
                "name": "Phish",
                "credential": elsewhere.create(&options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // Start registration again and retry with a genuine key and the same one-time proof: the
    // failed registration must not have spent it.
    let retry_started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(
        retry_started.status,
        StatusCode::OK,
        "{:?}",
        retry_started.json()
    );
    let retry_options = retry_started.json()["options"].clone();
    let added = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({
                "name": "Yubi",
                "credential": authenticator().create(&retry_options),
                "proof": proof,
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.json());
    assert_eq!(added.json()["enabled"], true);
}

// ---------------------------------------------------------------------------------------------
// A security key or passkey as a fresh proof

impl Pk {
    /// `proof/webauthn/options`: the options to answer a fresh proof with.
    async fn proof_options(&self, client: &Client, session: &Session) -> Reply {
        self.call(
            client,
            "POST",
            "/kem/v1/account/two-factor/proof/webauthn/options",
            Some(&session.access_token),
            None,
        )
        .await
    }

    /// Removes the security key in slot 1 with `proof`, the request every proof-gated route shares.
    async fn remove_key_with(&self, client: &Client, session: &Session, proof: Value) -> Reply {
        self.call(
            client,
            "DELETE",
            "/kem/v1/account/two-factor/webauthn/1",
            Some(&session.access_token),
            Some(json!({ "proof": proof })),
        )
        .await
    }
}

#[tokio::test]
async fn a_security_key_answer_is_a_proof_that_works_once() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = enrol_key(&pk, &d1, &s1, "Yubi").await;
    // A spare, added with the first key as the proof: there is something to remove, and the key
    // that answers stays.
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let added = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({
                "name": "Spare",
                "credential": authenticator().create(&started.json()["options"]),
                "proof": { "webauthn": key.get(&options) },
            })),
        )
        .await;
    assert_eq!(added.status, StatusCode::OK, "{:?}", added.json());
    let spare = added.json()["keys"][1]["id"].as_u64().expect("the spare");

    let asked = pk.proof_options(&d1, &s1).await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let options = asked.json()["options"].clone();
    assert_eq!(options["allowCredentials"][0]["type"], "public-key");
    let answer = json!({ "webauthn": key.get(&options) });

    // A wrong string is still refused, as before: the string form is unchanged.
    let wrong = pk.remove_key_with(&d1, &s1, json!("000000")).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST, "{:?}", wrong.json());

    let removed = pk
        .call(
            &d1,
            "DELETE",
            &format!("/kem/v1/account/two-factor/webauthn/{spare}"),
            token,
            Some(json!({ "proof": answer.clone() })),
        )
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.json());
    assert_eq!(removed.json()["enabled"], true);

    // The same answer again finds no challenge, though the key it came from is still there.
    let replay = pk.remove_key_with(&d1, &s1, answer).await;
    assert_eq!(
        replay.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replay.json()
    );
    // And a new answer of that key removes it.
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let last = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(last.status, StatusCode::OK, "{:?}", last.json());
    assert_eq!(last.json()["enabled"], false);
}

#[tokio::test]
async fn a_passkey_answer_is_a_proof_and_needs_user_verification() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    // The passkey first: with a second step on, adding one takes a fresh proof.
    let (_, mut passkey) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let _key = enrol_key(&pk, &d1, &s1, "Yubi").await;

    // Without user verification the passkey proves nothing, as at sign-in; the challenge is spent.
    passkey.set_user_verified(false);
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let weak = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": passkey.get(&options) }))
        .await;
    assert_eq!(weak.status, StatusCode::BAD_REQUEST, "{:?}", weak.json());

    passkey.set_user_verified(true);
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let removed = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": passkey.get(&options) }))
        .await;
    assert_eq!(removed.status, StatusCode::OK, "{:?}", removed.json());
}

#[tokio::test]
async fn an_answer_to_another_challenge_is_no_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = enrol_key(&pk, &d1, &s1, "Yubi").await;

    // A challenge made for a sign-in's second step, answered correctly, proves nothing here.
    let d2 = pk.device();
    let first = sign_in_reply(&d2, "sam@example.org", test_device())
        .await
        .json();
    let challenge = first["challenge"].clone();
    let asked = pk.key_options(&d2, json!({"challenge": challenge})).await;
    let options = asked.json()["options"].clone();
    let refused = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );

    // And a proof answer is no second step: the proof challenge is not the sign-in's.
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let step = pk
        .call(
            &d2,
            "POST",
            "/kem/v1/auth/two-factor/webauthn",
            None,
            Some(json!({"challenge": challenge, "credential": key.get(&options)})),
        )
        .await;
    assert_eq!(step.status, StatusCode::UNAUTHORIZED, "{:?}", step.json());

    // The key is still there.
    let listed = pk
        .call(
            &d1,
            "GET",
            "/kem/v1/account/two-factor/webauthn",
            Some(&s1.access_token),
            None,
        )
        .await;
    assert_eq!(listed.json()["keys"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn an_account_without_a_key_gets_no_proof_options_and_another_accounts_key_proves_nothing() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let none = pk.proof_options(&d1, &s1).await;
    assert_eq!(none.status, StatusCode::NOT_FOUND, "{:?}", none.json());

    // Sam has a key; Alex has one too, and answers Sam's challenge with it.
    let _sams = enrol_key(&pk, &d1, &s1, "Sam's").await;
    let (d2, s2) = pk.signed_in("alex@example.org").await;
    let mut alexs = enrol_key(&pk, &d2, &s2, "Alex's").await;
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let refused = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": alexs.get(&options) }))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
}

/// A key enrolled, then the authenticator app turned on beside it with the key's answer as the
/// proof (which also gives the account its recovery code). Returns the key.
async fn key_and_recovery_code(
    pk: &Pk,
    client: &Client,
    session: &Session,
) -> SoftwareAuthenticator {
    let mut key = enrol_key(pk, client, session, "Yubi").await;
    let token = Some(session.access_token.as_str());
    let enrol = pk
        .call(
            client,
            "POST",
            "/kem/v1/account/two-factor/totp",
            token,
            None,
        )
        .await;
    let secret = enrol.json()["secret"]
        .as_str()
        .expect("a secret")
        .to_owned();
    let options = pk.proof_options(client, session).await.json()["options"].clone();
    let confirmed = pk
        .call(
            client,
            "POST",
            "/kem/v1/account/two-factor/totp/confirm",
            token,
            Some(json!({
                "code": totp_now(&pk.app, &secret),
                "proof": { "webauthn": key.get(&options) },
            })),
        )
        .await;
    assert_eq!(
        confirmed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        confirmed.json()
    );
    key
}

impl Pk {
    async fn recovery_code_with(&self, client: &Client, session: &Session, proof: Value) -> Reply {
        self.call(
            client,
            "POST",
            "/kem/v1/account/two-factor/recovery-code",
            Some(&session.access_token),
            Some(json!({ "proof": proof })),
        )
        .await
    }
}

#[tokio::test]
async fn a_key_answer_reveals_the_recovery_code_once() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = key_and_recovery_code(&pk, &d1, &s1).await;
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let answer = json!({ "webauthn": key.get(&options) });
    let shown = pk.recovery_code_with(&d1, &s1, answer.clone()).await;
    assert_eq!(shown.status, StatusCode::OK, "{:?}", shown.json());
    assert!(shown.json()["code"].is_string());
    let replay = pk.recovery_code_with(&d1, &s1, answer).await;
    assert_eq!(
        replay.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        replay.json()
    );
}

#[tokio::test]
async fn a_proof_stores_the_counter_so_an_older_answer_is_refused() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = key_and_recovery_code(&pk, &d1, &s1).await;
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let first = pk
        .recovery_code_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.json());

    // A cloned authenticator that is behind the stored counter is refused.
    key.set_counter(0);
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let stale = pk
        .recovery_code_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(stale.status, StatusCode::BAD_REQUEST, "{:?}", stale.json());

    // One that is ahead is accepted.
    key.set_counter(50);
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let ahead = pk
        .recovery_code_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(ahead.status, StatusCode::OK, "{:?}", ahead.json());
}

#[tokio::test]
async fn an_answer_with_another_users_handle_is_refused() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let started = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn",
            token,
            None,
        )
        .await;
    let mut options = started.json()["options"].clone();
    // The key is made for another user handle than the account's.
    let target = if options.get("publicKey").is_some() {
        &mut options["publicKey"]
    } else {
        &mut options
    };
    target["user"]["id"] = json!(b64(&[7; 16]));
    let mut key = authenticator();
    let proof = pk.password_proof(&d1, &s1).await;
    let confirmed = pk
        .call(
            &d1,
            "POST",
            "/kem/v1/account/two-factor/webauthn/confirm",
            token,
            Some(json!({"name": "Odd", "credential": key.create(&options), "proof": proof})),
        )
        .await;
    assert_eq!(confirmed.status, StatusCode::OK, "{:?}", confirmed.json());

    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let refused = pk
        .remove_key_with(&d1, &s1, json!({ "webauthn": key.get(&options) }))
        .await;
    assert_eq!(
        refused.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        refused.json()
    );
}

#[tokio::test]
async fn proof_options_require_verification_for_a_security_key_too() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let mut key = enrol_key(&pk, &d1, &s1, "Yubi").await;
    // A security key alone is asked to verify too: a touch of a key someone picked up proves nothing.
    let keys_only = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    assert_eq!(keys_only["userVerification"], "required");

    // The key answers the proof the new passkey needs, with a second step on.
    let proof = json!({ "webauthn": key.get(&keys_only) });
    let _passkey = pk
        .new_passkey_with(&d1, &s1, "Laptop", None, Some(proof))
        .await;
    let both = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    assert_eq!(both["userVerification"], "required");
}

#[test]
fn the_openapi_document_names_the_routes() {
    let doc = serde_json::to_value(PasskeysApiDoc::openapi()).expect("serialises");
    let paths = doc["paths"].as_object().expect("paths");
    for (path, method) in [
        ("/kem/v1/auth/passkey/options", "post"),
        ("/kem/v1/auth/passkey/verify", "post"),
        ("/kem/v1/account/passkeys", "get"),
        ("/kem/v1/account/passkeys", "post"),
        ("/kem/v1/account/passkeys/options", "post"),
        ("/kem/v1/account/passkeys/{id}", "patch"),
        ("/kem/v1/account/passkeys/{id}", "delete"),
        ("/kem/v1/account/passkeys/{id}/prf", "put"),
        ("/kem/v1/account/two-factor/webauthn", "post"),
        ("/kem/v1/account/two-factor/webauthn", "get"),
        ("/kem/v1/account/two-factor/webauthn/{slot}", "delete"),
        ("/kem/v1/account/two-factor/webauthn/confirm", "post"),
        ("/kem/v1/auth/two-factor/webauthn/options", "post"),
        ("/kem/v1/auth/two-factor/webauthn", "post"),
        ("/kem/v1/account/two-factor/proof/webauthn/options", "post"),
    ] {
        assert!(paths[path][method].is_object(), "{method} {path}");
    }
    // Twelve paths: the {slot} one is the security keys' removal.
    assert_eq!(paths.len(), 12);
}

#[tokio::test]
async fn a_passkey_that_is_not_there_costs_no_proof() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let token = Some(s1.access_token.as_str());
    let (id, _) = pk.new_passkey(&d1, &s1, "Laptop", None).await;

    let proof = pk.password_proof(&d1, &s1).await;
    let unknown = format!("/kem/v1/account/passkeys/{}", uuid::Uuid::new_v4());
    let missing = pk
        .call(
            &d1,
            "DELETE",
            &unknown,
            token,
            Some(json!({"proof": proof})),
        )
        .await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    // The same one-time proof still works.
    let deleted = pk
        .call(
            &d1,
            "DELETE",
            &format!("/kem/v1/account/passkeys/{id}"),
            token,
            Some(json!({"proof": proof})),
        )
        .await;
    assert_eq!(
        deleted.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        deleted.json()
    );
}

#[tokio::test]
async fn deleting_the_last_passkey_of_a_passwordless_non_sso_account_answers_409_last_way_in() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("last-way@example.org").await;
    make_unprovable(&pk, &s1);
    let (first, mut auth) = pk.register_passkey(&d1, &s1, "Laptop", None, None).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.json());
    let id = first.json()["id"].as_str().expect("an id").to_owned();
    let uri = format!("/kem/v1/account/passkeys/{id}");
    let token = Some(s1.access_token.as_str());

    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let proof = json!({ "webauthn": auth.get(&options) });
    let refused = pk
        .call(&d1, "DELETE", &uri, token, Some(json!({ "proof": proof })))
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.json());
    assert_eq!(refused.problem(), "last-way-in");
    assert_eq!(
        pk.passkeys(&d1, &s1).await.as_array().map(Vec::len),
        Some(1)
    );

    // With a confirmed SSO identity, deleting the last passkey is allowed.
    let user = UserId(uuid::Uuid::parse_str(&s1.user_id).expect("a UUID"));
    pk.app.store.set_confirmed_sso(user, true);
    let options = pk.proof_options(&d1, &s1).await.json()["options"].clone();
    let proof = json!({ "webauthn": auth.get(&options) });
    let allowed = pk
        .call(&d1, "DELETE", &uri, token, Some(json!({ "proof": proof })))
        .await;
    assert_eq!(
        allowed.status,
        StatusCode::NO_CONTENT,
        "{:?}",
        allowed.json()
    );
    assert_eq!(pk.passkeys(&d1, &s1).await, json!([]));
}

#[tokio::test]
async fn an_account_with_no_password_turns_signed_only_writes_off_with_its_passkey() {
    let pk = pk();
    let (d1, s1) = pk.signed_in("sam@example.org").await;
    let (_, mut authenticator) = pk.new_passkey(&d1, &s1, "Laptop", None).await;
    let flag = format!("/kem/v1/owners/user:{}/signed-writes", s1.user_id);
    let token = Some(s1.access_token.as_str());
    let on = pk.call(&d1, "PUT", &flag, token, None).await;
    assert_eq!(on.status, StatusCode::NO_CONTENT, "{:?}", on.json());
    make_unprovable(&pk, &s1);

    // There is no password to give, and a session alone is not enough.
    let bare = pk.call(&d1, "DELETE", &flag, token, Some(json!({}))).await;
    assert_eq!(bare.status, StatusCode::BAD_REQUEST, "{:?}", bare.json());

    let asked = pk.proof_options(&d1, &s1).await;
    assert_eq!(asked.status, StatusCode::OK, "{:?}", asked.json());
    let answer = authenticator.get(&asked.json()["options"]);
    let off = pk
        .call(
            &d1,
            "DELETE",
            &flag,
            token,
            Some(json!({"proof": {"webauthn": answer}})),
        )
        .await;
    assert_eq!(off.status, StatusCode::NO_CONTENT, "{:?}", off.body);
}
