//! The Bitwarden API's two-step management routes on an account the Kemlock API guards: one with a
//! second step on and an OPAQUE enrolment. The Kemlock rule is that neither a stolen session nor
//! the password alone changes second steps, and the Kemlock API takes the recovery code as a fresh
//! proof, so these routes (which take only the master password hash) must not hand out the
//! recovery code or a method's key, or change a method. An account with no enrolment keeps
//! Vaultwarden's behaviour.

mod common;

use axum::http::StatusCode;
use common::{HASH, Harness};
use kemlock_app::event_reader::{EventQuery, EventReader};
use kemlock_app::ports::UserRepo;
use kemlock_crypto::totp;
use kemlock_domain::UserId;
use serde_json::{Value, json};
use time::Duration;

const EMAIL: &str = "ada@example.com";
const REFUSED: &str = "Manage two-step login from the Kemlock web vault";

fn base32_decode(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("not base32: {text}"),
        };
        buffer = (buffer << 5) | u32::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).expect("a byte"));
            buffer &= (1 << bits) - 1;
        }
    }
    out
}

/// Turns the authenticator on through the web vault's two calls, as a Compatible account does.
async fn turn_on_authenticator(h: &Harness, token: &str) -> String {
    let (_, offered) = h
        .json(
            "POST",
            "/api/two-factor/get-authenticator",
            Some(token),
            Some(json!({"masterPasswordHash": HASH})),
        )
        .await;
    let key = offered["authenticator"]["key"]
        .as_str()
        .expect("a key")
        .to_owned();
    let code = totp::code_at(
        &base32_decode(&key),
        u64::try_from(h.env.time().unix_timestamp()).expect("a time"),
    );
    let (status, body) = h
        .json(
            "PUT",
            "/api/two-factor/authenticator",
            Some(token),
            Some(json!({
                "key": key,
                "token": code,
                "userVerificationToken": offered["userVerificationToken"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    key
}

/// Gives the account what a finished OPAQUE enrolment leaves: a record, and published keys.
async fn enrol_opaque(h: &Harness, user: UserId, record: bool) {
    let mut account = UserRepo::by_id(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    if record {
        account.opaque_record = Some(vec![1; 32]);
        account.wrapped_root_key = vec![2; 92];
    }
    account.public_bundle = vec![3; 16];
    account.bundle_signature = vec![4; 8];
    account.sealed_private_keys = vec![5; 8];
    account.key_version = 1;
    UserRepo::update(&h.store, &account).await.expect("updates");
}

async fn recovery_code(h: &Harness, token: &str) -> (StatusCode, Value) {
    h.json(
        "POST",
        "/api/two-factor/get-recover",
        Some(token),
        Some(json!({"masterPasswordHash": HASH})),
    )
    .await
}

/// Every route of the management set, with a body that parses, and the method it takes.
fn management_calls(key: &str) -> Vec<(&'static str, &'static str, Value)> {
    let password = json!({"masterPasswordHash": HASH});
    let verification = json!("a.verification.token");
    vec![
        ("POST", "/api/two-factor/get-recover", password.clone()),
        (
            "POST",
            "/api/two-factor/get-authenticator",
            password.clone(),
        ),
        (
            "PUT",
            "/api/two-factor/authenticator",
            json!({"key": key, "token": "123456", "userVerificationToken": verification}),
        ),
        (
            "POST",
            "/api/two-factor/authenticator",
            json!({"key": key, "token": "123456", "userVerificationToken": verification}),
        ),
        (
            "DELETE",
            "/api/two-factor/authenticator",
            json!({"key": key, "userVerificationToken": verification}),
        ),
        ("POST", "/api/two-factor/get-email", password.clone()),
        (
            "POST",
            "/api/two-factor/send-email",
            json!({"email": EMAIL, "userVerificationToken": verification}),
        ),
        (
            "PUT",
            "/api/two-factor/email",
            json!({"email": EMAIL, "token": "123456", "userVerificationToken": verification}),
        ),
        (
            "DELETE",
            "/api/two-factor/email",
            json!({"userVerificationToken": verification}),
        ),
        ("POST", "/api/two-factor/get-webauthn", password),
        (
            "POST",
            "/api/two-factor/get-webauthn-challenge",
            json!({"masterPasswordHash": HASH, "userVerificationToken": verification}),
        ),
        (
            "PUT",
            "/api/two-factor/webauthn",
            json!({
                "id": 1,
                "name": "key",
                "deviceResponse": {},
                "masterPasswordHash": HASH,
                "userVerificationToken": verification,
            }),
        ),
        (
            "DELETE",
            "/api/two-factor/webauthn",
            json!({"id": 1, "masterPasswordHash": HASH}),
        ),
    ]
}

#[tokio::test]
async fn an_enrolled_account_with_a_second_step_refuses_every_management_call() {
    let h = Harness::with_webauthn().await;
    let (token, user) = h.signed_in(EMAIL).await;
    let key = turn_on_authenticator(&h, &token).await;
    enrol_opaque(&h, user, true).await;
    h.events.take();

    for (method, path, body) in management_calls(&key) {
        let (status, answer) = h.json(method, path, Some(&token), Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{method} {path}: {answer}");
        assert!(
            answer.to_string().contains(REFUSED),
            "{method} {path}: {answer}"
        );
    }

    // Nothing was shown or changed: the authenticator is still on, and no read of the recovery code
    // was logged.
    let (_, list) = h.json("GET", "/api/two-factor", Some(&token), None).await;
    assert_eq!(list["data"][0]["type"], 0);
    assert_eq!(list["data"][0]["enabled"], true);
    let logged = h
        .store
        .read_events(&EventQuery::new(
            "account.recovery_code_shown",
            h.env.time() - Duration::days(1),
            h.env.time() + Duration::days(1),
            10,
        ))
        .await
        .expect("reads");
    assert!(logged.is_empty());
}

#[tokio::test]
async fn keys_a_dropped_record_leaves_still_count_as_an_enrolment() {
    // A Bitwarden password change drops the OPAQUE record and leaves the published keys, until the
    // app enrols again; the account stays guarded meanwhile.
    let h = Harness::new().await;
    let (token, user) = h.signed_in(EMAIL).await;
    turn_on_authenticator(&h, &token).await;
    enrol_opaque(&h, user, false).await;

    let (status, answer) = recovery_code(&h, &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.to_string().contains(REFUSED), "{answer}");
}

#[tokio::test]
async fn an_account_with_no_enrolment_keeps_vaultwardens_behaviour_and_logs_a_read() {
    let h = Harness::new().await;
    let (token, user) = h.signed_in(EMAIL).await;
    turn_on_authenticator(&h, &token).await;

    let (status, shown) = recovery_code(&h, &token).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(shown["code"].as_str().map(str::len), Some(32));
    let (status, _) = h
        .json(
            "POST",
            "/api/two-factor/get-authenticator",
            Some(&token),
            Some(json!({"masterPasswordHash": HASH})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Reading the recovery code is on the log.
    let logged = h
        .store
        .read_events(&EventQuery::new(
            "account.recovery_code_shown",
            h.env.time() - Duration::days(1),
            h.env.time() + Duration::days(1),
            10,
        ))
        .await
        .expect("reads");
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].actor, Some(user));
}

#[tokio::test]
async fn an_enrolled_account_with_no_second_step_manages_them_as_before() {
    let h = Harness::new().await;
    let (token, user) = h.signed_in(EMAIL).await;
    enrol_opaque(&h, user, true).await;

    // No second step is on, so nothing is guarded: there is no code yet, and the first step can
    // be turned on (the Kemlock API asks for no proof for the first step either).
    let (status, shown) = recovery_code(&h, &token).await;
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(shown["code"], Value::Null);
    turn_on_authenticator(&h, &token).await;

    // Now it is on, and the routes are refused.
    let (status, answer) = recovery_code(&h, &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.to_string().contains(REFUSED), "{answer}");
}
