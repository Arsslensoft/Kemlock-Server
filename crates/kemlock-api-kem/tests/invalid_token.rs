//! Every access-token refusal path in `extract.rs` sets `WWW-Authenticate: DPoP
//! error="invalid_token"` (RFC 9449, section 7.1), while missing/non-DPoP credentials, DPoP proof
//! errors and wrong fresh proofs never do.

mod common;

use axum::http::StatusCode;
use common::{App, Req, Session, b64, register_and_sign_in, unb64};
use kemlock_api_kem::JwsTokenSigner;
use kemlock_app::ports::{Clock, DeviceRepo, TokenSigner};
use kemlock_crypto::ed25519;
use kemlock_domain::{DeviceId, UserId};
use serde_json::json;
use time::Duration;
use uuid::Uuid;

const INVALID_TOKEN: &str = r#"DPoP error="invalid_token""#;

fn assert_invalid_token(reply: &common::Reply) {
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{:?}", reply.json());
    assert_eq!(
        reply.header("www-authenticate"),
        Some(INVALID_TOKEN),
        "expected invalid_token header, got {:?}",
        reply.header("www-authenticate")
    );
}

fn assert_not_invalid_token(reply: &common::Reply) {
    assert!(
        reply
            .header("www-authenticate")
            .is_none_or(|h| !h.contains("invalid_token")),
        "unexpected invalid_token header: {:?}",
        reply.header("www-authenticate")
    );
}

#[tokio::test]
async fn malformed_and_invalid_signature_tokens_set_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;

    // Non-JWT / malformed format.
    let malformed = client.get_authed("/kem/v1/sync", "not-a-jwt").await;
    assert_invalid_token(&malformed);

    // Tampered signature on an otherwise valid token.
    let mut tampered = session.access_token.clone();
    let replacement = if tampered.ends_with('A') { 'B' } else { 'A' };
    tampered.pop();
    tampered.push(replacement);
    let bad_sig = client.get_authed("/kem/v1/sync", &tampered).await;
    assert_invalid_token(&bad_sig);

    // Valid JWS signed by a different signing key.
    let claims = app
        .api
        .signer
        .verify(&session.access_token, app.clock.now())
        .expect("the freshly issued token verifies");
    let foreign_signer = JwsTokenSigner::new(ed25519::SigningKey::from_seed(&[2u8; 32]));
    let foreign = foreign_signer.sign(&claims);
    let wrong_key = client.get_authed("/kem/v1/sync", &foreign).await;
    assert_invalid_token(&wrong_key);
}

#[tokio::test]
async fn expired_access_token_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;

    app.clock.advance(Duration::minutes(11));
    let expired = client
        .get_authed("/kem/v1/sync", &session.access_token)
        .await;
    assert_invalid_token(&expired);
}

#[tokio::test]
async fn dpop_key_mismatch_sets_invalid_token() {
    let app = App::new(true);
    let owner = app.client();
    let session = register_and_sign_in(&owner, "sam@example.org").await;

    let other_device = app.client();
    let mismatch = other_device
        .get_authed("/kem/v1/sync", &session.access_token)
        .await;
    assert_invalid_token(&mismatch);
}

#[tokio::test]
async fn revoked_device_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let device_id = DeviceId(Uuid::parse_str(&session.device_id).expect("device uuid"));
    DeviceRepo::remove(&app.store, device_id)
        .await
        .expect("device removed");

    let revoked = client
        .get_authed("/kem/v1/sync", &session.access_token)
        .await;
    assert_invalid_token(&revoked);
    assert_eq!(revoked.problem(), "session-ended");
}

#[tokio::test]
async fn security_stamp_change_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let user_id = UserId(Uuid::parse_str(&session.user_id).expect("user uuid"));
    let mut user = app.store.user(user_id).expect("the account exists");
    user.security_stamp = Uuid::new_v4();
    app.store.put_user(user);

    let stale = client
        .get_authed("/kem/v1/sync", &session.access_token)
        .await;
    assert_invalid_token(&stale);
    assert_eq!(stale.problem(), "session-ended");
}

#[tokio::test]
async fn revoked_refresh_family_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let first = register_and_sign_in(&client, "sam@example.org").await;

    // Rotate twice, then replay the first refresh token past the time a retry is given, so the
    // family is revoked and the device's DPoP key binding is cleared.
    let rotated = client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": first.refresh_token}),
        )
        .await;
    assert_eq!(rotated.status, StatusCode::OK, "{:?}", rotated.json());
    let second = Session::from_tokens(&rotated.json());
    let next = client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": second.refresh_token}),
        )
        .await;
    assert_eq!(next.status, StatusCode::OK, "{:?}", next.json());
    app.clock.advance(time::Duration::seconds(61));

    let replayed = client
        .post(
            "/kem/v1/auth/token",
            json!({"grantType": "refresh_token", "refreshToken": first.refresh_token}),
        )
        .await;
    assert_eq!(
        replayed.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        replayed.json()
    );

    // The still-unexpired access token from the revoked family is now refused with invalid_token.
    let refused = client
        .get_authed("/kem/v1/sync", &second.access_token)
        .await;
    assert_invalid_token(&refused);
    assert_eq!(refused.problem(), "session-ended");
}

#[tokio::test]
async fn unknown_user_token_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;
    let mut claims = app
        .api
        .signer
        .verify(&session.access_token, app.clock.now())
        .expect("the freshly issued token verifies");
    claims.user = UserId::random();
    let ghost = app.api.signer.sign(&claims);

    let refused = client.get_authed("/kem/v1/sync", &ghost).await;
    assert_invalid_token(&refused);
}

#[tokio::test]
async fn missing_credentials_and_dpop_proof_errors_do_not_set_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;

    // Missing Authorization header.
    let missing = client.get("/kem/v1/sync").await;
    assert_eq!(missing.status, StatusCode::UNAUTHORIZED);
    assert_not_invalid_token(&missing);

    // Wrong Authorization scheme.
    let bearer = client
        .send(
            "GET",
            "/kem/v1/sync",
            Req {
                headers: vec![("authorization", format!("Bearer {}", session.access_token))],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bearer.status, StatusCode::UNAUTHORIZED);
    assert_not_invalid_token(&bearer);

    // Empty DPoP token.
    let empty = client
        .send(
            "GET",
            "/kem/v1/sync",
            Req {
                headers: vec![("authorization", "DPoP   ".to_owned())],
                ..Req::default()
            },
        )
        .await;
    assert_eq!(empty.status, StatusCode::UNAUTHORIZED);
    assert_not_invalid_token(&empty);

    // Missing DPoP proof header.
    let no_proof = client
        .send(
            "GET",
            "/kem/v1/sync",
            Req {
                access_token: Some(&session.access_token),
                no_proof: true,
                ..Req::default()
            },
        )
        .await;
    assert_eq!(no_proof.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_proof.problem(), "invalid-dpop-proof");
    assert_not_invalid_token(&no_proof);

    // Wrong `ath` in DPoP proof.
    let wrong_ath = client.proof_for("GET", "/kem/v1/sync", Some("some-other-token"));
    let bad_ath = client
        .once(
            "GET",
            "/kem/v1/sync",
            &Req {
                access_token: Some(&session.access_token),
                proof: Some(wrong_ath),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(bad_ath.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_ath.problem(), "invalid-dpop-proof");
    assert_not_invalid_token(&bad_ath);

    // Missing DPoP nonce on a fresh client.
    let fresh = app.client();
    let no_nonce = fresh
        .once(
            "GET",
            "/kem/v1/sync",
            &Req {
                access_token: Some(&session.access_token),
                ..Req::default()
            },
        )
        .await;
    assert_eq!(no_nonce.status, StatusCode::UNAUTHORIZED);
    assert_eq!(no_nonce.problem(), "use-dpop-nonce");
    assert_not_invalid_token(&no_nonce);
}

#[tokio::test]
async fn wrong_proof_on_authenticated_route_never_sets_invalid_token() {
    let app = App::new(true);
    let client = app.client();
    let session = register_and_sign_in(&client, "sam@example.org").await;

    // Wrong TOTP confirmation code returns 401 without `invalid_token`.
    let enrol = client
        .post_authed(
            "/kem/v1/account/two-factor/totp",
            &session.access_token,
            json!({}),
        )
        .await;
    assert_eq!(enrol.status, StatusCode::OK, "{:?}", enrol.json());
    let wrong_totp = client
        .post_authed(
            "/kem/v1/account/two-factor/totp/confirm",
            &session.access_token,
            json!({"code": "nope"}),
        )
        .await;
    assert_eq!(
        wrong_totp.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        wrong_totp.json()
    );
    assert_not_invalid_token(&wrong_totp);

    // Wrong password fresh proof (OPAQUE reauthentication) returns 401 without `invalid_token`. A wrong
    // password already fails in the client's own finish, so the proof is a finished one, altered.
    let (state, request) =
        kemlock_crypto::opaque::client_login_start(&common::PASSWORD).expect("client login start");
    let started = client
        .post(
            "/kem/v1/auth/opaque/start",
            json!({"email": "sam@example.org", "request": b64(&request)}),
        )
        .await;
    assert_eq!(started.status, StatusCode::OK, "{:?}", started.json());
    let started = started.json();
    let response = unb64(started["response"].as_str().expect("response"));
    let (mut finalization, _, _) =
        kemlock_crypto::opaque::client_login_finish(state, &common::PASSWORD, &response)
            .expect("client login finish");
    finalization[0] ^= 1;
    let wrong_password = client
        .post_authed(
            "/kem/v1/account/two-factor/recovery-code",
            &session.access_token,
            json!({"proof": {"password": {
                "loginState": started["loginState"],
                "finalization": b64(&finalization),
            }}}),
        )
        .await;
    assert_eq!(
        wrong_password.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        wrong_password.json()
    );
    assert_not_invalid_token(&wrong_password);

    // Wrong code fresh proof returns 400 without `invalid_token`.
    let wrong_code = client
        .post_authed(
            "/kem/v1/account/two-factor/recovery-code",
            &session.access_token,
            json!({"proof": "wrong-code"}),
        )
        .await;
    assert_eq!(
        wrong_code.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        wrong_code.json()
    );
    assert_not_invalid_token(&wrong_code);
}
