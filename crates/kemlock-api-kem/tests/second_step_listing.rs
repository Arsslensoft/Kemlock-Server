//! The second steps a password sign-in lists are the ones this server can answer: an emailed code
//! only when it can mail, and an account whose methods it can't answer at all still owes a second
//! step (an empty list), so its recovery code is the way in.

mod common;

use axum::http::StatusCode;
use common::{App, register_and_sign_in, sign_in_reply, test_device};
use kemlock_app::ports::{Clock, SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo};
use kemlock_app::two_step::{PURPOSE_EMAIL, TwoStepSettings};
use kemlock_domain::UserId;
use serde_json::json;

const EMAIL: &str = "sam@example.org";

/// An account with an emailed code on, signed in once on a first device.
async fn account_with_email(app: &App) {
    let session = register_and_sign_in(&app.client(), EMAIL).await;
    let user = UserId(uuid::Uuid::parse_str(&session.user_id).expect("a UUID"));
    app.store
        .put(&TwoFactor {
            user,
            method: TwoFactorMethod::Email,
            sealed_secret: app.crypto.seal(
                PURPOSE_EMAIL,
                br#"{"email":"old.address@example.org","last_token":null,"token_sent":1700000000,"attempts":0}"#,
            ),
            enabled: true,
            created_at: app.clock.now(),
        })
        .await
        .expect("the row is stored");
}

#[tokio::test]
async fn a_server_that_cannot_mail_lists_no_emailed_code_but_still_asks_for_a_second_step() {
    let app = App::new(true);
    account_with_email(&app).await;
    app.api.set_two_step_settings(TwoStepSettings::default());

    let reply = sign_in_reply(&app.client(), EMAIL, test_device()).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    let answer = reply.json();
    assert_eq!(answer["status"], "two_factor_required");
    assert_eq!(answer["methods"], json!([]));
    assert!(answer["challenge"].is_string());
    assert!(answer.get("access_token").is_none());
}

#[tokio::test]
async fn a_server_that_can_mail_lists_the_emailed_code() {
    let app = App::new(true);
    account_with_email(&app).await;
    app.api.set_two_step_settings(TwoStepSettings {
        email_enabled: true,
        ..TwoStepSettings::default()
    });

    let reply = sign_in_reply(&app.client(), EMAIL, test_device()).await;
    assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
    assert_eq!(reply.json()["methods"], json!(["email"]));
}
