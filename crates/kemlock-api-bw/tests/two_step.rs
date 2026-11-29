//! Emailed codes on the Bitwarden API: the setup routes the web vault calls, the second step's 400
//! and the answers to it, with a pretend mail sender; and Duo and YubiKeys, which are no longer
//! supported: their routes answer as Vaultwarden with no Duo integration and no Yubico keys, and
//! a row an account kept from before is never listed nor offered.

mod common;

use axum::body::Body;
use axum::http::StatusCode;
use common::{HASH, Harness, SERVER_KEY};
use kemlock_api_bw::TwoStepParts;
use kemlock_app::notices::{BoxFuture, Notice, Notices, Outbox};
use kemlock_app::ports::{TwoFactor, TwoFactorMethod, TwoFactorRepo};
use kemlock_app::two_step::{PURPOSE_DUO, PURPOSE_EMAIL, PURPOSE_YUBIKEY, TwoStepSettings};
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::UserId;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};

const EMAIL: &str = "ada@example.com";
const OTP: &str = "cccccccccccckhvfhkbjtkjlkhdfhjcehcbvlnbtjhgv";
const DEVICE: &str = "6a3c5f2e-9d1b-4c7e-8a40-0f9e7d6c5b4a";
const NOTE: &str = "<To use the global Duo keys, please leave these fields untouched>";

#[derive(Clone, Default)]
struct Mailbox(Arc<Mutex<Vec<(String, String)>>>);

impl Outbox for Mailbox {
    fn deliver(&self, notice: Notice) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            if let Notice::TwoStepCode(code) = notice {
                self.0
                    .lock()
                    .expect("the mailbox lock")
                    .push((code.to.as_str().to_owned(), code.code.clone()));
            }
        })
    }
}

impl Mailbox {
    fn last(&self) -> (String, String) {
        self.0
            .lock()
            .expect("the mailbox lock")
            .last()
            .cloned()
            .expect("a code was mailed")
    }

    fn count(&self) -> usize {
        self.0.lock().expect("the mailbox lock").len()
    }
}

struct Fx {
    h: Harness,
    mailbox: Mailbox,
}

impl Fx {
    async fn with(settings: TwoStepSettings) -> Self {
        let mailbox = Mailbox::default();
        let h = Harness::with_two_step(
            TwoStepParts {
                settings,
                notices: Notices::with_outbox(Arc::new(mailbox.clone())),
            },
            false,
        )
        .await;
        Fx { h, mailbox }
    }

    /// A server that can mail.
    async fn new() -> Self {
        Fx::with(TwoStepSettings {
            email_enabled: true,
            ..TwoStepSettings::default()
        })
        .await
    }

    /// A row as the move from Vaultwarden writes it: its JSON, sealed.
    async fn imported(&self, user: UserId, method: TwoFactorMethod, purpose: &str, json: &str) {
        TwoFactorRepo::put(
            &self.h.store,
            &TwoFactor {
                user,
                method,
                sealed_secret: ServerSeal::new(&SERVER_KEY).seal(purpose, json.as_bytes()),
                enabled: true,
                created_at: self.h.env.time(),
            },
        )
        .await
        .expect("the row is stored");
    }

    /// How many two-step rows the account has, on or off.
    async fn rows(&self, user: UserId) -> usize {
        TwoFactorRepo::list(&self.h.store, user)
            .await
            .expect("the rows are read")
            .len()
    }

    async fn post(&self, token: &str, path: &str, body: Value) -> (StatusCode, Value) {
        self.h
            .json(
                "POST",
                &format!("/api/two-factor/{path}"),
                Some(token),
                Some(body),
            )
            .await
    }

    /// The password sign-in a client makes before it has a code.
    async fn first_step(&self) -> (StatusCode, Value) {
        self.h.token(&Harness::password_fields(EMAIL, HASH)).await
    }

    /// The sign-in with a provider's answer.
    async fn second_step(&self, provider: &str, code: &str) -> (StatusCode, Value) {
        let mut fields = Harness::password_fields(EMAIL, HASH);
        fields.push(("twoFactorProvider", provider));
        fields.push(("twoFactorToken", code));
        self.h.token(&fields).await
    }
}

// ---------------------------------------------------------------------------------------------
// Email.

#[tokio::test]
async fn email_is_set_up_with_the_web_vaults_calls_and_answers_the_second_step() {
    let fx = Fx::new().await;
    let (token, _) = fx.h.signed_in(EMAIL).await;

    let (status, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": "wrong"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid password");
    let (status, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": HASH}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["email"], json!({"enabled": false, "email": null}));
    let verification = body["userVerificationToken"]
        .as_str()
        .expect("a token")
        .to_owned();

    // A code goes to the address; a wrong one is refused, the right one turns the method on.
    let (status, body) = fx
        .post(
            &token,
            "send-email",
            json!({"email": "mfa@example.com", "userVerificationToken": verification}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({}));
    let (to, code) = fx.mailbox.last();
    assert_eq!(to, "mfa@example.com");
    let (status, body) = fx
        .h
        .json(
            "PUT",
            "/api/two-factor/email",
            Some(&token),
            Some(json!({"email": "mfa@example.com", "token": "wrong!", "userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Token is invalid");
    let (status, body) = fx
        .h
        .json(
            "PUT",
            "/api/two-factor/email",
            Some(&token),
            Some(json!({"email": "mfa@example.com", "token": code, "userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The list and the method's own page show it.
    let (status, body) =
        fx.h.json("GET", "/api/two-factor", Some(&token), None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "data": [{"enabled": true, "type": 1, "object": "twoFactorProvider"}],
            "object": "list",
            "continuationToken": null,
        })
    );
    let (_, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": HASH}))
        .await;
    assert_eq!(
        body["email"],
        json!({"enabled": true, "email": "mfa@example.com"})
    );

    // Signing in now asks for the code, with the address hidden.
    let (status, body) = fx.first_step().await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "Two factor required.");
    assert_eq!(body["TwoFactorProviders"], json!(["1"]));
    assert_eq!(
        body["TwoFactorProviders2"],
        json!({"1": {"Email": "***@example.com"}})
    );
    let before = fx.mailbox.count();
    let (status, body) =
        fx.h.json(
            "POST",
            "/api/two-factor/send-email-login",
            None,
            Some(json!({"email": EMAIL, "masterPasswordHash": HASH, "deviceIdentifier": DEVICE})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(fx.mailbox.count(), before + 1);
    let (to, code) = fx.mailbox.last();
    assert_eq!(to, "mfa@example.com");

    let (status, body) = fx.second_step("1", "wrong!").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["message"]
            .as_str()
            .expect("a message")
            .starts_with("Token is invalid! IP: "),
        "{body}"
    );
    let (status, body) = fx.second_step("1", &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body["access_token"].is_string());
    // A code is good once.
    let (status, _) = fx.second_step("1", &code).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Taking the method off lets the password alone in again.
    let (status, _) =
        fx.h.json(
            "DELETE",
            "/api/two-factor/email",
            Some(&token),
            Some(json!({"userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = fx.first_step().await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn the_routes_that_change_a_method_need_the_token_the_password_check_hands_out() {
    let fx = Fx::new().await;
    let (token, _) = fx.h.signed_in(EMAIL).await;
    let (status, body) = fx
        .post(
            &token,
            "send-email",
            json!({"email": "mfa@example.com", "userVerificationToken": "not a token"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid user verification token");
    assert_eq!(fx.mailbox.count(), 0);
    let (status, _) =
        fx.h.json(
            "DELETE",
            "/api/two-factor/yubikey",
            Some(&token),
            Some(json!({"userVerificationToken": "x"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // And a call with no bearer token is refused outright.
    let (status, _) =
        fx.h.json(
            "POST",
            "/api/two-factor/get-duo",
            None,
            Some(json!({"masterPasswordHash": HASH})),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn send_email_login_follows_vaultwardens_checks() {
    let fx = Fx::new().await;
    let user = fx.h.account(EMAIL, HASH).await;
    let ask = |hash: Value| {
        let fx = &fx;
        async move {
            fx.h.json(
                "POST",
                "/api/two-factor/send-email-login",
                None,
                Some(json!({"email": EMAIL, "masterPasswordHash": hash})),
            )
            .await
        }
    };
    // No email method yet.
    let (status, body) = ask(json!(HASH)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Two factor not found");
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old@example.com","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let (status, body) = ask(json!("wrong")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["message"],
        "Username or password is incorrect. Try again"
    );
    let (status, bytes) = {
        let (status, _, bytes) =
            fx.h.send(
                "POST",
                "/api/two-factor/send-email-login",
                &[("content-type", "application/json")],
                Body::from(json!({"email": EMAIL, "masterPasswordHash": HASH}).to_string()),
            )
            .await;
        (status, bytes)
    };
    assert_eq!(status, StatusCode::OK);
    assert!(bytes.is_empty());
    assert_eq!(fx.mailbox.last().0, "old@example.com");
}

#[tokio::test]
async fn a_server_that_cannot_mail_offers_no_email_codes() {
    let fx = Fx::with(TwoStepSettings::default()).await;
    let (token, user) = fx.h.signed_in(EMAIL).await;
    let (status, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": HASH}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let verification = body["userVerificationToken"].as_str().expect("a token");
    let (status, body) = fx
        .post(
            &token,
            "send-email",
            json!({"email": "mfa@example.com", "userVerificationToken": verification}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["message"],
        "email codes are not enabled on this server"
    );
    // An account moved from Vaultwarden with an email method can't be let in without it, nor
    // asked for a code that could never arrive.
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old@example.com","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let (status, body) = fx.first_step().await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["message"],
        "No enabled and usable two factor providers are available for this account"
    );
}

#[tokio::test]
async fn a_setup_that_was_never_confirmed_is_no_second_step() {
    let fx = Fx::new().await;
    let (token, user) = fx.h.signed_in(EMAIL).await;
    // An authenticator that was started and never confirmed leaves a row that is off.
    TwoFactorRepo::put(
        &fx.h.store,
        &TwoFactor {
            user,
            method: TwoFactorMethod::Totp,
            sealed_secret: vec![0; 32],
            enabled: false,
            created_at: fx.h.env.time(),
        },
    )
    .await
    .expect("the row is stored");

    let (status, body) = fx.first_step().await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) =
        fx.h.json("GET", "/api/accounts/profile", Some(&token), None)
            .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["twoFactorEnabled"], false);
}

// ---------------------------------------------------------------------------------------------
// YubiKey: no longer supported, answered as Vaultwarden with no Yubico keys answers.

#[tokio::test]
async fn the_yubikey_routes_answer_as_a_server_with_no_yubico_keys() {
    let fx = Fx::new().await;
    let (token, _) = fx.h.signed_in(EMAIL).await;

    // The page's own call refuses before it looks at anything.
    for body in [
        json!({"masterPasswordHash": HASH}),
        json!({"masterPasswordHash": "wrong"}),
        json!({}),
    ] {
        let (status, answer) = fx.post(&token, "get-yubikey", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
        assert_eq!(answer["message"], "Yubico support is disabled");
    }

    // The save needs the form's fields and the token the password check hands out, then refuses.
    let (_, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": HASH}))
        .await;
    let verification = body["userVerificationToken"]
        .as_str()
        .expect("a token")
        .to_owned();
    let (status, _) = fx
        .post(
            &token,
            "yubikey",
            json!({"key1": OTP, "key2": "", "userVerificationToken": verification}),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "no `nfc`");
    let (status, body) = fx
        .post(
            &token,
            "yubikey",
            json!({"key1": OTP, "key2": "", "nfc": false, "userVerificationToken": "not a token"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid user verification token");
    let (status, body) = fx
        .post(
            &token,
            "yubikey",
            json!({"key1": OTP, "key2": "", "nfc": false, "userVerificationToken": verification}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Yubico support is disabled");
    let (status, body) = fx
        .h
        .json(
            "PUT",
            "/api/two-factor/yubikey",
            Some(&token),
            Some(json!({"key1": OTP, "key2": "ffffffffffff", "nfc": true, "userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Yubico support is disabled");

    // Nothing was registered: no method, no second step.
    let (_, listed) =
        fx.h.json("GET", "/api/two-factor", Some(&token), None)
            .await;
    assert_eq!(listed["data"], json!([]));
    let (status, _) = fx.first_step().await;
    assert_eq!(status, StatusCode::OK);
}

// ---------------------------------------------------------------------------------------------
// Duo: no longer supported, answered as Vaultwarden with no Duo integration answers.

#[tokio::test]
async fn the_duo_routes_answer_as_a_server_with_no_duo_integration() {
    let fx = Fx::new().await;
    let (token, _) = fx.h.signed_in(EMAIL).await;

    let (status, body) = fx
        .post(&token, "get-duo", json!({"masterPasswordHash": "wrong"}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid password");
    let (status, body) = fx
        .post(&token, "get-duo", json!({"masterPasswordHash": HASH}))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["duo"],
        json!({"enabled": false, "host": null, "clientSecret": null, "clientId": null})
    );
    let verification = body["userVerificationToken"]
        .as_str()
        .expect("a token")
        .to_owned();

    // The token is checked first.
    let (status, body) = fx
        .post(
            &token,
            "duo",
            json!({"host": "api-own.duosecurity.com", "clientSecret": "own-secret-key", "clientId": "DIOWNOWNOWNOWNOWNOWN", "userVerificationToken": "not a token"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Invalid user verification token");

    // Fields left alone mean the global keys, which this server has none of.
    for (host, secret, id) in [
        (NOTE, NOTE, NOTE),
        ("", "own-secret-key", "DIOWNOWNOWNOWNOWNOWN"),
        ("api-own.duosecurity.com", "  ", "DIOWNOWNOWNOWNOWNOWN"),
        ("api-own.duosecurity.com", "own-secret-key", NOTE),
    ] {
        let (status, body) = fx
            .post(
                &token,
                "duo",
                json!({"host": host, "clientSecret": secret, "clientId": id, "userVerificationToken": verification}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{host}");
        assert_eq!(body["message"], "this server has no Duo keys to use");
    }
    // Keys of the account's own can't be validated, whichever way they are sent.
    let own = json!({"host": "api-own.duosecurity.com", "clientSecret": "own-secret-key", "clientId": "DIOWNOWNOWNOWNOWNOWN", "userVerificationToken": verification});
    let (status, body) = fx.post(&token, "duo", own.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Failed to validate Duo credentials");
    let (status, body) =
        fx.h.json("PUT", "/api/two-factor/duo", Some(&token), Some(own))
            .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Failed to validate Duo credentials");

    // Nothing was saved.
    let (_, body) = fx
        .post(&token, "get-duo", json!({"masterPasswordHash": HASH}))
        .await;
    assert_eq!(body["duo"]["enabled"], false);
    let (_, listed) =
        fx.h.json("GET", "/api/two-factor", Some(&token), None)
            .await;
    assert_eq!(listed["data"], json!([]));
    let (status, _) = fx.first_step().await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_duo_or_yubikey_row_an_account_kept_can_still_be_taken_off() {
    let fx = Fx::new().await;
    let (token, user) = fx.h.signed_in(EMAIL).await;
    fx.imported(
        user,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    fx.imported(user, TwoFactorMethod::Duo, PURPOSE_DUO, "")
        .await;
    let (_, body) = fx
        .post(&token, "get-duo", json!({"masterPasswordHash": HASH}))
        .await;
    let verification = body["userVerificationToken"]
        .as_str()
        .expect("a token")
        .to_owned();
    // Both rows are there and shut the account's password-only sign-in.
    assert_eq!(fx.rows(user).await, 2);
    assert_eq!(fx.first_step().await.0, StatusCode::BAD_REQUEST);

    for path in ["yubikey", "duo"] {
        let (status, _) =
            fx.h.json(
                "DELETE",
                &format!("/api/two-factor/{path}"),
                Some(&token),
                Some(json!({"userVerificationToken": verification})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{path}");
    }
    assert_eq!(fx.rows(user).await, 0);
    assert_eq!(fx.first_step().await.0, StatusCode::OK);
}

// ---------------------------------------------------------------------------------------------
// Accounts moved from Vaultwarden, and the providers together.

#[tokio::test]
async fn the_list_and_the_sign_in_leave_out_a_yubikey_and_a_duo_row_the_account_kept() {
    let fx = Fx::new().await;
    let (token, user) = fx.h.signed_in(EMAIL).await;
    fx.imported(
        user,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    // Vaultwarden keeps an empty string for an account on the global Duo integration.
    fx.imported(user, TwoFactorMethod::Duo, PURPOSE_DUO, "")
        .await;

    // Neither is listed, enabled as they are.
    let (status, body) =
        fx.h.json("GET", "/api/two-factor", Some(&token), None)
            .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({"data": [], "object": "list", "continuationToken": null})
    );

    // With an emailed code on beside them, only that is listed and offered.
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old.address@example.com","last_token":null,"token_sent":1700000000,"attempts":0}"#,
    )
    .await;
    let (_, body) =
        fx.h.json("GET", "/api/two-factor", Some(&token), None)
            .await;
    assert_eq!(
        body["data"],
        json!([{"enabled": true, "type": 1, "object": "twoFactorProvider"}])
    );
    let (status, body) = fx.first_step().await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["TwoFactorProviders"], json!(["1"]));
    assert_eq!(
        body["TwoFactorProviders2"],
        json!({"1": {"Email": "ol*********@example.com"}})
    );

    // The old email address still answers.
    fx.h.json(
        "POST",
        "/api/two-factor/send-email-login",
        None,
        Some(json!({"email": EMAIL, "masterPasswordHash": HASH})),
    )
    .await;
    let (to, code) = fx.mailbox.last();
    assert_eq!(to, "old.address@example.com");
    let (status, body) = fx.second_step("1", &code).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_provider_the_account_does_not_have_is_answered_with_the_choices() {
    let fx = Fx::new().await;
    let user = fx.h.account(EMAIL, HASH).await;
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old.address@example.com","last_token":null,"token_sent":1700000000,"attempts":0}"#,
    )
    .await;
    let (status, body) = fx.second_step("0", "123456").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error_description"], "Two factor required.");
    assert_eq!(body["TwoFactorProviders"], json!(["1"]));
    // Remember (5) and recovery (8) are special: they are looked at, not offered. A provider that
    // is not one of those and not on the account is simply asked again, Duo (2) and YubiKey (3)
    // among them: they are never offered.
    for provider in ["2", "3"] {
        let (status, body) = fx.second_step(provider, "x|y").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{provider}");
        assert_eq!(body["TwoFactorProviders"], json!(["1"]), "{provider}");
    }
}

#[tokio::test]
async fn an_account_with_only_a_yubikey_row_is_let_in_by_its_recovery_code_alone() {
    let fx = Fx::new().await;
    let (token, user) = fx.h.signed_in(EMAIL).await;

    // The account got a recovery code when it had a method on: an emailed code, set up and taken
    // off again; the code stays.
    let (_, body) = fx
        .post(&token, "get-email", json!({"masterPasswordHash": HASH}))
        .await;
    let verification = body["userVerificationToken"]
        .as_str()
        .expect("a token")
        .to_owned();
    let (status, _) = fx
        .post(
            &token,
            "send-email",
            json!({"email": "mfa@example.com", "userVerificationToken": verification}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, mailed) = fx.mailbox.last();
    let (status, body) = fx
        .h
        .json(
            "PUT",
            "/api/two-factor/email",
            Some(&token),
            Some(json!({"email": "mfa@example.com", "token": mailed, "userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, shown) = fx
        .post(&token, "get-recover", json!({"masterPasswordHash": HASH}))
        .await;
    let recovery = shown["code"].as_str().expect("a code").to_owned();
    let (status, _) =
        fx.h.json(
            "DELETE",
            "/api/two-factor/email",
            Some(&token),
            Some(json!({"userVerificationToken": verification})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);

    // Now only a YubiKey row is left, as a move from Vaultwarden leaves it.
    fx.imported(
        user,
        TwoFactorMethod::YubiKey,
        PURPOSE_YUBIKEY,
        r#"{"keys":["cccccccccccc"],"nfc":false}"#,
    )
    .await;
    let no_providers = "No enabled and usable two factor providers are available for this account";
    let (status, body) = fx.first_step().await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], no_providers);
    assert!(body["TwoFactorProviders"].is_null(), "{body}");
    // A YubiKey code is no answer, nor is a provider that was never offered.
    for provider in ["3", "2", "1"] {
        let (status, body) = fx.second_step(provider, OTP).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{provider}");
        assert_eq!(body["message"], no_providers, "{provider}");
        assert!(body["access_token"].is_null(), "{provider}");
    }

    // The recovery code (8) is taken: a wrong one is refused, the right one signs in and switches
    // the row off with the code spent.
    let (status, body) = fx
        .second_step("8", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["message"], "Two-step token is invalid. Try again.");
    let (status, body) = fx.second_step("8", &recovery).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let recovered = body["access_token"].as_str().expect("a token").to_owned();
    let (_, listed) =
        fx.h.json("GET", "/api/two-factor", Some(&recovered), None)
            .await;
    assert_eq!(listed["data"], json!([]));
    assert!(
        TwoFactorRepo::list(&fx.h.store, user)
            .await
            .expect("reads")
            .is_empty(),
        "the legacy row went with the rest"
    );
    let (status, _) = fx.first_step().await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn send_email_login_answers_alike_for_no_account_no_hash_and_a_wrong_hash() {
    let fx = Fx::new().await;
    let user = fx.h.account(EMAIL, HASH).await;
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old@example.com","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let ask = |email: &'static str, body: Value| {
        let fx = &fx;
        async move {
            let mut full = json!({"email": email});
            full.as_object_mut()
                .expect("an object")
                .extend(body.as_object().expect("an object").clone());
            fx.h.json("POST", "/api/two-factor/send-email-login", None, Some(full))
                .await
        }
    };
    let answers = [
        ask("nobody@example.com", json!({"masterPasswordHash": HASH})).await,
        ask(EMAIL, json!({})).await,
        ask(EMAIL, json!({"masterPasswordHash": "wrong"})).await,
    ];
    for (status, body) in &answers {
        assert_eq!(*status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["message"],
            "Username or password is incorrect. Try again"
        );
    }
    assert_eq!(fx.mailbox.count(), 0, "nothing was mailed");
}

#[tokio::test]
async fn an_account_may_ask_for_five_emailed_codes_in_a_window() {
    let fx = Fx::new().await;
    let user = fx.h.account(EMAIL, HASH).await;
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old@example.com","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let ask = || async {
        fx.h.json(
            "POST",
            "/api/two-factor/send-email-login",
            None,
            Some(json!({"email": EMAIL, "masterPasswordHash": HASH})),
        )
        .await
    };
    for _ in 0..5 {
        let (status, body) = ask().await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let (status, body) = ask().await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(body["message"], "Too many login requests");
    // The window runs out.
    fx.h.env.advance(time::Duration::minutes(16));
    let (status, body) = ask().await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test]
async fn a_stranger_asking_for_emailed_codes_with_a_wrong_hash_does_not_use_up_the_owners_mails() {
    let fx = Fx::new().await;
    let user = fx.h.account(EMAIL, HASH).await;
    fx.imported(
        user,
        TwoFactorMethod::Email,
        PURPOSE_EMAIL,
        r#"{"email":"old@example.com","last_token":null,"token_sent":0,"attempts":0}"#,
    )
    .await;
    let ask = |hash: &'static str| {
        let fx = &fx;
        async move {
            fx.h.json(
                "POST",
                "/api/two-factor/send-email-login",
                None,
                Some(json!({"email": EMAIL, "masterPasswordHash": hash})),
            )
            .await
        }
    };
    for _ in 0..8 {
        let (status, body) = ask("wrong").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(
            body["message"],
            "Username or password is incorrect. Try again"
        );
    }
    let (status, body) = ask(HASH).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}
