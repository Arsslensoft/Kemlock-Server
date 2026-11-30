//! `POST /api/accounts/password`, which Bitwarden apps and the CLI call to change the master
//! password, in the shapes and messages of Vaultwarden 1.37.5.

mod common;

use axum::http::StatusCode;
use common::{HASH, Harness};
use kemlock_app::bitwarden::BwAccountRepo;
use kemlock_app::event_reader::{EventQuery, EventReader};
use kemlock_app::ports::UserRepo;
use serde_json::{Value, json};
use time::Duration;

const EMAIL: &str = "ada@example.com";
const NEW_HASH: &str = "n3wAuthenticationHashOfTheNewPassword0123456789=";
const NEW_KEY: &str = "2.bmV3|d3JhcHBlZA==|bWFj";

fn change(old: &str, hint: Option<&str>) -> Value {
    json!({
        "masterPasswordHash": old,
        "newMasterPasswordHash": NEW_HASH,
        "masterPasswordHint": hint,
        "key": NEW_KEY,
    })
}

async fn refresh(h: &Harness, token: &str) -> StatusCode {
    h.token(&[
        ("grant_type", "refresh_token"),
        ("client_id", "mobile"),
        ("refresh_token", token),
    ])
    .await
    .0
}

/// The device that changes the password and a phone signed in beside it, each with its tokens.
struct Devices {
    caller: String,
    caller_refresh: String,
    phone: String,
    phone_refresh: String,
}

async fn two_devices(h: &Harness) -> (Devices, kemlock_domain::UserId) {
    let (caller, user) = h.signed_in(EMAIL).await;
    let caller_refresh = h.login(EMAIL, HASH).await["refresh_token"]
        .as_str()
        .expect("a refresh token")
        .to_owned();
    let mut phone = Harness::password_fields(EMAIL, HASH);
    phone.retain(|(k, _)| *k != "deviceIdentifier");
    phone.push(("deviceIdentifier", "1f0e2d3c-4b5a-4968-8776-655443322110"));
    let (status, body) = h.token(&phone).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = |key: &str| body[key].as_str().expect(key).to_owned();
    (
        Devices {
            caller,
            caller_refresh,
            phone: text("access_token"),
            phone_refresh: text("refresh_token"),
        },
        user,
    )
}

#[tokio::test]
async fn a_password_change_takes_the_new_hash_and_key_and_ends_every_session() {
    let h = Harness::new().await;
    let (d, user) = two_devices(&h).await;
    let (_, before) = h.json("GET", "/api/sync", Some(&d.caller), None).await;
    h.events.take();

    let (status, body) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&d.caller),
            Some(change(HASH, Some("  my hint  "))),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The old hash no longer signs in, the new one does, and the account holds the new wrapped key
    // and the trimmed hint.
    let (status, _) = h.token(&Harness::password_fields(EMAIL, HASH)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let fresh = h.login(EMAIL, NEW_HASH).await;
    let token = fresh["access_token"].as_str().expect("a token");
    let (status, synced) = h.json("GET", "/api/sync", Some(token), None).await;
    assert_eq!(status, StatusCode::OK, "{synced}");
    assert_eq!(synced["profile"]["key"], NEW_KEY);
    assert_ne!(
        synced["profile"]["securityStamp"], before["profile"]["securityStamp"],
        "the stamp moved"
    );
    let account = BwAccountRepo::get(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    assert_eq!(account.password_hint.as_deref(), Some("my hint"));

    // Every device's sign-in ended: the access tokens are refused, the refresh tokens are dead,
    // and the other devices are told to sign out.
    for token in [&d.caller, &d.phone] {
        let (status, _) = h.json("GET", "/api/sync", Some(token), None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        refresh(&h, &d.caller_refresh).await,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(refresh(&h, &d.phone_refresh).await, StatusCode::BAD_REQUEST);
    assert!(
        h.events
            .take()
            .iter()
            .any(|e| matches!(e, kemlock_app::bw_events::BwEvent::LogOut { .. }))
    );

    // The change is in the activity log.
    let logged = h
        .store
        .read_events(&EventQuery::new(
            "account.password_changed",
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
async fn a_wrong_password_or_a_missing_key_changes_nothing() {
    let h = Harness::new().await;
    let (caller, _) = h.signed_in(EMAIL).await;

    let (status, answer) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&caller),
            Some(change("not the hash", None)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(answer.to_string().contains("Invalid password"), "{answer}");

    // The protected user key is required, as Vaultwarden's body requires it.
    let (status, _) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&caller),
            Some(json!({
                "masterPasswordHash": HASH,
                "newMasterPasswordHash": NEW_HASH,
                "masterPasswordHint": null,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

    let (status, _) = h
        .json(
            "POST",
            "/api/accounts/password",
            None,
            Some(change(HASH, None)),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Nothing changed: the old hash still signs in and the session stands.
    h.login(EMAIL, HASH).await;
    let (status, _) = h.json("GET", "/api/sync", Some(&caller), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn an_account_that_enrolled_opaque_loses_the_record_that_proved_the_old_password() {
    let h = Harness::new().await;
    let (caller, user) = h.signed_in(EMAIL).await;
    let mut enrolled = UserRepo::by_id(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    enrolled.opaque_record = Some(vec![1; 32]);
    enrolled.wrapped_root_key = vec![2; 92];
    enrolled.public_bundle = vec![3; 16];
    enrolled.bundle_signature = vec![4; 8];
    enrolled.sealed_private_keys = vec![5; 8];
    enrolled.key_version = 1;
    UserRepo::update(&h.store, &enrolled)
        .await
        .expect("updates");

    let (status, body) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&caller),
            Some(change(HASH, None)),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let after = UserRepo::by_id(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    assert_eq!(after.opaque_record, None, "the old password's record goes");
    assert!(after.wrapped_root_key.is_empty(), "and the wrap under it");
    // The root key didn't change, so the keys sealed under it stay.
    assert_eq!(after.public_bundle, enrolled.public_bundle);
    assert_eq!(after.bundle_signature, enrolled.bundle_signature);
    assert_eq!(after.sealed_private_keys, enrolled.sealed_private_keys);
    assert_eq!(after.key_version, 1);
    // The stamp is the Kemlock API's too: its sessions end with the Bitwarden ones.
    assert_ne!(after.security_stamp, enrolled.security_stamp);
}

#[tokio::test]
async fn an_account_without_an_enrolment_has_nothing_of_the_kemlock_side_to_drop() {
    let h = Harness::new().await;
    let (caller, user) = h.signed_in(EMAIL).await;
    let before = UserRepo::by_id(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    let (status, _) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&caller),
            Some(change(HASH, None)),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let after = UserRepo::by_id(&h.store, user)
        .await
        .expect("reads")
        .expect("the account");
    assert_eq!(after.opaque_record, None);
    assert!(after.public_bundle.is_empty());
    assert_ne!(after.security_stamp, before.security_stamp);
}

#[tokio::test]
async fn wrong_password_on_authenticated_endpoints_counts_against_account_tries() {
    use kemlock_app::bitwarden::BwTryRepo;
    let h = Harness::new().await;
    let (caller, user) = h.signed_in(EMAIL).await;

    // Wrong password on /api/accounts/password
    let (status, _) = h
        .json(
            "POST",
            "/api/accounts/password",
            Some(&caller),
            Some(change("wrong-1", None)),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Wrong password on /api/accounts/api-key (protected.rs)
    let (status, _) = h
        .json(
            "POST",
            "/api/accounts/api-key",
            Some(&caller),
            Some(json!({ "masterPasswordHash": "wrong-2" })),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Reading the counter adds 1, so we should see 3 tries recorded in the account's password counter.
    let tries = BwTryRepo::count_try(
        &h.store,
        user,
        "password",
        h.env.time().unix_timestamp(),
        900,
    )
    .await
    .expect("count");
    assert_eq!(
        tries, 3,
        "wrong passwords on authenticated endpoints must count in BwTryRepo"
    );
}
