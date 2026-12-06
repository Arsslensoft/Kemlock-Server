//! `AdminUserRepo::account_facts`: what the account report reads of each account.
//!
//! The scenario runs on every backend that is available, as `admin.rs` does. A database kept
//! between runs holds other accounts, so every check names accounts of its own.

mod common;

use common::{device, external, file, memory, unique_email, user};
use kemlock_app::admin::{AccountFacts, AdminUserRepo};
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{DeviceRepo, TwoFactor, TwoFactorMethod, TwoFactorRepo, UserRepo};
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_domain::{Passkey, PasskeyId, RecoveryKit, UserId};
use kemlock_store_sql::SqlStore;
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

const T0: OffsetDateTime = datetime!(2026-12-01 10:00:00 UTC);

async fn account(store: &SqlStore, prefix: &str) -> UserId {
    let account = user(&unique_email(prefix));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    account.id
}

async fn facts_of(store: &SqlStore, id: UserId) -> AccountFacts {
    store
        .account_facts()
        .await
        .expect("the facts")
        .into_iter()
        .find(|f| f.id == id)
        .expect("the account is in the report")
}

async fn scenario(store: &SqlStore) {
    let secure = account(store, "facts-secure").await;
    let keyed = account(store, "facts-keyed").await;
    let bare = account(store, "facts-bare").await;

    // `secure`: an authenticator app, a Recovery Kit and two devices, one of them long quiet.
    TwoFactorRepo::put(
        store,
        &TwoFactor {
            user: secure,
            method: TwoFactorMethod::Totp,
            sealed_secret: vec![1; 40],
            enabled: true,
            created_at: T0,
        },
    )
    .await
    .expect("two-step");
    let kit = RecoveryKit {
        kit_id: "ABCDEFGH".to_owned(),
        wrapped_key: vec![7; 92],
        key_version: 1,
        created_at: T0,
    };
    assert!(
        store
            .insert_recovery_kit(secure, &kit)
            .await
            .expect("a kit")
    );
    let old = device(secure, "Old phone", T0 - Duration::days(200));
    let new = device(secure, "Laptop", T0);
    for d in [&old, &new] {
        DeviceRepo::upsert(store, d).await.expect("a device");
    }

    // `keyed`: a passkey and nothing else.
    let mut id = Uuid::new_v4().as_bytes().to_vec();
    id.resize(32, 0xab);
    PasskeyRepo::insert_passkey(
        store,
        &Passkey {
            id: PasskeyId::random(),
            user: keyed,
            credential_id: id,
            name: "Key".to_owned(),
            credential: br#"{"cred_id":"x","counter":0}"#.to_vec(),
            prf_wrap: None,
            created_at: T0,
            last_used_at: None,
        },
    )
    .await
    .expect("a passkey");

    // `bare` is disabled.
    store
        .set_disabled(bare, Some((T0, secure)))
        .await
        .expect("disabled");

    let secure_facts = facts_of(store, secure).await;
    assert!(secure_facts.two_step);
    assert!(!secure_facts.security_key);
    assert!(secure_facts.recovery_kit);
    assert!(!secure_facts.disabled);
    assert_eq!(secure_facts.devices, 2);
    assert_eq!(secure_facts.last_device_activity, Some(T0));
    assert_eq!(
        secure_facts.oldest_device_activity,
        Some(T0 - Duration::days(200))
    );

    let keyed_facts = facts_of(store, keyed).await;
    assert!(!keyed_facts.two_step);
    assert!(keyed_facts.security_key);
    assert!(!keyed_facts.recovery_kit);
    assert_eq!(keyed_facts.devices, 0);
    assert_eq!(keyed_facts.last_device_activity, None);
    assert_eq!(keyed_facts.oldest_device_activity, None);

    let bare_facts = facts_of(store, bare).await;
    assert!(!bare_facts.two_step && !bare_facts.security_key && !bare_facts.recovery_kit);
    assert!(bare_facts.disabled);
    assert!(bare_facts.email.starts_with("facts-bare-"));

    // A disabled two-step method doesn't count.
    TwoFactorRepo::put(
        store,
        &TwoFactor {
            user: bare,
            method: TwoFactorMethod::Totp,
            sealed_secret: vec![1; 40],
            enabled: false,
            created_at: T0,
        },
    )
    .await
    .expect("two-step");
    assert!(!facts_of(store, bare).await.two_step);
}

#[tokio::test]
async fn sqlite_in_memory() {
    scenario(&memory().await).await;
}

#[tokio::test]
async fn sqlite_in_a_file() {
    let (store, _dir) = file().await;
    scenario(&store).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        scenario(&store).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        scenario(&store).await;
    }
}
