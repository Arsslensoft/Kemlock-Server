//! Post-breach resilience SQL persistence tests:
//! - `UserResilience` (`secret_key_version`, `opaque_epoch`, `allow_web_vault`) preserved across `UserRepo::update`
//! - `OpaqueEpochRepo` (`opaque_epochs` lifecycle and user counting)
//! - `remove_password` (conditional password wipe)

mod common;

use common::{memory, unique_email, user};
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{OpaqueEpochRepo, StoreError, UserRepo};
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_domain::{
    OpaqueEpoch, OpaqueEpochStatus, Passkey, PasskeyId, PrfWrap, RecoveryKit, User, UserResilience,
};
use time::Duration;
use time::macros::datetime;
use uuid::Uuid;

#[tokio::test]
async fn resilience_round_trips_and_survives_user_updates() {
    let store = memory().await;
    let mut u = user(&unique_email("resilience"));
    UserRepo::insert(&store, &u).await.expect("insert");

    assert_eq!(
        store.resilience(u.id).await.expect("default"),
        UserResilience::default()
    );

    let custom = UserResilience {
        secret_key_version: 1,
        opaque_epoch: 3,
        allow_web_vault: false,
        auth_protocol_version: 2,
    };
    // set_resilience only updates credential resilience fields and leaves allow_web_vault alone.
    store.set_resilience(u.id, custom).await.expect("set");
    assert_eq!(
        store.resilience(u.id).await.expect("read"),
        UserResilience {
            allow_web_vault: true,
            ..custom
        }
    );

    // Only set_allow_web_vault toggles allow_web_vault, and a subsequent set_resilience keeps it.
    assert!(
        store
            .set_allow_web_vault(u.id, false)
            .await
            .expect("toggle off")
    );
    assert_eq!(store.resilience(u.id).await.expect("read off"), custom);
    store
        .set_resilience(
            u.id,
            UserResilience {
                allow_web_vault: true,
                ..custom
            },
        )
        .await
        .expect("set keeps allow_web_vault");
    assert_eq!(store.resilience(u.id).await.expect("still off"), custom);

    // Updating unrelated columns via UserRepo::update must not reset resilience columns
    u.name = Some("Updated Name".to_owned());
    UserRepo::update(&store, &u).await.expect("update");
    assert_eq!(store.resilience(u.id).await.expect("preserved"), custom);

    assert!(store.set_allow_web_vault(u.id, true).await.expect("toggle"));
    assert!(
        store
            .resilience(u.id)
            .await
            .expect("after toggle")
            .allow_web_vault
    );

    // Atomic insert_with_resilience writes the user and its resilience in one transaction.
    let u_atomic = user(&unique_email("resilience-atomic"));
    let initial = UserResilience {
        secret_key_version: 2,
        opaque_epoch: 4,
        allow_web_vault: true,
        auth_protocol_version: 2,
    };
    UserRepo::insert_with_resilience(&store, &u_atomic, initial)
        .await
        .expect("atomic insert");
    assert_eq!(
        store.resilience(u_atomic.id).await.expect("atomic read"),
        initial
    );
}

#[tokio::test]
async fn opaque_epochs_lifecycle_and_user_counts() {
    let store = memory().await;
    let t0 = datetime!(2026-12-02 12:00:00 UTC);

    let e1 = OpaqueEpoch {
        epoch: 1,
        status: OpaqueEpochStatus::Active,
        created_at: t0,
        retired_at: None,
    };
    store
        .put_opaque_epoch(&e1, &[0xAA; 64])
        .await
        .expect("put e1");

    let u1 = user(&unique_email("ep1"));
    UserRepo::insert(&store, &u1).await.expect("insert u1");
    assert_eq!(
        store.count_users_in_opaque_epoch(1).await.expect("count 1"),
        1
    );

    let e2 = OpaqueEpoch {
        epoch: 2,
        status: OpaqueEpochStatus::Active,
        created_at: t0 + Duration::hours(1),
        retired_at: None,
    };
    store
        .set_opaque_epoch_status(
            1,
            OpaqueEpochStatus::Retiring,
            Some(t0 + Duration::hours(1)),
        )
        .await
        .expect("retire e1");
    store
        .put_opaque_epoch(&e2, &[0xBB; 64])
        .await
        .expect("put e2");

    let listed = store.list_opaque_epochs().await.expect("list");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].0.status, OpaqueEpochStatus::Retiring);
    assert_eq!(listed[1].0.status, OpaqueEpochStatus::Active);

    // Migrate user to epoch 2, then delete retired epoch 1
    store
        .set_resilience(
            u1.id,
            UserResilience {
                secret_key_version: 1,
                opaque_epoch: 2,
                allow_web_vault: true,
                auth_protocol_version: 1,
            },
        )
        .await
        .expect("migrate u1");
    assert_eq!(
        store
            .count_users_in_opaque_epoch(1)
            .await
            .expect("count 1 empty"),
        0
    );
    assert_eq!(
        store.count_users_in_opaque_epoch(2).await.expect("count 2"),
        1
    );
    assert!(store.delete_opaque_epoch(1).await.expect("delete 1"));
}

#[tokio::test]
async fn remove_password_wipes_the_password_and_checks_the_row_it_read() {
    let store = memory().await;
    let mut before = user(&unique_email("passwordless"));
    before.opaque_record = Some(vec![1, 2, 3]);
    before.wrapped_root_key = vec![4; 60];
    UserRepo::insert(&store, &before)
        .await
        .expect("insert user");

    let stored_user = UserRepo::by_id(&store, before.id)
        .await
        .expect("read")
        .expect("exists");
    let passwordless = User {
        opaque_record: None,
        wrapped_root_key: Vec::new(),
        security_stamp: Uuid::new_v4(),
        updated_at: stored_user.updated_at + Duration::seconds(10),
        ..stored_user.clone()
    };
    // Without 2 PRF passkeys and a current Recovery Kit, remove_password refuses under the lock.
    assert_eq!(
        store.remove_password(&stored_user, &passwordless).await,
        Err(StoreError::PasswordlessNotReady)
    );

    let now = stored_user.updated_at;
    for i in 0u8..2 {
        PasskeyRepo::insert_passkey(
            &store,
            &Passkey {
                id: PasskeyId::random(),
                user: stored_user.id,
                credential_id: vec![0x30 + i; 32],
                name: format!("Key {i}"),
                credential: b"{}".to_vec(),
                prf_wrap: Some(PrfWrap {
                    wrapped_key: vec![0xaa; PrfWrap::WRAPPED_KEY_LEN],
                    key_version: stored_user.key_version,
                }),
                created_at: now,
                last_used_at: None,
            },
        )
        .await
        .expect("insert prf passkey");
    }
    RecoveryKitRepo::insert_recovery_kit(
        &store,
        stored_user.id,
        &RecoveryKit {
            kit_id: "ABCDEFGH".to_owned(),
            wrapped_key: vec![0xbb; PrfWrap::WRAPPED_KEY_LEN],
            key_version: stored_user.key_version,
            created_at: now,
        },
    )
    .await
    .expect("insert kit");

    assert!(
        store
            .remove_password(&stored_user, &passwordless)
            .await
            .expect("remove pw")
    );
    let final_user = UserRepo::by_id(&store, before.id)
        .await
        .expect("read")
        .expect("exists");
    assert!(final_user.opaque_record.is_none());
    assert!(final_user.wrapped_root_key.is_empty());

    // A second removal from the row as it was read before the first one is refused.
    assert!(
        !store
            .remove_password(&stored_user, &passwordless)
            .await
            .expect("remove pw again")
    );
}

#[tokio::test]
async fn opaque2_record_and_sealed_opaque2_epoch_persist_cleanly() {
    let store = memory().await;
    let t0 = datetime!(2026-12-03 10:00:00 UTC);

    let e1 = OpaqueEpoch {
        epoch: 1,
        status: OpaqueEpochStatus::Active,
        created_at: t0,
        retired_at: None,
    };
    store
        .put_opaque_epoch(&e1, &[0x11; 64])
        .await
        .expect("put e1");
    store
        .put_opaque2_epoch(1, &[0x22; 193])
        .await
        .expect("put opaque2 e1");
    let v2_epochs = store.list_opaque2_epochs().await.expect("list v2");
    assert_eq!(v2_epochs.len(), 1);
    assert_eq!(v2_epochs[0].1.as_deref(), Some(&[0x22; 193][..]));

    // Insert an opaque2 account (1,854-byte record starting with [2, 1, ...]).
    let mut u2 = user(&unique_email("opaque2"));
    let mut rec2 = vec![0x99u8; kemlock_domain::OPAQUE2_RECORD_LEN];
    rec2[0] = 2;
    rec2[1] = 1;
    u2.opaque_record = Some(rec2.clone());
    UserRepo::insert(&store, &u2).await.expect("insert u2");
    store
        .set_resilience(
            u2.id,
            UserResilience {
                secret_key_version: 2,
                opaque_epoch: 1,
                allow_web_vault: true,
                auth_protocol_version: 2,
            },
        )
        .await
        .expect("set res2");

    assert_eq!(
        store.opaque2_record(u2.id).await.expect("rec2"),
        Some(rec2.clone())
    );
    assert_eq!(
        store
            .resilience(u2.id)
            .await
            .expect("res2")
            .auth_protocol_version,
        2
    );
    // Epoch accounting still counts opaque2 accounts even though users.opaque_record is NULL!
    assert_eq!(
        store.count_users_in_opaque_epoch(1).await.expect("count 1"),
        1
    );
}
