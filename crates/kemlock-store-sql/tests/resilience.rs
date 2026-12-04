//! Post-breach resilience SQL persistence tests:
//! - `UserResilience` (`secret_key_version`, `opaque_epoch`, `allow_web_vault`) preserved across `UserRepo::update`
//! - `OpaqueEpochRepo` (`opaque_epochs` lifecycle and user counting)
//! - `upgrade_to_kemlock_only` (mode switch, bundle history, Bitwarden hash/token erasure)
//! - `remove_password` (conditional password wipe)

mod common;

use common::{memory, unique_email, user};
use kemlock_app::bitwarden::{BwAccount, BwAccountRepo};
use kemlock_app::ports::{
    DeviceRepo, OpaqueEpochRepo, RefreshToken, TokenApi, TokenRepo, UserRepo,
};
use kemlock_domain::{
    AccountMode, Device, DeviceId, DeviceKind, OpaqueEpoch, OpaqueEpochStatus, User, UserResilience,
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
    store.set_resilience(u.id, custom).await.expect("set");
    assert_eq!(store.resilience(u.id).await.expect("read"), custom);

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
async fn upgrade_to_kemlock_only_wipes_bitwarden_secrets_and_tokens() {
    let store = memory().await;
    let mut before = user(&unique_email("compat"));
    before.mode = AccountMode::Compatible;
    UserRepo::insert(&store, &before)
        .await
        .expect("insert user");

    let bw = BwAccount {
        user: before.id,
        password_hash: vec![1, 2, 3, 4],
        salt: vec![5, 6, 7, 8],
        password_iterations: 600_000,
        kdf_type: 0,
        kdf_iterations: 600_000,
        kdf_memory: None,
        kdf_parallelism: None,
        akey: "2.fake|fake|fake".to_owned(),
        private_key: None,
        public_key: None,
        password_hint: None,
        api_key: Some("secret-api-key".to_owned()),
        avatar_color: None,
        revision_ms: 1_000,
    };
    BwAccountRepo::insert(&store, &bw).await.expect("insert bw");

    let dev_id = DeviceId::random();
    DeviceRepo::upsert(
        &store,
        &Device {
            id: dev_id,
            user: before.id,
            name: "BW Desktop".to_owned(),
            kind: DeviceKind::Bitwarden,
            dpop_jkt: None,
            created_at: before.created_at,
            last_seen_at: before.created_at,
        },
    )
    .await
    .expect("device");

    let bw_token_hash = [0x77u8; 32];
    TokenRepo::insert(
        &store,
        &RefreshToken {
            hash: bw_token_hash,
            family: Uuid::new_v4(),
            user: before.id,
            device: dev_id,
            security_stamp: before.security_stamp,
            created_at: before.created_at,
            expires_at: before.created_at + Duration::days(30),
            used_at: None,
            api: TokenApi::Bitwarden,
        },
    )
    .await
    .expect("bw token");

    let read_before = UserRepo::by_id(&store, before.id)
        .await
        .expect("read")
        .expect("exists");
    let after = User {
        mode: AccountMode::KemlockOnly,
        key_version: read_before.key_version + 1,
        public_bundle: vec![9; 80],
        bundle_signature: vec![8; 70],
        security_stamp: Uuid::new_v4(),
        updated_at: read_before.updated_at + Duration::seconds(10),
        ..read_before.clone()
    };
    let upgraded = store
        .upgrade_to_kemlock_only(
            &read_before,
            &after,
            UserResilience {
                secret_key_version: 1,
                opaque_epoch: 1,
                allow_web_vault: false,
                auth_protocol_version: 1,
            },
        )
        .await
        .expect("upgrade");
    assert!(upgraded);

    let stored_user = UserRepo::by_id(&store, before.id)
        .await
        .expect("read")
        .expect("exists");
    assert_eq!(stored_user.mode, AccountMode::KemlockOnly);
    assert_eq!(stored_user.key_version, read_before.key_version + 1);
    assert_eq!(
        store
            .resilience(before.id)
            .await
            .expect("res")
            .secret_key_version,
        1
    );

    let stored_bw = BwAccountRepo::get(&store, before.id)
        .await
        .expect("bw")
        .expect("bw row");
    assert!(stored_bw.password_hash.is_empty());
    assert!(stored_bw.salt.is_empty());
    assert!(stored_bw.api_key.is_none());
    assert!(
        TokenRepo::take(&store, bw_token_hash, after.updated_at)
            .await
            .expect("tok")
            .is_none()
    );

    // Now test remove_password on the upgraded Kemlock-only account
    let passwordless = User {
        opaque_record: None,
        wrapped_root_key: Vec::new(),
        security_stamp: Uuid::new_v4(),
        updated_at: stored_user.updated_at + Duration::seconds(10),
        ..stored_user.clone()
    };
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
