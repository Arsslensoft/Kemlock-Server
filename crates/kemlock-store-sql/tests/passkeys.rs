//! The passkey ports: `PasskeyRepo` and `ChallengeRepo`.
//!
//! Each scenario runs on every backend that is available, as `unlock.rs` does: in-memory SQLite,
//! SQLite in a file, and PostgreSQL and MySQL when `KEMLOCK_TEST_POSTGRES_URL` /
//! `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{external, file, memory, unique_email, user};
use kemlock_app::passkeys::{ChallengeKind, ChallengeRepo, PasskeyRepo};
use kemlock_app::platform::Hasher;
use kemlock_app::ports::{Clock, Random, StoreError, UserRepo};
use kemlock_app::profile::RemovePassword;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_app::sso::{SsoIdentity, SsoIdentityRepo};
use kemlock_domain::{Passkey, PasskeyId, PrfWrap, RecoveryKit, UserId};
use kemlock_store_sql::SqlStore;
use std::sync::atomic::{AtomicU64, Ordering};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

#[derive(Default)]
struct TestEnv(AtomicU64);

impl Clock for TestEnv {
    fn now(&self) -> OffsetDateTime {
        T0 + Duration::seconds(self.0.fetch_add(1, Ordering::Relaxed) as i64 + 1)
    }
}

impl Random for TestEnv {
    fn fill(&self, buf: &mut [u8]) {
        let mut n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        for byte in buf {
            n = n.wrapping_mul(6364136223846793005).wrapping_add(1);
            *byte = (n >> 56) as u8;
        }
    }
}

impl Hasher for TestEnv {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        kemlock_crypto::hash::sha256(data)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> [u8; 32] {
        kemlock_crypto::hash::hmac_sha256(key, data)
    }
}

const T0: OffsetDateTime = datetime!(2026-11-23 10:00:00 UTC);

async fn account(store: &SqlStore, prefix: &str) -> UserId {
    let account = user(&unique_email(prefix));
    UserRepo::insert(store, &account)
        .await
        .expect("insert user");
    account.id
}

/// A credential id no other run shares: the id is unique across the whole table.
fn credential_id(len: usize) -> Vec<u8> {
    let mut id = Uuid::new_v4().as_bytes().to_vec();
    id.resize(len, 0xab);
    id
}

fn passkey(user: UserId, name: &str, created_at: OffsetDateTime) -> Passkey {
    Passkey {
        id: PasskeyId::random(),
        user,
        credential_id: credential_id(32),
        name: name.to_owned(),
        credential: br#"{"cred_id":"x","counter":0}"#.to_vec(),
        prf_wrap: None,
        created_at,
        last_used_at: None,
    }
}

async fn passkeys(store: &SqlStore) {
    let sam = account(store, "passkeys-sam").await;
    let ada = account(store, "passkeys-ada").await;
    let first = passkey(sam, "Laptop", T0);
    let second = Passkey {
        prf_wrap: Some(PrfWrap {
            wrapped_key: vec![7; 92],
            key_version: 1,
        }),
        ..passkey(sam, "Phone", T0 + Duration::minutes(1))
    };
    let foreign = passkey(ada, "Ada's", T0);
    for p in [&second, &first, &foreign] {
        PasskeyRepo::insert_passkey(store, p).await.expect("insert");
    }

    // An account's passkeys come back oldest first, as written, and only its own.
    assert_eq!(
        PasskeyRepo::passkeys_of(store, sam).await.expect("list"),
        vec![first.clone(), second.clone()]
    );
    assert_eq!(
        PasskeyRepo::passkeys_of(store, ada).await.expect("list"),
        vec![foreign.clone()]
    );
    assert_eq!(
        PasskeyRepo::passkey_by_credential(store, &second.credential_id)
            .await
            .expect("read"),
        Some(second.clone())
    );
    assert_eq!(
        PasskeyRepo::passkey_by_credential(store, &credential_id(32))
            .await
            .expect("read"),
        None
    );

    // A credential id is taken once across the whole server, and an account must exist.
    let clash = Passkey {
        credential_id: first.credential_id.clone(),
        ..passkey(ada, "Same device", T0)
    };
    assert_eq!(
        PasskeyRepo::insert_passkey(store, &clash).await,
        Err(StoreError::Duplicate)
    );
    assert_eq!(
        PasskeyRepo::insert_passkey(store, &passkey(UserId::random(), "Nobody's", T0)).await,
        Err(StoreError::NotFound)
    );

    // The longest credential id WebAuthn allows is 1,023 bytes.
    let long = Passkey {
        credential_id: credential_id(1023),
        ..passkey(sam, "Long id", T0 + Duration::minutes(2))
    };
    PasskeyRepo::insert_passkey(store, &long)
        .await
        .expect("a 1,023-byte id");
    assert_eq!(
        PasskeyRepo::passkey_by_credential(store, &long.credential_id)
            .await
            .expect("read"),
        Some(long.clone())
    );
    PasskeyRepo::delete_passkey(store, sam, long.id)
        .await
        .expect("delete");

    // Renaming is the owner's alone.
    PasskeyRepo::rename_passkey(store, sam, first.id, "Work laptop")
        .await
        .expect("rename");
    assert_eq!(
        PasskeyRepo::rename_passkey(store, ada, first.id, "Mine").await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        PasskeyRepo::rename_passkey(store, sam, PasskeyId::random(), "Ghost").await,
        Err(StoreError::NotFound)
    );
    // Renaming to the name it already has changes nothing and is not an error.
    PasskeyRepo::rename_passkey(store, sam, first.id, "Work laptop")
        .await
        .expect("the same name");

    // A sign-in keeps the credential with its new counter, and when it was used.
    let used_at = T0 + Duration::hours(1);
    PasskeyRepo::record_passkey_use(store, first.id, br#"{"cred_id":"x","counter":4}"#, used_at)
        .await
        .expect("use");
    assert_eq!(
        PasskeyRepo::record_passkey_use(store, PasskeyId::random(), b"{}", used_at).await,
        Err(StoreError::NotFound)
    );
    PasskeyRepo::record_passkey_use(store, first.id, br#"{"cred_id":"x","counter":4}"#, used_at)
        .await
        .expect("the same use again");

    // The PRF copy is set, replaced and removed.
    let wrap = PrfWrap {
        wrapped_key: vec![8; 92],
        key_version: 1,
    };
    PasskeyRepo::set_passkey_wrap(store, sam, first.id, Some(&wrap))
        .await
        .expect("set");
    assert_eq!(
        PasskeyRepo::set_passkey_wrap(store, ada, first.id, Some(&wrap)).await,
        Err(StoreError::NotFound)
    );
    PasskeyRepo::set_passkey_wrap(store, sam, first.id, Some(&wrap))
        .await
        .expect("the same wrap again");
    PasskeyRepo::set_passkey_wrap(store, sam, second.id, None)
        .await
        .expect("removed");
    // Setting a copy only where there is none: once, and never over one that is there.
    let other = PrfWrap {
        wrapped_key: vec![9; 92],
        key_version: 1,
    };
    assert_eq!(
        PasskeyRepo::set_passkey_wrap_if_unset(store, sam, first.id, &other).await,
        Ok(false)
    );
    assert_eq!(
        PasskeyRepo::set_passkey_wrap_if_unset(store, ada, second.id, &other).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        PasskeyRepo::set_passkey_wrap_if_unset(store, sam, second.id, &other).await,
        Ok(true)
    );
    assert_eq!(
        PasskeyRepo::set_passkey_wrap_if_unset(store, sam, second.id, &wrap).await,
        Ok(false)
    );
    PasskeyRepo::set_passkey_wrap(store, sam, second.id, None)
        .await
        .expect("removed again");

    let listed = PasskeyRepo::passkeys_of(store, sam).await.expect("list");
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0].name, "Work laptop");
    assert_eq!(listed[0].credential, br#"{"cred_id":"x","counter":4}"#);
    assert_eq!(listed[0].last_used_at, Some(used_at));
    assert_eq!(listed[0].prf_wrap, Some(wrap));
    assert_eq!(listed[1].prf_wrap, None);

    // Deleting is the owner's alone, and once.
    assert_eq!(
        PasskeyRepo::delete_passkey(store, ada, first.id).await,
        Err(StoreError::NotFound)
    );
    PasskeyRepo::delete_passkey(store, sam, first.id)
        .await
        .expect("delete");
    assert_eq!(
        PasskeyRepo::delete_passkey(store, sam, first.id).await,
        Err(StoreError::NotFound)
    );
    assert_eq!(
        PasskeyRepo::passkey_by_credential(store, &first.credential_id)
            .await
            .expect("read"),
        None
    );
    // And the credential id can be registered again.
    PasskeyRepo::insert_passkey(
        store,
        &Passkey {
            credential_id: first.credential_id.clone(),
            ..passkey(ada, "Reused id", T0)
        },
    )
    .await
    .expect("a free id");
}

async fn challenges(store: &SqlStore) {
    let sam = account(store, "challenges-sam").await;
    let ada = account(store, "challenges-ada").await;
    let kind = ChallengeKind::SecurityKeyLogin;
    let expires = T0 + Duration::minutes(5);

    // A state is taken once.
    ChallengeRepo::put_challenge(store, sam, kind, b"state one", expires)
        .await
        .expect("put");
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        Some(b"state one".to_vec())
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        None,
        "a state that was taken is gone"
    );

    // A newer state replaces the older one.
    ChallengeRepo::put_challenge(store, sam, kind, b"older", expires)
        .await
        .expect("put");
    ChallengeRepo::put_challenge(store, sam, kind, b"newer", expires)
        .await
        .expect("replace");
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        Some(b"newer".to_vec())
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        None
    );

    // Each account and each kind has a state of its own.
    ChallengeRepo::put_challenge(
        store,
        sam,
        ChallengeKind::PasskeyRegistration,
        b"sam",
        expires,
    )
    .await
    .expect("put");
    ChallengeRepo::put_challenge(
        store,
        ada,
        ChallengeKind::PasskeyRegistration,
        b"ada",
        expires,
    )
    .await
    .expect("put");
    ChallengeRepo::put_challenge(store, sam, kind, b"login", expires)
        .await
        .expect("put");
    assert_eq!(
        ChallengeRepo::take_challenge(store, ada, ChallengeKind::PasskeyRegistration, T0)
            .await
            .expect("take"),
        Some(b"ada".to_vec())
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, ChallengeKind::SecurityKeyRegistration, T0)
            .await
            .expect("take"),
        None,
        "another kind"
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, ChallengeKind::PasskeyRegistration, T0)
            .await
            .expect("take"),
        Some(b"sam".to_vec())
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        Some(b"login".to_vec())
    );

    // An expired state is not handed out, and taking it removes it.
    ChallengeRepo::put_challenge(store, sam, kind, b"stale", expires)
        .await
        .expect("put");
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, expires)
            .await
            .expect("take"),
        None,
        "at the expiry instant it is over"
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0)
            .await
            .expect("take"),
        None
    );

    // An account that doesn't exist has no states.
    assert_eq!(
        ChallengeRepo::put_challenge(store, UserId::random(), kind, b"x", expires).await,
        Err(StoreError::NotFound)
    );

    // The purge removes what expired before the cut, and no more.
    ChallengeRepo::put_challenge(store, sam, kind, b"old", T0)
        .await
        .expect("put");
    ChallengeRepo::put_challenge(store, ada, kind, b"fresh", T0 + Duration::hours(1))
        .await
        .expect("put");
    let purged = ChallengeRepo::purge_challenges(store, T0 + Duration::minutes(30))
        .await
        .expect("purge");
    assert!(purged >= 1, "at least the old state went: {purged}");
    assert_eq!(
        ChallengeRepo::take_challenge(store, sam, kind, T0 - Duration::minutes(1))
            .await
            .expect("take"),
        None
    );
    assert_eq!(
        ChallengeRepo::take_challenge(store, ada, kind, T0)
            .await
            .expect("take"),
        Some(b"fresh".to_vec())
    );
}

async fn last_way_in_protection(store: &SqlStore) {
    // 1. Passwordless, non-SSO account with two passkeys: deleting the first succeeds, deleting
    //    the last is refused with StoreError::LastWayIn.
    let mut pwless = user(&unique_email("last-way-pwless"));
    pwless.opaque_record = None;
    pwless.wrapped_root_key = Vec::new();
    UserRepo::insert(store, &pwless).await.expect("insert");
    let pk1 = passkey(pwless.id, "Laptop", T0);
    let pk2 = passkey(pwless.id, "Phone", T0 + Duration::minutes(1));
    PasskeyRepo::insert_passkey(store, &pk1)
        .await
        .expect("insert pk1");
    PasskeyRepo::insert_passkey(store, &pk2)
        .await
        .expect("insert pk2");
    PasskeyRepo::delete_passkey(store, pwless.id, pk1.id)
        .await
        .expect("first of two deleted");
    assert_eq!(
        PasskeyRepo::delete_passkey(store, pwless.id, pk2.id).await,
        Err(StoreError::LastWayIn)
    );
    assert_eq!(
        PasskeyRepo::passkeys_of(store, pwless.id)
            .await
            .expect("list")
            .len(),
        1
    );
    // Deleting a nonexistent passkey still returns NotFound, not LastWayIn.
    assert_eq!(
        PasskeyRepo::delete_passkey(store, pwless.id, PasskeyId::random()).await,
        Err(StoreError::NotFound)
    );

    // 2. An unconfirmed SSO identity does not count as a confirmed way in.
    SsoIdentityRepo::insert_identity(
        store,
        &SsoIdentity {
            issuer: format!("https://idp.example.org/{}", Uuid::new_v4().simple()),
            subject: "sub-unconfirmed".to_owned(),
            user: pwless.id,
            email: pwless.email.as_str().to_owned(),
            linked_at: T0,
            last_login_at: T0,
            confirmed: false,
        },
    )
    .await
    .expect("link unconfirmed sso");
    assert_eq!(
        PasskeyRepo::delete_passkey(store, pwless.id, pk2.id).await,
        Err(StoreError::LastWayIn)
    );

    // 3. A confirmed SSO identity allows deleting the last passkey.
    SsoIdentityRepo::insert_identity(
        store,
        &SsoIdentity {
            issuer: format!("https://idp.example.org/{}", Uuid::new_v4().simple()),
            subject: "sub-confirmed".to_owned(),
            user: pwless.id,
            email: pwless.email.as_str().to_owned(),
            linked_at: T0,
            last_login_at: T0,
            confirmed: true,
        },
    )
    .await
    .expect("link confirmed sso");
    PasskeyRepo::delete_passkey(store, pwless.id, pk2.id)
        .await
        .expect("allowed with confirmed sso");
    assert!(
        PasskeyRepo::passkeys_of(store, pwless.id)
            .await
            .expect("list")
            .is_empty()
    );
}

/// An account with no password keeps a Recovery Kit or a passkey with a current copy of the root
/// key, whatever else it can still sign in with.
async fn a_passwordless_vault_keeps_something_that_opens_it(store: &SqlStore) {
    let mut pwless = user(&unique_email("shut-out"));
    pwless.opaque_record = None;
    pwless.wrapped_root_key = Vec::new();
    UserRepo::insert(store, &pwless).await.expect("insert");
    let opener = passkey(pwless.id, "Laptop", T0);
    let other = passkey(pwless.id, "Phone", T0 + Duration::minutes(1));
    for key in [&opener, &other] {
        PasskeyRepo::insert_passkey(store, key)
            .await
            .expect("insert");
    }
    let wrap = PrfWrap {
        wrapped_key: vec![7; 92],
        key_version: pwless.key_version,
    };
    PasskeyRepo::set_passkey_wrap(store, pwless.id, opener.id, Some(&wrap))
        .await
        .expect("a copy");

    // Said without writing, so a route can refuse before a proof is spent.
    assert_eq!(
        PasskeyRepo::check_vault_without_passkey(store, pwless.id, opener.id).await,
        Err(StoreError::LastWayIn)
    );
    assert_eq!(
        PasskeyRepo::check_vault_without_passkey(store, pwless.id, other.id).await,
        Ok(())
    );
    // There is no kit to lose: the passkey's copy stays whatever becomes of one.
    assert_eq!(
        RecoveryKitRepo::check_vault_without_kit(store, pwless.id).await,
        Ok(())
    );

    // The only copy of the root key stays, though the other passkey would still sign in.
    assert_eq!(
        PasskeyRepo::delete_passkey(store, pwless.id, opener.id).await,
        Err(StoreError::LastWayIn)
    );
    assert_eq!(
        PasskeyRepo::set_passkey_wrap(store, pwless.id, opener.id, None).await,
        Err(StoreError::LastWayIn)
    );
    // The passkey that opens nothing can go.
    PasskeyRepo::delete_passkey(store, pwless.id, other.id)
        .await
        .expect("removed");
}

async fn concurrent_remove_password_and_delete_passkey(store: &SqlStore) {
    for i in 0..8 {
        let acct = user(&unique_email(&format!("race-last-way-{i}")));
        UserRepo::insert(store, &acct).await.expect("insert");
        let prf_wrap = PrfWrap {
            wrapped_key: vec![0x5a; PrfWrap::WRAPPED_KEY_LEN],
            key_version: acct.key_version,
        };
        let pk1 = Passkey {
            prf_wrap: Some(prf_wrap.clone()),
            ..passkey(acct.id, "Key 1", T0)
        };
        let pk2 = Passkey {
            prf_wrap: Some(prf_wrap),
            ..passkey(acct.id, "Key 2", T0 + Duration::seconds(1))
        };
        PasskeyRepo::insert_passkey(store, &pk1)
            .await
            .expect("insert pk1");
        PasskeyRepo::insert_passkey(store, &pk2)
            .await
            .expect("insert pk2");
        RecoveryKitRepo::insert_recovery_kit(
            store,
            acct.id,
            &RecoveryKit {
                kit_id: "ABCDEFGH".to_owned(),
                wrapped_key: vec![0x6b; PrfWrap::WRAPPED_KEY_LEN],
                key_version: acct.key_version,
                created_at: T0,
            },
        )
        .await
        .expect("insert kit");

        let s_remove = store.clone();
        let s_del = store.clone();
        let uid = acct.id;
        let pk1_id = pk1.id;
        let pk2_id = pk2.id;

        let remove_task = tokio::spawn(async move {
            let use_case = RemovePassword {
                users: s_remove.clone(),
                passkeys: s_remove.clone(),
                kits: s_remove,
                env: TestEnv::default(),
            };
            use_case.execute(uid).await
        });
        let delete_task = tokio::spawn(async move {
            let _ = PasskeyRepo::delete_passkey(&s_del, uid, pk1_id).await;
            let _ = PasskeyRepo::delete_passkey(&s_del, uid, pk2_id).await;
        });

        let _ = remove_task.await.expect("remove task joins");
        delete_task.await.expect("delete task joins");

        let final_user = UserRepo::by_id(store, uid)
            .await
            .expect("read user")
            .expect("exists");
        let final_passkeys = PasskeyRepo::passkeys_of(store, uid)
            .await
            .expect("list passkeys");
        let has_pw = final_user.opaque_record.is_some() && !final_user.wrapped_root_key.is_empty();
        assert!(
            has_pw || !final_passkeys.is_empty(),
            "iteration {i}: concurrent RemovePassword + delete_passkey left zero ways in"
        );
    }
}

async fn run_all(store: &SqlStore) {
    passkeys(store).await;
    challenges(store).await;
    last_way_in_protection(store).await;
    a_passwordless_vault_keeps_something_that_opens_it(store).await;
    concurrent_remove_password_and_delete_passkey(store).await;
}

#[tokio::test]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test]
async fn sqlite_in_a_file() {
    let (store, _dir) = file().await;
    run_all(&store).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
}
