//! The copies of space members' accounts on a real `SqlStore`: an account a new space home
//! publishes in a former home's place, the sign-outs it carries on, and an account erased here.
//!
//! Each scenario runs on every backend that is available: in-memory SQLite, and PostgreSQL and
//! MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{MADE_AT, external, memory, unique_email, user};
use kemlock_app::admin::AdminUserRepo;
use kemlock_app::ports::{DeviceRepo, ServerInfo, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_domain::{Device, DeviceId, DeviceKind, Owner, ServerId, SpaceId, User, UserId};
use kemlock_federation::extra::{AccountStanding, MemberApply, MemberStore};
use kemlock_federation::forget::Forgetting;
use kemlock_federation::home::VaultFederation;
use kemlock_federation::members::{MemberAccount, MemberDevice};
use kemlock_federation::ports::VaultRepo;
use kemlock_store_sql::SqlStore;

fn copy_of(id: UserId, email: &str) -> MemberAccount {
    let template = user(email);
    MemberAccount {
        id,
        email: template.email.as_str().to_owned(),
        name: template.name.clone(),
        kdf: template.kdf.clone(),
        wrapped_root_key: template.wrapped_root_key.clone(),
        public_bundle: template.public_bundle.clone(),
        bundle_signature: template.bundle_signature.clone(),
        sealed_private_keys: template.sealed_private_keys.clone(),
        key_version: template.key_version,
        created_at: MADE_AT.unix_timestamp(),
        updated_at: MADE_AT.unix_timestamp(),
        past_bundles: Vec::new(),
        devices: Vec::new(),
    }
}

fn registration(id: DeviceId) -> MemberDevice {
    MemberDevice {
        id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(format!("jkt-{}", id.0)),
        created_at: MADE_AT.unix_timestamp(),
    }
}

fn a_space() -> Owner {
    Owner::Space(SpaceId::random())
}

async fn held(store: &SqlStore, id: UserId) -> Vec<DeviceId> {
    let mut ids: Vec<DeviceId> = DeviceRepo::list(store, id)
        .await
        .expect("devices")
        .into_iter()
        .map(|d| d.id)
        .collect();
    ids.sort();
    ids
}

async fn signed_out(store: &SqlStore, id: UserId) -> Vec<DeviceId> {
    store
        .signed_out_devices(id, 1024)
        .await
        .expect("sign-outs")
}

async fn found(store: &SqlStore, id: UserId) -> Option<User> {
    UserRepo::by_id(store, id).await.expect("a read")
}

async fn an_inherited_account_makes_a_copy_that_its_own_server_can_take_back(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let space = a_space();
    let id = UserId::random();
    let mut copy = copy_of(id, &unique_email("heir"));

    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &copy)
            .await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.account_standing(id).await,
        Ok(AccountStanding::Copy(new_home))
    );

    // The server the account came from speaks again, and the copy follows it from then on.
    copy.name = Some("Ada L".to_owned());
    assert_eq!(
        store.apply_member_account(space, old_home, &copy).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.account_standing(id).await,
        Ok(AccountStanding::Copy(old_home))
    );
    copy.name = Some("Someone else".to_owned());
    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &copy)
            .await,
        Ok(MemberApply::Unchanged)
    );
    assert_eq!(
        store.apply_member_account(space, new_home, &copy).await,
        Ok(MemberApply::Refused)
    );
    let name = found(store, id).await.expect("the copy").name;
    assert_eq!(name.as_deref(), Some("Ada L"));

    // An account that began here is never a copy.
    let local = user(&unique_email("native"));
    UserRepo::insert(store, &local).await.expect("account");
    let claim = copy_of(local.id, &unique_email("claim"));
    assert_eq!(
        store
            .apply_inherited_account(space, new_home, old_home, &claim)
            .await,
        Ok(MemberApply::Unchanged)
    );
    assert_eq!(store.is_replica_account(local.id).await, Ok(false));
}

async fn only_a_real_removal_is_recorded_as_a_sign_out(store: &SqlStore) {
    let home = ServerId::random();
    let space = a_space();
    let id = UserId::random();
    let (phone, laptop) = (DeviceId::random(), DeviceId::random());
    let mut copy = copy_of(id, &unique_email("out"));
    copy.devices = vec![registration(phone), registration(laptop)];
    store
        .apply_member_account(space, home, &copy)
        .await
        .expect("the copy");

    // A device that is merely gone from the account's list is removed, and never named.
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(space, home, &copy)
        .await
        .expect("the newer list");
    assert_eq!(held(store, id).await, [phone]);
    assert!(signed_out(store, id).await.is_empty());

    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert_eq!(signed_out(store, id).await, [phone]);

    // Signing in here again with the same device takes it off the list.
    DeviceRepo::register(
        store,
        &Device {
            id: phone,
            user: id,
            name: "A device".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some("another".to_owned()),
            created_at: MADE_AT,
            last_seen_at: MADE_AT,
        },
    )
    .await
    .expect("registered");
    assert!(signed_out(store, id).await.is_empty());
}

async fn a_space_home_takes_devices_only_on_the_word_of_the_copys_server(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("vouch"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), old_home, &copy)
        .await
        .expect("the copy");

    // A space that has no word of the server the copy follows: nothing.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[new_home], &[phone])
            .await,
        Ok(0)
    );
    // A personal vault federated here: nothing, whoever vouches or signs.
    let owner = UserId::random();
    let tablet = DeviceId::random();
    let mut theirs = copy_of(owner, &unique_email("personal"));
    theirs.devices = vec![registration(tablet)];
    let personal = Owner::User(owner);
    store
        .put_vault(&VaultFederation::federated(personal, old_home, vec![me]))
        .await
        .expect("settings");
    store
        .apply_member_account(personal, old_home, &theirs)
        .await
        .expect("the copy");
    for signer in [new_home, old_home] {
        assert_eq!(
            store
                .sign_out_copied_devices(signer, owner, &[old_home], &[tablet])
                .await,
            Ok(0)
        );
    }
    // An account that began here: nothing.
    let local = user(&unique_email("native"));
    UserRepo::insert(store, &local).await.expect("account");
    let own = Device {
        id: DeviceId::random(),
        user: local.id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: None,
        created_at: MADE_AT,
        last_seen_at: MADE_AT,
    };
    DeviceRepo::upsert(store, &own).await.expect("a device");
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, local.id, &[old_home], &[own.id])
            .await,
        Ok(0)
    );
    // Another account's device named under this one stays.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[tablet, own.id])
            .await,
        Ok(0)
    );
    assert_eq!(held(store, owner).await, [tablet]);
    assert_eq!(held(store, local.id).await, [own.id]);

    // With that server's word the device goes, and the sign-out is carried on.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[phone])
            .await,
        Ok(1)
    );
    assert!(held(store, id).await.is_empty());
    assert_eq!(signed_out(store, id).await, [phone]);
}

async fn an_account_erased_here_is_never_made_again(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let space = a_space();

    // A copy, one that began here, and one erased through the store's narrow erase.
    let copied = copy_of(UserId::random(), &unique_email("erased-copy"));
    store
        .apply_member_account(space, old_home, &copied)
        .await
        .expect("the copy");
    let local = user(&unique_email("erased-local"));
    UserRepo::insert(store, &local).await.expect("account");
    let narrow = user(&unique_email("erased-narrow"));
    UserRepo::insert(store, &narrow).await.expect("account");
    for id in [copied.id, local.id] {
        let account = found(store, id).await.expect("an account");
        AccountEraser::erase_user(store, &account)
            .await
            .expect("erased");
    }
    AdminUserRepo::erase_user(store, narrow.id)
        .await
        .expect("erased");

    let gone = [
        copied,
        copy_of(local.id, &unique_email("again")),
        copy_of(narrow.id, &unique_email("again")),
    ];
    for account in &gone {
        for vault in [space, Owner::User(account.id)] {
            assert_eq!(
                store.apply_member_account(vault, old_home, account).await,
                Ok(MemberApply::Unchanged)
            );
        }
        assert_eq!(
            store
                .apply_inherited_account(space, new_home, old_home, account)
                .await,
            Ok(MemberApply::Unchanged)
        );
        assert!(found(store, account.id).await.is_none());
    }
}

/// A copy that went because its server was unpaired was not erased by anyone: it may come back.
async fn the_copy_of_an_unpaired_server_may_come_back(store: &SqlStore) {
    let peer = ServerId::random();
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let vault = Owner::User(id);
    let copy = copy_of(id, &unique_email("unpaired"));
    store
        .put_vault(&VaultFederation::federated(vault, peer, vec![me]))
        .await
        .expect("settings");
    store
        .apply_member_account(vault, peer, &copy)
        .await
        .expect("the copy");
    store.forget_peer(peer).await.expect("forgotten");
    assert!(found(store, id).await.is_none());

    assert_eq!(
        store.apply_member_account(a_space(), peer, &copy).await,
        Ok(MemberApply::Applied)
    );
}

async fn the_mark_of_the_replayed_records_is_kept(store: &SqlStore) {
    assert_eq!(store.member_records_replayed().await, Ok(false));
    store.mark_member_records_replayed().await.expect("marked");
    store.mark_member_records_replayed().await.expect("again");
    assert_eq!(store.member_records_replayed().await, Ok(true));
}

async fn run_all(store: &SqlStore) {
    an_inherited_account_makes_a_copy_that_its_own_server_can_take_back(store).await;
    only_a_real_removal_is_recorded_as_a_sign_out(store).await;
    a_space_home_takes_devices_only_on_the_word_of_the_copys_server(store).await;
    an_account_erased_here_is_never_made_again(store).await;
    the_copy_of_an_unpaired_server_may_come_back(store).await;
    the_mark_of_the_replayed_records_is_kept(store).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
}
