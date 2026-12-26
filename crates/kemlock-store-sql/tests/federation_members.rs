//! The copies of space members' accounts on a real `SqlStore`: an account a new space home
//! publishes in a former home's place, the sign-outs it carries on, and an account erased here,
//! with the ways a copy can and cannot come back.
//!
//! Each scenario runs on every backend that is available: in-memory SQLite, and PostgreSQL and
//! MySQL when `KEMLOCK_TEST_POSTGRES_URL` / `KEMLOCK_TEST_MYSQL_URL` are set.

mod common;

use common::{MADE_AT, external, memory, unique_email, user};
use kemlock_app::admin::AdminUserRepo;
use kemlock_app::ports::{DeviceRepo, ServerInfo, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_domain::{Device, DeviceId, DeviceKind, Owner, ServerId, SpaceId, User, UserId};
use kemlock_federation::extra::{
    AccountStanding, FedAdminRepo, MemberApply, MemberStore, OfferWrite, StoredOffer, VaultErasure,
};
use kemlock_federation::forget::Forgetting;
use kemlock_federation::home::{Policy, VaultFederation};
use kemlock_federation::members::{MemberAccount, MemberDevice, SignedOutDevice};
use kemlock_federation::message::OfferState;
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

/// The sign-out of the registration [`registration`] makes.
fn named(id: DeviceId) -> SignedOutDevice {
    SignedOutDevice {
        id,
        registered_at: MADE_AT.unix_timestamp(),
        jkt: Some(format!("jkt-{}", id.0)),
    }
}

/// A device of `user` as this server itself registers it.
fn device(user: UserId, id: DeviceId) -> Device {
    Device {
        id,
        user,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(format!("jkt-{}", id.0)),
        created_at: MADE_AT,
        last_seen_at: MADE_AT,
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

async fn signed_out(store: &SqlStore, id: UserId) -> Vec<SignedOutDevice> {
    store.signed_out_devices(id, 1024).await.expect("sign-outs")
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
    assert_eq!(signed_out(store, id).await, [named(phone)]);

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
            .sign_out_copied_devices(new_home, id, &[new_home], &[named(phone)])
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
                .sign_out_copied_devices(signer, owner, &[old_home], &[named(tablet)])
                .await,
            Ok(0)
        );
    }
    // An account that began here: nothing.
    let local = user(&unique_email("native"));
    UserRepo::insert(store, &local).await.expect("account");
    let own = device(local.id, DeviceId::random());
    DeviceRepo::upsert(store, &own).await.expect("a device");
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, local.id, &[old_home], &[named(own.id)])
            .await,
        Ok(0)
    );
    // Another account's device named under this one stays.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(tablet), named(own.id)])
            .await,
        Ok(0)
    );
    assert_eq!(held(store, owner).await, [tablet]);
    assert_eq!(held(store, local.id).await, [own.id]);

    // With that server's word the device goes, and the sign-out is carried on.
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
            .await,
        Ok(1)
    );
    assert!(held(store, id).await.is_empty());
    assert_eq!(signed_out(store, id).await, [named(phone)]);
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

/// A sign-out names one registration. A device registered again since, or holding another key,
/// signed in again: no older list takes it away.
async fn a_device_that_signed_in_again_is_not_taken_away(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("again"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), old_home, &copy)
        .await
        .expect("the copy");

    let first = device(id, phone);
    let registered_later = Device {
        created_at: MADE_AT + time::Duration::hours(1),
        ..first.clone()
    };
    let with_another_key = Device {
        dpop_jkt: Some("another".to_owned()),
        ..first.clone()
    };
    for now in [registered_later, with_another_key] {
        DeviceRepo::upsert(store, &now).await.expect("signed in");
        assert_eq!(
            store
                .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
                .await,
            Ok(0)
        );
        assert_eq!(held(store, id).await, [phone]);
    }
    DeviceRepo::upsert(store, &first).await.expect("as listed");
    assert_eq!(
        store
            .sign_out_copied_devices(new_home, id, &[old_home], &[named(phone)])
            .await,
        Ok(1)
    );
}

/// Ending an account's sessions clears its devices' keys. A device signed out after that is named
/// without one, and a replica that still holds its key takes it away, but not a later
/// registration of it.
async fn a_device_whose_key_was_cleared_is_signed_out_everywhere(store: &SqlStore) {
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("cleared"));
    copy.devices = vec![registration(phone)];
    let replica = memory().await;
    for server in [store, &replica] {
        server
            .apply_member_account(a_space(), old_home, &copy)
            .await
            .expect("the copy");
    }

    DeviceRepo::clear_key(store, phone, &format!("jkt-{}", phone.0))
        .await
        .expect("sessions ended");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    let gone = signed_out(store, id).await;
    assert_eq!(
        gone,
        [SignedOutDevice {
            jkt: None,
            ..named(phone)
        }]
    );

    let later = Device {
        created_at: MADE_AT + time::Duration::hours(1),
        ..device(id, phone)
    };
    DeviceRepo::upsert(&replica, &later)
        .await
        .expect("signed in again");
    assert_eq!(
        replica
            .sign_out_copied_devices(new_home, id, &[old_home], &gone)
            .await,
        Ok(0)
    );
    DeviceRepo::upsert(&replica, &device(id, phone))
        .await
        .expect("as first registered");
    assert_eq!(
        replica
            .sign_out_copied_devices(new_home, id, &[old_home], &gone)
            .await,
        Ok(1)
    );
    assert!(held(&replica, id).await.is_empty());
}

/// Two sign-outs of one device at once both succeed.
async fn one_device_signed_out_twice_at_once_is_no_error(store: &SqlStore) {
    let id = UserId::random();
    let phone = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("twice"));
    copy.devices = vec![registration(phone)];
    store
        .apply_member_account(a_space(), ServerId::random(), &copy)
        .await
        .expect("the copy");

    let (one, other) = tokio::join!(
        DeviceRepo::remove_signed_out(store, phone),
        DeviceRepo::remove_signed_out(store, phone),
    );
    one.expect("signed out");
    other.expect("signed out");
    assert_eq!(signed_out(store, id).await, [named(phone)]);
}

/// Sign-outs are kept only where another server could ever have to hear of them.
async fn a_server_that_federates_nothing_of_an_account_keeps_no_sign_outs(store: &SqlStore) {
    let local = user(&unique_email("alone"));
    UserRepo::insert(store, &local).await.expect("account");
    let phone = DeviceId::random();
    DeviceRepo::upsert(store, &device(local.id, phone))
        .await
        .expect("a device");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert!(signed_out(store, local.id).await.is_empty());

    let me = ServerInfo::server_id(store);
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(local.id),
            me,
            vec![ServerId::random()],
        ))
        .await
        .expect("federated");
    DeviceRepo::upsert(store, &device(local.id, phone))
        .await
        .expect("a device");
    DeviceRepo::remove_signed_out(store, phone)
        .await
        .expect("signed out");
    assert_eq!(signed_out(store, local.id).await, [named(phone)]);
}

/// Past the limit a record can carry, the sign-outs made last are the ones kept.
async fn the_latest_sign_outs_are_the_ones_passed_on(store: &SqlStore) {
    let id = UserId::random();
    let (phone, laptop) = (DeviceId::random(), DeviceId::random());
    let mut copy = copy_of(id, &unique_email("latest"));
    copy.devices = vec![registration(phone), registration(laptop)];
    store
        .apply_member_account(a_space(), ServerId::random(), &copy)
        .await
        .expect("the copy");

    for (earlier, later) in [(phone, laptop), (laptop, phone)] {
        for id_of_device in [earlier, later] {
            DeviceRepo::upsert(store, &device(id, id_of_device))
                .await
                .expect("a device");
            DeviceRepo::remove_signed_out(store, id_of_device)
                .await
                .expect("signed out");
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(
            store.signed_out_devices(id, 1).await,
            Ok(vec![named(later)])
        );
    }
}

/// The server a copy was said to come from has no claim on it once the copy moves elsewhere,
/// whether its own vault's home moved or the server it followed was unpaired.
async fn a_copy_that_moves_forgets_the_origin_said_for_it(store: &SqlStore) {
    let me = ServerInfo::server_id(store);
    for unpair in [false, true] {
        let (origin, heir, then) = (ServerId::random(), ServerId::random(), ServerId::random());
        let space = a_space();
        let id = UserId::random();
        let copy = copy_of(id, &unique_email("moved"));
        assert_eq!(
            store
                .apply_inherited_account(space, heir, origin, &copy)
                .await,
            Ok(MemberApply::Applied)
        );
        let mut own = VaultFederation::federated(Owner::User(id), then, vec![me]);
        if !unpair {
            store.put_vault(&own).await.expect("its own vault");
        }
        own.policy = Policy::Local;
        store.put_vault(&own).await.expect("its own vault");
        if unpair {
            store.forget_peer(heir).await.expect("unpaired");
        }
        // Its own vault moved, so it follows that vault. Unpaired with that vault no longer
        // federated, nothing says who speaks for it: this server keeps it.
        let standing = if unpair {
            AccountStanding::Local
        } else {
            AccountStanding::Copy(then)
        };
        assert_eq!(store.account_standing(id).await, Ok(standing));
        assert_eq!(
            store.apply_member_account(space, origin, &copy).await,
            Ok(MemberApply::Refused)
        );
    }
}

/// The admin here accepts the offer of `vault` from `home`.
async fn accept(store: &SqlStore, vault: Owner, home: ServerId) {
    let me = ServerInfo::server_id(store);
    let offer = StoredOffer {
        vault,
        home,
        epoch: 1,
        replicas: vec![me],
        state: OfferState::Pending,
        received_at: 1,
    };
    store.put_offer(&offer).await.expect("an offer");
    let accepted = StoredOffer {
        state: OfferState::Accepted,
        ..offer.clone()
    };
    let settings = VaultFederation::federated(vault, home, vec![me]);
    assert_eq!(
        store
            .accept_stored_offer(&offer, &accepted, &settings)
            .await,
        Ok(OfferWrite::Written)
    );
}

async fn a_copy_an_admin_erased_comes_back_with_its_own_vault(store: &SqlStore) {
    let home = ServerId::random();

    // Whether the account was a copy, and whether an admin here erased it.
    for (copied, by_admin) in [(true, true), (true, false), (false, true)] {
        let id = UserId::random();
        let account = copy_of(id, &unique_email("back"));
        if copied {
            store
                .apply_member_account(a_space(), home, &account)
                .await
                .expect("the copy");
        } else {
            let mut local = user(&account.email);
            local.id = id;
            UserRepo::insert(store, &local).await.expect("account");
        }
        let here = found(store, id).await.expect("an account");
        let rows = AccountEraser::erase_user(store, &here)
            .await
            .expect("erased");
        if by_admin {
            store
                .erased_by_admin(id, rows.vault_held)
                .await
                .expect("noted");
        }
        assert_eq!(
            store.apply_member_account(a_space(), home, &account).await,
            Ok(MemberApply::Unchanged)
        );

        accept(store, Owner::User(id), home).await;
        let applied = store
            .apply_member_account(Owner::User(id), home, &account)
            .await;
        if copied && by_admin {
            assert_eq!(applied, Ok(MemberApply::Applied));
            assert!(found(store, id).await.is_some());
        } else {
            assert_eq!(applied, Ok(MemberApply::Unchanged));
            assert!(found(store, id).await.is_none());
        }
    }

    // Erased at its own server: it stays erased, whatever is accepted here afterwards.
    let id = UserId::random();
    let vault = Owner::User(id);
    let account = copy_of(id, &unique_email("at-home"));
    accept(store, vault, home).await;
    store
        .apply_member_account(vault, home, &account)
        .await
        .expect("the copy");
    // An admin here erased the copy first, and the vault was accepted again: its home's erasure
    // still ends it, with no account held here.
    let here = found(store, id).await.expect("an account");
    let rows = AccountEraser::erase_user(store, &here)
        .await
        .expect("erased");
    store
        .erased_by_admin(id, rows.vault_held)
        .await
        .expect("noted");
    accept(store, vault, home).await;
    store.erase_vault(vault).await.expect("its home erased it");
    accept(store, vault, home).await;
    assert_eq!(
        store.apply_member_account(vault, home, &account).await,
        Ok(MemberApply::Unchanged)
    );
    assert!(found(store, id).await.is_none());
}

/// The owner erases at home a copy this server holds nothing of, an admin here having erased it:
/// it no longer comes back. Another server's word changes nothing, though it offered the vault.
async fn the_word_of_its_home_ends_a_copys_way_back(store: &SqlStore) {
    for from_home in [false, true] {
        let home = ServerId::random();
        let id = UserId::random();
        let account = copy_of(id, &unique_email("ended"));
        store
            .apply_member_account(a_space(), home, &account)
            .await
            .expect("the copy");
        let here = found(store, id).await.expect("an account");
        let rows = AccountEraser::erase_user(store, &here)
            .await
            .expect("erased");
        store
            .erased_by_admin(id, rows.vault_held)
            .await
            .expect("noted");

        let said_by = if from_home { home } else { ServerId::random() };
        store
            .put_offer(&StoredOffer {
                vault: Owner::User(id),
                home: said_by,
                epoch: 1,
                replicas: vec![ServerInfo::server_id(store)],
                state: OfferState::Pending,
                received_at: 1,
            })
            .await
            .expect("an offer");
        store
            .keep_erased(Owner::User(id), said_by)
            .await
            .expect("noted");

        accept(store, Owner::User(id), home).await;
        assert_eq!(
            store
                .apply_member_account(Owner::User(id), home, &account)
                .await,
            Ok(if from_home {
                MemberApply::Unchanged
            } else {
                MemberApply::Applied
            })
        );
    }
}

async fn run_all(store: &SqlStore) {
    an_inherited_account_makes_a_copy_that_its_own_server_can_take_back(store).await;
    only_a_real_removal_is_recorded_as_a_sign_out(store).await;
    a_space_home_takes_devices_only_on_the_word_of_the_copys_server(store).await;
    an_account_erased_here_is_never_made_again(store).await;
    the_copy_of_an_unpaired_server_may_come_back(store).await;
    a_device_that_signed_in_again_is_not_taken_away(store).await;
    a_device_whose_key_was_cleared_is_signed_out_everywhere(store).await;
    one_device_signed_out_twice_at_once_is_no_error(store).await;
    a_server_that_federates_nothing_of_an_account_keeps_no_sign_outs(store).await;
    the_latest_sign_outs_are_the_ones_passed_on(store).await;
    a_copy_that_moves_forgets_the_origin_said_for_it(store).await;
    a_copy_an_admin_erased_comes_back_with_its_own_vault(store).await;
    the_word_of_its_home_ends_a_copys_way_back(store).await;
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
