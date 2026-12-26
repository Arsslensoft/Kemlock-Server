//! Erasure reaches federated peers on SQL: a home that erases an account queues the erasure for
//! each replica of its vault, in the erasing transaction, and a replica deletes its copy (items,
//! offer, settings, a copied account) when its home says so.

mod common;

use common::{MADE_AT, draft, memory, put, unique_email, user};
use kemlock_app::admin::{AdminUserRepo, Allowed};
use kemlock_app::dedup::TagStore;
use kemlock_app::devices::ApprovalRepo;
use kemlock_app::emergency::EmergencyRepo;
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::{DeviceRepo, ItemStore, RefreshToken, ServerInfo, TokenRepo, UserRepo};
use kemlock_app::privacy::{AccountEraser, PrivacyLog};
use kemlock_app::profile::ProfileRepo;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_app::sends::SendRepo;
use kemlock_app::spaces::{SpaceChanges, SpaceRepo};
use kemlock_app::sso::{SsoIdentity, SsoIdentityRepo, SsoSettings, SsoSettingsRepo};
use kemlock_domain::sends::{SendId, SendKind, SendRecord};
use kemlock_domain::spaces::{CustomPermissions, Member, MemberState, Space, SpaceRole};
use kemlock_domain::unlock::{
    ApprovalId, ApprovalState, AuthRequest, EmergencyGrant, EmergencyKind, GrantId,
};
use kemlock_domain::{
    DedupTag, DeviceId, DeviceKind, Email, EmailChange, ItemId, Owner, Passkey, PasskeyId,
    RecoveryKit, Revision, Role, ServerId, SpaceId, TagSet, User, UserId, VersionVector,
};
use kemlock_federation::eventsync::{EventSync, LogEntry};
use kemlock_federation::extra::{
    AccountStanding, ErasureOutbox, FedAdminRepo, MemberApply, MemberStore, OfferWrite,
    StoredOffer, VaultErased, VaultErasure, Withdrawal,
};
use kemlock_federation::forget::Forgetting as _;
use kemlock_federation::home::VaultFederation;
use kemlock_federation::members::{MemberAccount, MemberDevice, SignedOutDevice};
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::{Peer, PeerRepo, PeerState, ReplicaStore, VaultRepo};
use kemlock_federation::relay::{LearnedKey, OriginKeys};
use kemlock_federation::sendsync::{SendApply, SendSync};
use kemlock_store_sql::SqlStore;
use time::macros::datetime;

async fn account_with_items(store: &SqlStore, name: &str, items: usize) -> (User, Vec<ItemId>) {
    let account = user(&unique_email(name));
    UserRepo::insert(store, &account).await.expect("account");
    let mut ids = Vec::new();
    for _ in 0..items {
        let id = ItemId::random();
        put(store, draft(id, Owner::User(account.id), None, 1)).await;
        ids.push(id);
    }
    (account, ids)
}

fn gone(done: Result<Withdrawal, kemlock_app::ports::StoreError>) -> VaultErased {
    match done.expect("a withdrawal") {
        Withdrawal::Erased(erased) => erased,
        kept => panic!("kept: {kept:?}"),
    }
}

fn note(owner: UserId) -> SendRecord {
    let made = datetime!(2026-06-01 12:00:00 UTC);
    SendRecord {
        id: SendId::random(),
        owner,
        kind: SendKind::Text,
        meta: vec![1; 40],
        sealed_key: vec![2; 64],
        payload: vec![3; 60],
        file: None,
        password: None,
        max_access: None,
        access_count: 0,
        hide_email: false,
        disabled: false,
        expires_at: None,
        deletion_at: made + time::Duration::days(7),
        created_at: made,
        revised_at: made,
    }
}

/// The home changes a vault's servers, which queues a withdrawal for each one left out.
async fn take_off(store: &SqlStore, next: &VaultFederation) {
    let held = store.get_vault(next.owner).await.expect("read");
    assert_eq!(store.replace_vault(held.as_ref(), next).await, Ok(true));
}

async fn events_named(store: &SqlStore, action: &str) -> usize {
    PrivacyLog::events_between(
        store,
        datetime!(2000-01-01 0:00 UTC),
        datetime!(2100-01-01 0:00 UTC),
    )
    .await
    .expect("events")
    .iter()
    .filter(|e| e.action == action)
    .count()
}

#[tokio::test]
async fn erasing_an_account_queues_the_erasure_for_each_replica_of_a_vault_it_is_the_home_of() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (ada, _) = account_with_items(&store, "ada", 2).await;
    let (bob, _) = account_with_items(&store, "bob", 1).await;
    let (kim, _) = account_with_items(&store, "kim", 1).await;
    let (first, second) = (ServerId::random(), ServerId::random());
    let elsewhere = ServerId::random();
    // Ada's vault is federated with two replicas and this server as its home; Bob's has another
    // home (this server holds a copy); Kim's never leaves.
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(ada.id),
            me,
            vec![first, second],
        ))
        .await
        .expect("settings");
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(bob.id),
            elsewhere,
            vec![me],
        ))
        .await
        .expect("settings");
    store
        .put_vault(&VaultFederation::local(Owner::User(kim.id), me))
        .await
        .expect("settings");

    for account in [&ada, &bob, &kim] {
        AccountEraser::erase_user(&store, account)
            .await
            .expect("the erasure works");
    }

    for peer in [first, second] {
        let pending = store.pending_erasures(peer).await.expect("pending");
        assert_eq!(pending.len(), 1, "{peer}");
        assert_eq!(pending[0].vault, Owner::User(ada.id));
        assert_eq!(pending[0].peer, peer);
    }
    assert!(
        store
            .pending_erasures(elsewhere)
            .await
            .expect("pending")
            .is_empty(),
        "a vault another server is the home of is that server's to tell"
    );
    assert!(
        store
            .pending_erasures(me)
            .await
            .expect("pending")
            .is_empty(),
        "nor is a local vault told to anyone"
    );
    // The vault's settings went with it, so only the queue remembers who holds a copy.
    assert_eq!(store.get_vault(Owner::User(ada.id)).await, Ok(None));

    // A peer that acknowledges is done, once, and the others still wait.
    ErasureOutbox::complete_erasure(&store, first, Owner::User(ada.id))
        .await
        .expect("completed");
    ErasureOutbox::complete_erasure(&store, first, Owner::User(ada.id))
        .await
        .expect("completed again");
    assert!(
        store
            .pending_erasures(first)
            .await
            .expect("pending")
            .is_empty()
    );
    assert_eq!(
        store.pending_erasures(second).await.expect("pending").len(),
        1
    );
    assert_eq!(
        events_named(&store, "federation.erasure_forwarded").await,
        1,
        "logged once, for the acknowledgement that mattered"
    );
}

#[tokio::test]
async fn removing_a_peer_drops_what_it_was_still_to_be_told() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (ada, _) = account_with_items(&store, "ada", 1).await;
    let peer = ServerId::random();
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(ada.id),
            me,
            vec![peer],
        ))
        .await
        .expect("settings");
    AccountEraser::erase_user(&store, &ada)
        .await
        .expect("the erasure works");
    assert_eq!(
        store.pending_erasures(peer).await.expect("pending").len(),
        1
    );

    store.remove_peer(peer).await.expect("removed");

    assert!(
        store
            .pending_erasures(peer)
            .await
            .expect("pending")
            .is_empty()
    );
}

#[tokio::test]
async fn a_replica_deletes_its_copy_of_an_erased_vault_and_the_copied_account() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let home = ServerId::random();
    let owner = UserId::random();
    let vault = Owner::User(owner);
    // The account lives here only as a copy of the home's, with a device and some items.
    let template = user(&unique_email("ada"));
    let copy = MemberAccount {
        id: owner,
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
        devices: vec![MemberDevice {
            id: DeviceId::random(),
            name: "Pixel".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some("jkt".to_owned()),
            created_at: MADE_AT.unix_timestamp(),
        }],
    };
    assert_eq!(
        store.apply_member_account(vault, home, &copy).await,
        Ok(MemberApply::Applied)
    );
    let first = ItemId::random();
    let second = ItemId::random();
    put(&store, draft(first, vault, None, 1)).await;
    put(&store, draft(second, vault, None, 1)).await;
    store
        .put_vault(&VaultFederation::federated(vault, home, vec![me]))
        .await
        .expect("settings");
    store
        .put_offer(&StoredOffer {
            vault,
            home,
            epoch: 1,
            replicas: vec![me],
            state: OfferState::Accepted,
            received_at: 1_800_000_000,
        })
        .await
        .expect("offer");
    // Another account's vault on this server must survive.
    let (other, other_items) = account_with_items(&store, "bob", 1).await;
    // What peers vouched for in the vault goes with it; another vault's keys stay.
    let vouched = |vault: Owner| LearnedKey {
        vault,
        server: ServerId::random(),
        key: vec![1; 1984],
        via: home,
        learned_at: 1_800_000_000,
    };
    store.put_learned_key(&vouched(vault)).await.expect("a key");
    store
        .put_learned_key(&vouched(Owner::User(other.id)))
        .await
        .expect("a key");

    let erased = VaultErasure::erase_vault(&store, vault)
        .await
        .expect("the copy is erased");

    assert_eq!(erased.items, 2);
    assert_eq!(erased.accounts, 1);
    assert_eq!(ItemStore::get(&store, first).await, Ok(None));
    assert_eq!(ItemStore::get(&store, second).await, Ok(None));
    assert_eq!(store.get_vault(vault).await, Ok(None));
    assert_eq!(store.offer(vault).await, Ok(None));
    assert_eq!(UserRepo::by_id(&store, owner).await, Ok(None));
    assert_eq!(DeviceRepo::list(&store, owner).await, Ok(Vec::new()));
    assert!(!store.is_replica_account(owner).await.expect("a read"));
    assert!(
        UserRepo::by_id(&store, other.id)
            .await
            .expect("a read")
            .is_some()
    );
    assert!(
        ItemStore::get(&store, other_items[0])
            .await
            .expect("a read")
            .is_some()
    );
    assert_eq!(events_named(&store, "federation.vault_erased").await, 1);
    let kept = store.learned_keys().await.expect("keys");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].vault, Owner::User(other.id));
}

#[tokio::test]
async fn a_replica_never_erases_an_account_that_lives_on_it() {
    let store = memory().await;
    let (ada, items) = account_with_items(&store, "ada", 2).await;

    // Asked to erase the vault of an account that is this server's own (no copy marker), it
    // refuses and deletes nothing: a peer that became the vault's home (an admin here accepted a
    // promotion) can't wipe a local user's items with an Erase.
    // The refusal is the one the replica turns into an answer the home takes as final.
    let refused = VaultErasure::erase_vault(&store, Owner::User(ada.id)).await;
    assert_eq!(refused, Err(kemlock_app::ports::StoreError::Duplicate));

    for item in &items {
        assert!(
            ItemStore::get(&store, *item)
                .await
                .expect("a read")
                .is_some(),
            "the item stays"
        );
    }
    assert!(
        UserRepo::by_id(&store, ada.id)
            .await
            .expect("a read")
            .is_some(),
        "the account row stays"
    );
}

/// The number of rows in `table`, read through a connection of its own.
async fn rows_in(url: &str, table: &str) -> i64 {
    let db = sea_orm::Database::connect(url)
        .await
        .expect("a raw connection");
    let row = sea_orm::ConnectionTrait::query_one_raw(
        &db,
        sea_orm::Statement::from_string(
            sea_orm::DbBackend::Sqlite,
            format!("SELECT COUNT(*) AS n FROM {table}"),
        ),
    )
    .await
    .expect("a query")
    .expect("a count row");
    let count: i64 = row.try_get("", "n").expect("a count");
    db.close().await.expect("closed");
    count
}

fn log_entry(n: u8) -> LogEntry {
    let mut id = [0u8; 16];
    id[15] = n;
    LogEntry {
        id,
        at_ms: 1_800_000_000_000 + u64::from(n),
        actor: None,
        device: None,
        action: "login".to_owned(),
        target: None,
    }
}

#[tokio::test]
async fn erasing_a_replica_vault_clears_its_event_log_tags_and_matching_switch() {
    let (store, dir) = common::file().await;
    let url = common::file_url(&dir.path().join("kemlock.db"));
    let peer = ServerId::random();
    // Ada lives here only as a copy of another home's account: a vault whose account lives here
    // is never erased by a peer (8c22806).
    let ada_id = UserId::random();
    assert_eq!(
        store
            .apply_member_account(
                Owner::User(ada_id),
                peer,
                &copy_of(ada_id, &unique_email("ada"))
            )
            .await,
        Ok(MemberApply::Applied)
    );
    let ada_items = [ItemId::random()];
    put(&store, draft(ada_items[0], Owner::User(ada_id), None, 1)).await;
    let (bob, bob_items) = account_with_items(&store, "bob", 1).await;
    let (vault, other) = (Owner::User(ada_id), Owner::User(bob.id));
    let tags = TagSet::new(1, [DedupTag([7; 32])]).expect("a small set");
    for (owner, by, item, n) in [
        (vault, ada_id, ada_items[0], 1),
        (other, bob.id, bob_items[0], 2),
    ] {
        EventSync::store_peer_events(&store, peer, owner, &[log_entry(n)])
            .await
            .expect("an event is kept");
        TagStore::set_matching(&store, owner, true, by, MADE_AT)
            .await
            .expect("matching is on");
        assert!(
            TagStore::put_tags(&store, owner, item, Revision(1), &tags)
                .await
                .expect("tags are stored")
        );
    }
    for table in ["peer_events", "item_tags", "dedup_owners"] {
        assert_eq!(rows_in(&url, table).await, 2, "{table} before");
    }

    VaultErasure::erase_vault(&store, vault)
        .await
        .expect("the vault is erased");

    // Only the other vault's row is left in each table.
    for table in ["peer_events", "item_tags", "dedup_owners"] {
        assert_eq!(rows_in(&url, table).await, 1, "{table} after");
    }
    assert!(
        EventSync::peer_events(&store, vault, 10)
            .await
            .expect("a read")
            .is_empty()
    );
    assert!(
        !TagStore::settings(&store, vault)
            .await
            .expect("settings")
            .enabled
    );
    assert_eq!(
        EventSync::peer_events(&store, other, 10)
            .await
            .expect("a read")
            .len(),
        1
    );
}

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

#[tokio::test]
async fn a_copied_account_follows_the_home_it_came_from_and_no_other() {
    let store = memory().await;
    let first_home = ServerId::random();
    let other_home = ServerId::random();
    let space = Owner::Space(kemlock_domain::SpaceId::random());
    let id = UserId::random();
    let email = unique_email("ada");
    let mut copy = copy_of(id, &email);
    assert_eq!(
        store.apply_member_account(space, first_home, &copy).await,
        Ok(MemberApply::Applied)
    );

    // Another server's home record can't replace the copy: not its keys, not its devices.
    let mut takeover = copy.clone();
    takeover.wrapped_root_key = vec![0xEE; 100];
    takeover.devices = vec![MemberDevice {
        id: DeviceId::random(),
        name: "Thief".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some("thief-jkt".to_owned()),
        created_at: MADE_AT.unix_timestamp(),
    }];
    assert_eq!(
        store
            .apply_member_account(space, other_home, &takeover)
            .await,
        Ok(MemberApply::Refused)
    );
    let kept = UserRepo::by_id(&store, id)
        .await
        .expect("a read")
        .expect("the copy");
    assert_eq!(kept.wrapped_root_key, copy.wrapped_root_key);
    assert!(
        DeviceRepo::list(&store, id)
            .await
            .expect("devices")
            .is_empty()
    );

    // The home it came from still updates it.
    copy.wrapped_root_key = vec![0x11; 100];
    assert_eq!(
        store.apply_member_account(space, first_home, &copy).await,
        Ok(MemberApply::Applied)
    );
}

#[tokio::test]
async fn a_copied_account_cannot_take_a_device_of_another_account() {
    let store = memory().await;
    let home = ServerId::random();
    // Bob lives on this server, with a device.
    let (bob, _) = account_with_items(&store, "bob", 0).await;
    let device = kemlock_domain::Device {
        id: DeviceId::random(),
        user: bob.id,
        name: "Bob's phone".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some("bob-jkt".to_owned()),
        created_at: MADE_AT,
        last_seen_at: MADE_AT,
    };
    DeviceRepo::upsert(&store, &device).await.expect("a device");

    // A home publishes an account that lists Bob's device id with its own key.
    let mut copy = copy_of(UserId::random(), &unique_email("eve"));
    copy.devices = vec![MemberDevice {
        id: device.id,
        name: "Mine".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some("eve-jkt".to_owned()),
        created_at: MADE_AT.unix_timestamp(),
    }];
    store
        .apply_member_account(Owner::Space(kemlock_domain::SpaceId::random()), home, &copy)
        .await
        .expect("the account itself is taken");

    let held = DeviceRepo::get(&store, device.id)
        .await
        .expect("a read")
        .expect("the device");
    assert_eq!(held.user, bob.id, "the device stays Bob's");
    assert_eq!(held.dpop_jkt.as_deref(), Some("bob-jkt"));
    assert!(
        DeviceRepo::list(&store, copy.id)
            .await
            .expect("devices")
            .is_empty()
    );
}

#[tokio::test]
async fn the_home_of_a_personal_vault_speaks_for_its_account_not_the_home_of_a_space() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (space_home, personal_home) = (ServerId::random(), ServerId::random());
    let space = Owner::Space(kemlock_domain::SpaceId::random());
    let victim = UserId::random();
    let personal = Owner::User(victim);
    let email = unique_email("victim");

    // Before this server federates the victim's vault, a space home may create the copy.
    let mut forged = copy_of(victim, &email);
    forged.public_bundle = vec![0xAA; 50];
    assert_eq!(
        store.apply_member_account(space, space_home, &forged).await,
        Ok(MemberApply::Applied)
    );

    // Then the victim's own home offers the vault and this server accepts it. From now on the
    // space home can't touch the copy, and the personal home replaces what the space home made.
    store
        .put_vault(&VaultFederation::federated(
            personal,
            personal_home,
            vec![me],
        ))
        .await
        .expect("settings");
    let mut hostile = forged.clone();
    hostile.wrapped_root_key = vec![0xEE; 90];
    assert_eq!(
        store
            .apply_member_account(space, space_home, &hostile)
            .await,
        Ok(MemberApply::Refused)
    );
    let real = copy_of(victim, &email);
    assert_eq!(
        store
            .apply_member_account(personal, personal_home, &real)
            .await,
        Ok(MemberApply::Applied)
    );
    let kept = UserRepo::by_id(&store, victim)
        .await
        .expect("a read")
        .expect("the copy");
    assert_eq!(kept.public_bundle, real.public_bundle);
    // And it is the personal home's now: the space home is still refused.
    assert_eq!(
        store.apply_member_account(space, space_home, &forged).await,
        Ok(MemberApply::Refused)
    );

    // A space home can't create a copy of an account whose personal vault is federated here.
    let other = UserId::random();
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(other),
            personal_home,
            vec![me],
        ))
        .await
        .expect("settings");
    assert_eq!(
        store
            .apply_member_account(space, space_home, &copy_of(other, &unique_email("o")))
            .await,
        Ok(MemberApply::Refused)
    );
}

#[tokio::test]
async fn forgetting_a_peer_erases_a_space_it_homes_with_the_account_copy_that_owned_it() {
    use kemlock_app::spaces::{SpaceChanges, SpaceRepo};
    use kemlock_domain::SpaceId;
    use kemlock_domain::spaces::{CustomPermissions, Member, MemberState, Space, SpaceRole};
    use kemlock_federation::forget::Forgetting;

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let peer = ServerId::random();
    // The peer's account lives here as a copy, and is the one confirmed owner of a space the peer
    // homes that has a local member too: the owner check of an account's own erasure would refuse
    // to erase the copy, and the clean-up of an unpaired peer must finish all the same.
    let copy_id = UserId::random();
    assert_eq!(
        store
            .apply_member_account(
                Owner::User(copy_id),
                peer,
                &copy_of(copy_id, &unique_email("ada"))
            )
            .await,
        Ok(MemberApply::Applied)
    );
    let (local, _) = account_with_items(&store, "bob", 1).await;
    let space = SpaceId::random();
    let now = datetime!(2026-06-01 12:00 UTC);
    let mut changes = SpaceChanges::new(space);
    changes.space = Some(Space {
        id: space,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: now,
        updated_at: now,
    });
    for (user, role) in [(copy_id, SpaceRole::Owner), (local.id, SpaceRole::Member)] {
        let mut member = Member::invited(space, user, role, CustomPermissions::NONE, copy_id, now);
        member.state = MemberState::Confirmed;
        changes.members.push(member);
    }
    SpaceRepo::create(&store, changes).await.expect("a space");
    store
        .put_vault(&VaultFederation::federated(
            Owner::Space(space),
            peer,
            vec![me],
        ))
        .await
        .expect("settings");

    let forgotten = store
        .forget_peer(peer)
        .await
        .expect("the peer is forgotten");

    assert_eq!(forgotten.vaults, 1);
    assert_eq!(forgotten.accounts, 1, "the copy went too");
    assert_eq!(SpaceRepo::load(&store, space).await, Ok(None));
    assert_eq!(UserRepo::by_id(&store, copy_id).await, Ok(None));
    // The local account is untouched.
    assert!(
        UserRepo::by_id(&store, local.id)
            .await
            .expect("read")
            .is_some()
    );
}

#[tokio::test]
async fn an_account_id_is_unknown_local_or_a_copy_from_one_server() {
    let store = memory().await;
    let home = ServerId::random();
    let space = Owner::Space(kemlock_domain::SpaceId::random());
    let (local, _) = account_with_items(&store, "local", 0).await;
    let copied = UserId::random();
    store
        .apply_member_account(space, home, &copy_of(copied, &unique_email("copy")))
        .await
        .expect("the copy is taken");

    assert_eq!(
        store.account_standing(UserId::random()).await,
        Ok(AccountStanding::Unknown)
    );
    assert_eq!(
        store.account_standing(local.id).await,
        Ok(AccountStanding::Local)
    );
    assert_eq!(
        store.account_standing(copied).await,
        Ok(AccountStanding::Copy(home))
    );
}

/// The old home of a vault, unpaired after another server took it over, takes nothing with it:
/// neither here as the new home nor at a third server.
#[tokio::test]
async fn forgetting_the_old_home_keeps_a_vault_another_server_took_over() {
    use kemlock_federation::forget::Forgetting;

    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (old_home, new_home) = (ServerId::random(), ServerId::random());
    let mut kept = Vec::new();
    // Ada's vault was promoted to this server, Bob's to a third one.
    for (name, home) in [("ada", me), ("bob", new_home)] {
        let id = UserId::random();
        let vault = Owner::User(id);
        store
            .put_vault(&VaultFederation::federated(vault, old_home, vec![me]))
            .await
            .expect("settings");
        assert_eq!(
            store
                .apply_member_account(vault, old_home, &copy_of(id, &unique_email(name)))
                .await,
            Ok(MemberApply::Applied)
        );
        let item = ItemId::random();
        put(&store, draft(item, vault, None, 1)).await;
        let mut promoted = VaultFederation::federated(vault, home, vec![old_home]);
        promoted.epoch = 2;
        store.put_vault(&promoted).await.expect("the promotion");
        kept.push((id, item));
    }

    let forgotten = store
        .forget_peer(old_home)
        .await
        .expect("the old home is forgotten");

    assert_eq!(forgotten.accounts, 0);
    assert_eq!(forgotten.vaults, 0);
    for (id, item) in kept {
        assert!(UserRepo::by_id(&store, id).await.expect("read").is_some());
        assert!(ItemStore::get(&store, item).await.expect("read").is_some());
    }
    assert!(
        store
            .pending_erasures(old_home)
            .await
            .expect("pending")
            .is_empty()
    );
}

/// A copy that can't be stored whole leaves nothing behind: an account without its marker would be
/// taken for one of this server's own and refused for good.
#[tokio::test]
async fn an_account_copy_that_fails_leaves_no_half_account() {
    let store = memory().await;
    let home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    let good = copy_of(id, &unique_email("ada"));
    let mut bad = good.clone();
    bad.key_version = 2;
    bad.past_bundles = vec![kemlock_federation::members::PastBundle {
        key_version: 1,
        public_bundle: vec![1; 10],
        bundle_signature: vec![2; 10],
        superseded_at: i64::MAX,
    }];
    assert!(store.apply_member_account(vault, home, &bad).await.is_err());
    assert_eq!(UserRepo::by_id(&store, id).await, Ok(None));
    assert_eq!(
        store.apply_member_account(vault, home, &good).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(
        store.account_standing(id).await,
        Ok(AccountStanding::Copy(home))
    );
}

#[tokio::test]
async fn an_account_copy_carries_the_devices_used_last() {
    let store = memory().await;
    let account = user(&unique_email("ada"));
    UserRepo::insert(&store, &account).await.expect("account");
    let most = kemlock_federation::members::MAX_DEVICES;
    let mut ids = Vec::new();
    for n in 0..=most {
        let device = kemlock_domain::Device {
            id: DeviceId::random(),
            user: account.id,
            name: format!("device {n}"),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: None,
            created_at: MADE_AT,
            last_seen_at: MADE_AT + time::Duration::minutes(n as i64),
        };
        DeviceRepo::upsert(&store, &device).await.expect("a device");
        ids.push(device.id);
    }
    let copy = store
        .member_account(account.id)
        .await
        .expect("read")
        .expect("the account");
    assert_eq!(copy.devices.len(), most);
    assert!(
        copy.devices.iter().all(|d| d.id != ids[0]),
        "the oldest stays"
    );
}

fn registration(id: DeviceId, name: &str) -> MemberDevice {
    MemberDevice {
        id,
        name: name.to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(format!("{name}-jkt")),
        created_at: MADE_AT.unix_timestamp(),
    }
}

/// A server that became the home of a copied account speaks for it: its changes go to the others.
#[tokio::test]
async fn a_promoted_copy_is_an_account_of_the_new_home() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let old_home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    store
        .put_vault(&VaultFederation::federated(vault, old_home, vec![me]))
        .await
        .expect("settings");
    let copy = copy_of(id, &unique_email("ada"));
    store
        .apply_member_account(vault, old_home, &copy)
        .await
        .expect("the copy");
    assert_eq!(store.member_account(id).await, Ok(None));

    let mut promoted = VaultFederation::federated(vault, me, vec![old_home]);
    promoted.epoch = 2;
    store.put_vault(&promoted).await.expect("the promotion");

    assert!(store.member_account(id).await.expect("read").is_some());
    assert_eq!(store.account_standing(id).await, Ok(AccountStanding::Local));
    // Its devices still sign in with their keys here: it has no password record.
    assert_eq!(store.is_replica_account(id).await, Ok(true));
    assert_eq!(
        store.apply_member_account(vault, old_home, &copy).await,
        Ok(MemberApply::Refused)
    );
}

/// The old home follows the new one for its own account: a device removed there goes here, and
/// nothing the new home sends can make it sign in here or change what the account is here.
#[tokio::test]
async fn the_old_home_follows_the_new_home_for_an_account_that_began_on_it() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let new_home = ServerId::random();
    for role in [Role::User, Role::Admin] {
        let mut account = user(&unique_email("ada"));
        account.role = role;
        UserRepo::insert(&store, &account).await.expect("account");
        let vault = Owner::User(account.id);
        let kept = kemlock_domain::Device {
            id: DeviceId::random(),
            user: account.id,
            name: "kept".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some("kept-jkt".to_owned()),
            created_at: MADE_AT,
            last_seen_at: MADE_AT,
        };
        let stolen = kemlock_domain::Device {
            id: DeviceId::random(),
            name: "stolen".to_owned(),
            ..kept.clone()
        };
        DeviceRepo::register(&store, &kept).await.expect("a device");
        DeviceRepo::register(&store, &stolen)
            .await
            .expect("a device");

        let mut record = copy_of(account.id, "someone-else@example.org");
        record.updated_at = account.updated_at.unix_timestamp() + 10;
        record.wrapped_root_key = vec![0x77; 100];
        // The new home lists a device of its own too, with a key it holds.
        let added = DeviceId::random();
        record.devices = vec![registration(kept.id, "kept"), registration(added, "added")];
        let added_jkt = record.devices[1].dpop_jkt.clone().expect("a key");
        // Nobody handed the vault over yet.
        store
            .put_vault(&VaultFederation::federated(vault, me, vec![new_home]))
            .await
            .expect("settings");
        assert_eq!(
            store.apply_member_account(vault, new_home, &record).await,
            Ok(MemberApply::Refused)
        );

        assert_eq!(store.became_home(account.id).await, Ok(false));

        let mut handed = VaultFederation::federated(vault, new_home, vec![me]);
        handed.epoch = 2;
        handed.home_history = vec![(1, me)];
        store.put_vault(&handed).await.expect("the promotion");
        assert_eq!(
            store.apply_member_account(vault, new_home, &record).await,
            Ok(MemberApply::Applied)
        );

        let devices = DeviceRepo::list(&store, account.id).await.expect("devices");
        let ids: std::collections::HashSet<DeviceId> = devices.iter().map(|d| d.id).collect();
        let expected = if role == Role::Admin {
            vec![kept.id]
        } else {
            vec![kept.id, added]
        };
        assert_eq!(ids, expected.into_iter().collect());
        let after = UserRepo::by_id(&store, account.id)
            .await
            .expect("read")
            .expect("the account");
        assert_eq!((after.role, &after.email), (role, &account.email));
        if role == Role::Admin {
            assert_eq!(after.opaque_record, account.opaque_record);
            assert_eq!(after.wrapped_root_key, account.wrapped_root_key);
        } else {
            // The password changed at the new home, so the old one no longer signs in here.
            assert_eq!(after.opaque_record, None);
            assert_eq!(after.wrapped_root_key, record.wrapped_root_key);
        }
        assert_eq!(store.is_replica_account(account.id).await, Ok(false));
        // While the other server is the home, it gives the password, not this one.
        assert_eq!(store.became_home(account.id).await, Ok(false));
        let mut back = VaultFederation::federated(vault, me, vec![new_home]);
        back.epoch = 3;
        back.home_history = vec![(1, me), (2, new_home)];
        store.put_vault(&back).await.expect("home again");
        // The account signs in with its device key and is given a password again; an admin,
        // who kept theirs, is not.
        assert_eq!(store.became_home(account.id).await, Ok(role == Role::User));
        // Only the device that registered here signs in by its key, and with the key it had here:
        // never one the other home listed, renamed here or not.
        let may = async |device, jkt: &str| {
            store
                .may_sign_in_by_key(account.id, device, jkt)
                .await
                .expect("read")
        };
        assert!(may(kept.id, "kept-jkt").await);
        assert!(!may(kept.id, "another-jkt").await);
        assert!(!may(added, &added_jkt).await);
        if role == Role::User {
            let mut renamed = DeviceRepo::get(&store, added)
                .await
                .expect("read")
                .expect("the added device");
            renamed.name = "renamed".to_owned();
            DeviceRepo::upsert(&store, &renamed).await.expect("renamed");
            assert!(!may(added, &added_jkt).await);
        }
        // With single sign-on linked, a device key would go past the identity provider.
        SsoIdentityRepo::insert_identity(
            &store,
            &SsoIdentity {
                issuer: "https://idp.example.org".to_owned(),
                subject: account.id.0.to_string(),
                user: account.id,
                email: account.email.as_str().to_owned(),
                linked_at: MADE_AT,
                last_login_at: MADE_AT,
                confirmed: true,
            },
        )
        .await
        .expect("linked");
        assert!(!may(kept.id, "kept-jkt").await);
    }
}

#[tokio::test]
async fn an_account_copy_stays_with_this_server_once_its_vault_is_homed_here() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let url = common::file_url(&dir.path().join("db.sqlite3"));
    let store = SqlStore::connect(&url).await.expect("a new database");
    let me = ServerInfo::server_id(&store);
    let old_home = ServerId::random();
    let owner = UserId::random();
    let vault = Owner::User(owner);
    assert_eq!(
        store
            .apply_member_account(vault, old_home, &copy_of(owner, &unique_email("ada")))
            .await,
        Ok(MemberApply::Applied)
    );
    // This server took the vault over and the old home was unpaired: a local row, homed here.
    store
        .put_vault(&VaultFederation::local(vault, me))
        .await
        .expect("settings");
    assert_eq!(
        store.account_standing(owner).await,
        Ok(AccountStanding::Local)
    );
    store.close().await.expect("closed");

    // A marker an earlier version left behind is put right by the migration.
    let db = sea_orm::Database::connect(url.clone())
        .await
        .expect("a raw connection");
    for sql in [
        format!(
            "UPDATE replicated_accounts SET home = X'{}'",
            old_home.0.simple()
        ),
        "DELETE FROM seaql_migrations WHERE version = 'm20261222_040002_s4_account_copy_home'"
            .to_owned(),
    ] {
        sea_orm::ConnectionTrait::execute_unprepared(&db, &sql)
            .await
            .expect("the old state is put back");
    }
    db.close().await.expect("closed");
    let store = SqlStore::connect(&url).await.expect("the migration runs");
    assert_eq!(
        store.account_standing(owner).await,
        Ok(AccountStanding::Local)
    );
}

#[tokio::test]
async fn a_peers_manifest_is_measured_against_what_is_held_and_who_may_write_it() {
    let store = memory().await;
    let account = user(&unique_email("ada"));
    UserRepo::insert(&store, &account).await.expect("account");
    let vault = Owner::User(account.id);
    let item = ItemId::random();
    put(&store, draft(item, vault, None, 1)).await;
    put(&store, draft(item, vault, Some(1), 2)).await;
    let held = store.item_revisions(vault).await.expect("revisions");
    assert_eq!(held.get(&item), Some(&2));
    assert_eq!(held.len(), 1);
    assert_eq!(store.may_sign_manifest(vault, account.id).await, Ok(true));
    assert_eq!(
        store.may_sign_manifest(vault, UserId::random()).await,
        Ok(false)
    );
}

#[tokio::test]
async fn an_account_copy_keeps_its_marker_when_the_vault_it_came_with_cannot_be_erased() {
    use kemlock_federation::forget::Forgetting;

    let dir = tempfile::tempdir().expect("a temp dir");
    let url = common::file_url(&dir.path().join("db.sqlite3"));
    let store = SqlStore::connect(&url).await.expect("a new database");
    let me = ServerInfo::server_id(&store);
    let (old_home, other) = (ServerId::random(), ServerId::random());
    let id = UserId::random();
    let vault = Owner::User(id);
    assert_eq!(
        store
            .apply_member_account(vault, old_home, &copy_of(id, &unique_email("ada")))
            .await,
        Ok(MemberApply::Applied)
    );
    store
        .put_vault(&VaultFederation::federated(vault, old_home, vec![me]))
        .await
        .expect("settings");
    put(&store, draft(ItemId::random(), vault, None, 1)).await;
    // The account is also a member of a space another server is the home of.
    let space = SpaceId::random();
    let now = datetime!(2026-06-01 12:00 UTC);
    let mut changes = SpaceChanges::new(space);
    changes.space = Some(Space {
        id: space,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: now,
        updated_at: now,
    });
    let mut member = Member::invited(
        space,
        id,
        SpaceRole::Owner,
        CustomPermissions::NONE,
        id,
        now,
    );
    member.state = MemberState::Confirmed;
    changes.members.push(member);
    SpaceRepo::create(&store, changes).await.expect("a space");
    store
        .put_vault(&VaultFederation::federated(
            Owner::Space(space),
            other,
            vec![me],
        ))
        .await
        .expect("settings");

    let db = sea_orm::Database::connect(url.clone())
        .await
        .expect("a raw connection");
    sea_orm::ConnectionTrait::execute_unprepared(
        &db,
        "CREATE TRIGGER items_stay BEFORE DELETE ON items \
         BEGIN SELECT RAISE(ABORT, 'kept'); END",
    )
    .await
    .expect("a trigger");
    db.close().await.expect("closed");

    assert!(store.forget_peer(old_home).await.is_err());
    // The marker still names the peer, so a later run finds the copy again.
    let marked = format!(
        "replicated_accounts WHERE home = X'{}'",
        old_home.0.simple()
    );
    assert_eq!(rows_in(&url, &marked).await, 1);
}

/// A device as a sign-in at this server writes it, with the refresh token it got.
async fn signed_in(store: &SqlStore, account: &User, id: DeviceId, jkt: &str) {
    DeviceRepo::register(
        store,
        &kemlock_domain::Device {
            id,
            user: account.id,
            name: jkt.to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some(jkt.to_owned()),
            created_at: MADE_AT,
            last_seen_at: MADE_AT,
        },
    )
    .await
    .expect("registered");
    let mut hash = [0; 32];
    hash[..16].copy_from_slice(id.0.as_bytes());
    TokenRepo::insert(
        store,
        &RefreshToken {
            hash,
            family: id.0,
            user: account.id,
            device: id,
            security_stamp: account.security_stamp,
            created_at: MADE_AT,
            expires_at: datetime!(2100-01-01 0:00 UTC),
            used_at: None,
            successor_salt: None,
        },
    )
    .await
    .expect("a refresh token");
}

/// The key the device's access tokens are checked against, and how many refresh tokens it has.
async fn session_of(store: &SqlStore, id: DeviceId) -> (Option<String>, usize) {
    let device = DeviceRepo::get(store, id)
        .await
        .expect("read")
        .expect("the device");
    let tokens = TokenRepo::device_tokens(store, id).await.expect("tokens");
    (device.dpop_jkt, tokens.len())
}

/// The vault of `account`, which began here, handed to `home` and then taken back.
fn handed_and_back(
    account: &User,
    me: ServerId,
    home: ServerId,
) -> (VaultFederation, VaultFederation) {
    let vault = Owner::User(account.id);
    let mut handed = VaultFederation::federated(vault, home, vec![me]);
    handed.epoch = 2;
    handed.home_history = vec![(1, me)];
    let mut back = VaultFederation::federated(vault, me, vec![home]);
    back.epoch = 3;
    back.home_history = vec![(1, me), (2, home)];
    (handed, back)
}

#[tokio::test]
async fn only_what_registered_here_keeps_its_session_when_an_account_comes_back() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let former = ServerId::random();
    let account = user(&unique_email("ada"));
    UserRepo::insert(&store, &account).await.expect("account");
    let vault = Owner::User(account.id);
    let (kept, listed, approved) = (DeviceId::random(), DeviceId::random(), DeviceId::random());
    signed_in(&store, &account, kept, "kept-jkt").await;
    let (handed, back) = handed_and_back(&account, me, former);
    store.put_vault(&handed).await.expect("handed over");

    // The other home changes the password, so the record here is dropped, and lists a device of
    // its own. That device, and one approved from it, sign in here while it speaks for the
    // account; so does the person's own device once more.
    let mut record = copy_of(account.id, account.email.as_str());
    record.updated_at = account.updated_at.unix_timestamp() + 10;
    record.wrapped_root_key = vec![0x77; 100];
    record.devices = vec![registration(kept, "kept"), registration(listed, "listed")];
    assert_eq!(
        store.apply_member_account(vault, former, &record).await,
        Ok(MemberApply::Applied)
    );
    signed_in(&store, &account, listed, "listed-jkt").await;
    signed_in(&store, &account, approved, "approved-jkt").await;
    DeviceRepo::register(
        &store,
        &DeviceRepo::get(&store, kept)
            .await
            .expect("read")
            .expect("the device"),
    )
    .await
    .expect("registered again");
    let request = AuthRequest {
        id: ApprovalId::random(),
        user: account.id,
        device: DeviceId::random(),
        device_name: "another".to_owned(),
        device_kind: DeviceKind::KemlockWeb,
        public_key: vec![7; 1600],
        jkt: "another-jkt".to_owned(),
        ip: "203.0.113.0/24".to_owned(),
        state: ApprovalState::Pending,
        sealed_key: None,
        answered_at: None,
        approver_auth_time: None,
        approver_device: None,
        approver_stamp: None,
        created_at: MADE_AT,
        expires_at: datetime!(2100-01-01 0:00 UTC),
    };
    ApprovalRepo::insert_request(&store, &request)
        .await
        .expect("an approval request");
    ProfileRepo::put_email_change(
        &store,
        &EmailChange {
            user: account.id,
            email: Email::parse(&unique_email("new")).expect("an address"),
            token_hash: [9; 32],
            opaque_record: vec![1; 192],
            kdf: account.kdf.clone(),
            wrapped_root_key: account.wrapped_root_key.clone(),
            key_version: account.key_version,
            opaque_epoch: Some(1),
            auth_protocol_version: Some(1),
            secret_key_version: Some(0),
            requested_at: MADE_AT,
            expires_at: datetime!(2100-01-01 0:00 UTC),
        },
    )
    .await
    .expect("a pending address");

    store.put_vault(&back).await.expect("home again");

    let after = UserRepo::by_id(&store, account.id)
        .await
        .expect("read")
        .expect("the account");
    assert_eq!(after.opaque_record, None);
    assert_eq!(
        session_of(&store, kept).await,
        (Some("kept-jkt".to_owned()), 1)
    );
    assert_eq!(session_of(&store, listed).await, (None, 0));
    assert_eq!(session_of(&store, approved).await, (None, 0));
    for (device, jkt, may) in [
        (kept, "kept-jkt", true),
        (listed, "listed-jkt", false),
        (approved, "approved-jkt", false),
    ] {
        assert_eq!(
            store.may_sign_in_by_key(account.id, device, jkt).await,
            Ok(may),
            "{jkt}"
        );
    }
    assert_eq!(
        ApprovalRepo::request(&store, request.id).await,
        Ok(None),
        "an approval asked for meanwhile is gone"
    );
    assert_eq!(
        ProfileRepo::email_change_of(&store, account.id).await,
        Ok(None)
    );
}

#[tokio::test]
async fn a_device_listed_again_with_another_key_loses_its_registration() {
    let store = memory().await;
    let account = user(&unique_email("ada"));
    UserRepo::insert(&store, &account).await.expect("account");
    let id = DeviceId::random();
    signed_in(&store, &account, id, "first-jkt").await;
    assert_eq!(
        store.may_sign_in_by_key(account.id, id, "first-jkt").await,
        Ok(true)
    );
    let mut device = DeviceRepo::get(&store, id)
        .await
        .expect("read")
        .expect("the device");
    for jkt in ["another-jkt", "first-jkt"] {
        device.dpop_jkt = Some(jkt.to_owned());
        DeviceRepo::upsert(&store, &device).await.expect("listed");
        assert_eq!(
            store.may_sign_in_by_key(account.id, id, jkt).await,
            Ok(false),
            "{jkt}"
        );
    }
}

/// An account that began on another server: that server was its authority until the promotion, so
/// the devices it had listed by then keep signing in, and nothing it sends later counts.
#[tokio::test]
async fn a_promoted_copy_keeps_the_devices_its_home_had_listed() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let old_home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    store
        .put_vault(&VaultFederation::federated(vault, old_home, vec![me]))
        .await
        .expect("settings");
    let listed = DeviceId::random();
    let mut copy = copy_of(id, &unique_email("ada"));
    copy.devices = vec![registration(listed, "listed")];
    assert_eq!(
        store.apply_member_account(vault, old_home, &copy).await,
        Ok(MemberApply::Applied)
    );
    let account = UserRepo::by_id(&store, id)
        .await
        .expect("read")
        .expect("the copy");
    signed_in(&store, &account, listed, "listed-jkt").await;

    let mut promoted = VaultFederation::federated(vault, me, vec![old_home]);
    promoted.epoch = 2;
    promoted.home_history = vec![(1, old_home)];
    store.put_vault(&promoted).await.expect("promoted");

    assert_eq!(store.is_replica_account(id).await, Ok(true));
    assert_eq!(store.became_home(id).await, Ok(true));
    assert_eq!(
        session_of(&store, listed).await,
        (Some("listed-jkt".to_owned()), 1)
    );
    copy.updated_at += 10;
    copy.devices
        .push(registration(DeviceId::random(), "planted"));
    assert_eq!(
        store.apply_member_account(vault, old_home, &copy).await,
        Ok(MemberApply::Refused)
    );
    assert_eq!(
        DeviceRepo::list(&store, id).await.expect("devices").len(),
        1
    );
}

/// What the console warns about before a vault is made home here: an account nobody could then
/// sign in to.
#[tokio::test]
async fn an_account_with_no_way_in_here_is_told_apart() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let former = ServerId::random();
    assert_eq!(
        store.no_way_in(UserId::random()).await,
        Ok(true),
        "not here"
    );

    // It began here: the password lets it in.
    let account = user(&unique_email("ada"));
    UserRepo::insert(&store, &account).await.expect("account");
    let kept = DeviceId::random();
    signed_in(&store, &account, kept, "kept-jkt").await;
    assert_eq!(store.no_way_in(account.id).await, Ok(false));

    // Handed over, the password changed there: the device that registered here still lets it in.
    let vault = Owner::User(account.id);
    let (handed, _) = handed_and_back(&account, me, former);
    store.put_vault(&handed).await.expect("handed over");
    let mut record = copy_of(account.id, account.email.as_str());
    record.updated_at = account.updated_at.unix_timestamp() + 10;
    record.wrapped_root_key = vec![0x77; 100];
    record.devices = vec![registration(kept, "kept")];
    assert_eq!(
        store.apply_member_account(vault, former, &record).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.no_way_in(account.id).await, Ok(false));

    // That device replaced by one that registered there only.
    record.updated_at += 10;
    record.devices = vec![registration(DeviceId::random(), "new")];
    assert_eq!(
        store.apply_member_account(vault, former, &record).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.no_way_in(account.id).await, Ok(true));

    // A copy has no password here, and the devices its home lists let it in once it is promoted.
    let id = UserId::random();
    let vault = Owner::User(id);
    store
        .put_vault(&VaultFederation::federated(vault, former, vec![me]))
        .await
        .expect("settings");
    let mut copy = copy_of(id, &unique_email("kim"));
    assert_eq!(
        store.apply_member_account(vault, former, &copy).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.no_way_in(id).await, Ok(true));
    copy.updated_at += 10;
    copy.devices = vec![registration(DeviceId::random(), "listed")];
    assert_eq!(
        store.apply_member_account(vault, former, &copy).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.no_way_in(id).await, Ok(false));
}

/// A link to single sign-on lets an account in only while its provider can: set up, switched on,
/// the same issuer, and offered for the address.
#[tokio::test]
async fn a_single_sign_on_link_counts_only_while_the_provider_can_be_used() {
    let store = memory().await;
    let account = user(&unique_email("ada"));
    let mut without_password = account.clone();
    without_password.opaque_record = None;
    UserRepo::insert(&store, &without_password)
        .await
        .expect("account");
    // A device that registered here: with a link its key signs nobody in.
    signed_in(&store, &without_password, DeviceId::random(), "kept-jkt").await;
    assert_eq!(store.no_way_in(account.id).await, Ok(false));
    SsoIdentityRepo::insert_identity(
        &store,
        &SsoIdentity {
            issuer: "https://idp.example.org".to_owned(),
            subject: account.id.0.to_string(),
            user: account.id,
            email: account.email.as_str().to_owned(),
            linked_at: MADE_AT,
            last_login_at: MADE_AT,
            confirmed: true,
        },
    )
    .await
    .expect("linked");
    assert_eq!(store.no_way_in(account.id).await, Ok(true), "no provider");

    let mut provider = SsoSettings::new("https://idp.example.org/", "kemlock", MADE_AT);
    provider.require_verified_domain = false;
    let put = async |provider: &SsoSettings| {
        SsoSettingsRepo::put_sso_settings(&store, provider)
            .await
            .expect("saved");
        store.no_way_in(account.id).await
    };
    assert_eq!(put(&provider).await, Ok(false));
    provider.enabled = false;
    assert_eq!(put(&provider).await, Ok(true), "switched off");
    provider.enabled = true;
    provider.require_verified_domain = true;
    assert_eq!(
        put(&provider).await,
        Ok(true),
        "not offered for this domain"
    );
    provider.require_verified_domain = false;
    provider.issuer = "https://other.example.org".to_owned();
    assert_eq!(put(&provider).await, Ok(true), "another provider");
}

/// The rows that were there before registrations were recorded: a vault promoted away before its
/// homes were remembered has no history, and its devices are not taken for this server's own.
#[tokio::test]
async fn a_vault_that_moved_before_its_history_was_kept_leaves_its_devices_unmarked() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let url = common::file_url(&dir.path().join("db.sqlite3"));
    let store = SqlStore::connect(&url).await.expect("a new database");
    let me = ServerInfo::server_id(&store);
    let other = ServerId::random();

    let mut accounts = Vec::new();
    for (name, home, epoch) in [("stayed", me, 1), ("away", other, 1), ("back", me, 3)] {
        let account = user(&unique_email(name));
        UserRepo::insert(&store, &account).await.expect("account");
        let device = DeviceId::random();
        signed_in(&store, &account, device, name).await;
        let replica = if home == me { other } else { me };
        let mut settings = VaultFederation::federated(Owner::User(account.id), home, vec![replica]);
        settings.epoch = epoch;
        store.put_vault(&settings).await.expect("settings");
        accounts.push((account.id, device, name));
    }
    store.close().await.expect("closed");

    let db = sea_orm::Database::connect(url.clone())
        .await
        .expect("a raw connection");
    for sql in [
        "UPDATE devices SET registered_jkt = NULL",
        "DELETE FROM seaql_migrations WHERE version = 'm20261222_040003_s4_device_registered_jkt'",
    ] {
        sea_orm::ConnectionTrait::execute_unprepared(&db, sql)
            .await
            .expect("the old state is put back");
    }
    db.close().await.expect("closed");

    let store = SqlStore::connect(&url).await.expect("the migration runs");
    for (user, device, name) in accounts {
        assert_eq!(
            store.may_sign_in_by_key(user, device, name).await,
            Ok(name == "stayed"),
            "{name}"
        );
    }
}

/// Has the next write lock move every vault homed at `from` to `to`, as a promotion committed just
/// before the lock was taken would. The writers of a home take that lock too, so what was read
/// before it may be out of date, and what is read under it is not.
async fn moved_as_the_lock_is_taken(url: &str, from: ServerId, to: ServerId) {
    let db = sea_orm::Database::connect(url)
        .await
        .expect("a raw connection");
    let sql = format!(
        "CREATE TRIGGER promoted AFTER UPDATE ON server_meta BEGIN \
         UPDATE vault_federation SET home = x'{}' WHERE home = x'{}'; END",
        to.0.simple(),
        from.0.simple()
    );
    sea_orm::ConnectionTrait::execute_unprepared(&db, &sql)
        .await
        .expect("the trigger is made");
    db.close().await.expect("closed");
}

#[tokio::test]
async fn unpairing_keeps_what_was_promoted_before_the_erasing_lock() {
    use kemlock_federation::forget::Forgetting;

    for space in [false, true] {
        let (store, dir) = common::file().await;
        let url = common::file_url(&dir.path().join("kemlock.db"));
        let me = ServerInfo::server_id(&store);
        let (peer, third) = (ServerId::random(), ServerId::random());
        let id = UserId::random();
        let vault = if space {
            Owner::Space(SpaceId::random())
        } else {
            Owner::User(id)
        };
        store
            .put_vault(&VaultFederation::federated(vault, peer, vec![me]))
            .await
            .expect("settings");
        if !space {
            assert_eq!(
                store
                    .apply_member_account(vault, peer, &copy_of(id, &unique_email("ada")))
                    .await,
                Ok(MemberApply::Applied)
            );
        }
        let item = ItemId::random();
        put(&store, draft(item, vault, None, 1)).await;
        moved_as_the_lock_is_taken(&url, peer, third).await;

        let forgotten = store.forget_peer(peer).await.expect("forgotten");

        let home = store.get_vault(vault).await.expect("read").map(|v| v.home);
        assert_eq!(home, Some(third), "the promotion landed");
        assert_eq!((forgotten.accounts, forgotten.vaults), (0, 0), "{vault:?}");
        assert!(ItemStore::get(&store, item).await.expect("read").is_some());
        if !space {
            assert!(UserRepo::by_id(&store, id).await.expect("read").is_some());
        }
    }
}

/// Registering decides under the lock whether this server speaks for the account, so a promotion
/// that lands as the lock is taken leaves the device unmarked.
#[tokio::test]
async fn a_device_registered_as_the_vault_moves_away_is_not_marked() {
    let (store, dir) = common::file().await;
    let url = common::file_url(&dir.path().join("kemlock.db"));
    let me = ServerInfo::server_id(&store);
    let (replica, third) = (ServerId::random(), ServerId::random());
    let ada = user(&unique_email("ada"));
    UserRepo::insert(&store, &ada).await.expect("account");
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(ada.id),
            me,
            vec![replica],
        ))
        .await
        .expect("settings");
    moved_as_the_lock_is_taken(&url, me, third).await;

    signed_in(&store, &ada, DeviceId::random(), "jkt").await;

    let home = store
        .get_vault(Owner::User(ada.id))
        .await
        .expect("read")
        .map(|v| v.home);
    assert_eq!(home, Some(third), "the promotion landed");
    assert_eq!(rows_in(&url, "devices").await, 1);
    assert_eq!(
        rows_in(&url, "devices WHERE registered_jkt IS NOT NULL").await,
        0
    );
}

#[tokio::test]
async fn a_home_that_leaves_a_server_out_queues_its_withdrawal_until_it_is_named_again() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let vault = Owner::User(UserId::random());
    let (kept, left) = (ServerId::random(), ServerId::random());
    let both = VaultFederation::federated(vault, me, vec![kept, left]);
    assert!(store.replace_vault(None, &both).await.expect("saved"));

    let mut one = both.clone();
    one.replicas = vec![kept];
    assert!(store.replace_vault(Some(&both), &one).await.expect("saved"));
    let pending = store.pending_erasures(left).await.expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].vault, vault);
    assert!(
        store
            .pending_erasures(kept)
            .await
            .expect("pending")
            .is_empty()
    );

    // Named again before it was told: nothing is left to tell it.
    assert!(store.replace_vault(Some(&one), &both).await.expect("saved"));
    assert!(
        store
            .pending_erasures(left)
            .await
            .expect("pending")
            .is_empty()
    );

    // Made local, every replica is told.
    let mut local = both.clone();
    local.policy = kemlock_federation::home::Policy::Local;
    local.replicas.clear();
    assert!(
        store
            .replace_vault(Some(&both), &local)
            .await
            .expect("saved")
    );
    for peer in [kept, left] {
        assert_eq!(
            store.pending_erasures(peer).await.expect("pending").len(),
            1
        );
    }
}

#[tokio::test]
async fn a_withdrawn_copy_goes_and_can_be_copied_here_again() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let home = ServerId::random();
    let id = UserId::random();
    let vault = Owner::User(id);
    let copy = copy_of(id, &unique_email("ada"));
    store
        .put_vault(&VaultFederation::federated(vault, home, vec![me]))
        .await
        .expect("settings");
    assert_eq!(
        store.apply_member_account(vault, home, &copy).await,
        Ok(MemberApply::Applied)
    );
    let item = ItemId::random();
    put(&store, draft(item, vault, None, 1)).await;

    // A home or an epoch that was replaced since the caller read the row: nothing goes.
    let has = ReplicaStore::latest(&store, vault).await.expect("latest");
    for (by, epoch) in [(ServerId::random(), 1), (home, 0)] {
        let kept = VaultErasure::withdraw_vault(&store, vault, by, epoch, &has).await;
        assert_eq!(kept, Ok(Withdrawal::Moved));
        assert!(ItemStore::get(&store, item).await.expect("read").is_some());
    }

    // A change the home is not known to hold keeps the whole copy.
    let kept = VaultErasure::withdraw_vault(&store, vault, home, 1, &VersionVector::new()).await;
    assert_eq!(kept, Ok(Withdrawal::Untaken));
    assert!(ItemStore::get(&store, item).await.expect("read").is_some());

    // So does a Send made here, which the home never takes.
    let send = note(id);
    SendRepo::add_send(&store, &send).await.expect("a Send");
    let kept = VaultErasure::withdraw_vault(&store, vault, home, 1, &has).await;
    assert_eq!(kept, Ok(Withdrawal::Sends));
    SendRepo::remove_send(&store, send.id)
        .await
        .expect("deleted");

    let erased = gone(VaultErasure::withdraw_vault(&store, vault, home, 1, &has).await);

    assert_eq!(erased.items, 1);
    assert_eq!(erased.accounts, 1);
    assert_eq!(store.get_vault(vault).await, Ok(None));
    assert_eq!(UserRepo::by_id(&store, id).await, Ok(None));
    assert_eq!(ItemStore::get(&store, item).await, Ok(None));
    // The home may offer it again: unlike an erasure, nothing is remembered as erased. The
    // settings and the items are taken as the first time, from the start.
    let settings = VaultFederation::federated(vault, home, vec![me]);
    store.put_vault(&settings).await.expect("settings");
    assert_eq!(
        store.apply_member_account(vault, home, &copy).await,
        Ok(MemberApply::Applied)
    );
    assert_eq!(store.get_vault(vault).await, Ok(Some(settings)));
    assert_eq!(
        VaultRepo::peer_cursor(&store, home, vault).await,
        Ok(VersionVector::new())
    );
    let again = ItemId::random();
    put(&store, draft(again, vault, None, 1)).await;
    assert!(ItemStore::get(&store, again).await.expect("read").is_some());
}

/// A space here with `user` in it, its vault homed at `home`.
async fn space_homed_at(store: &SqlStore, home: ServerId, user: UserId) -> SpaceId {
    let me = ServerInfo::server_id(store);
    let space = SpaceId::random();
    let now = datetime!(2026-06-01 12:00 UTC);
    let mut changes = SpaceChanges::new(space);
    changes.space = Some(Space {
        id: space,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: now,
        updated_at: now,
    });
    let mut member = Member::invited(
        space,
        user,
        SpaceRole::Member,
        CustomPermissions::NONE,
        user,
        now,
    );
    member.state = MemberState::Confirmed;
    changes.members.push(member);
    SpaceRepo::create(store, changes).await.expect("a space");
    store
        .put_vault(&VaultFederation::federated(
            Owner::Space(space),
            home,
            vec![me],
        ))
        .await
        .expect("settings");
    space
}

/// An account copied from `home` with its vault, a member of a space homed at `other`, and a Send
/// of theirs copied from `home`.
async fn copy_with_a_send(store: &SqlStore, home: ServerId, other: ServerId) -> (UserId, SendId) {
    let me = ServerInfo::server_id(store);
    let id = UserId::random();
    let vault = Owner::User(id);
    store
        .put_vault(&VaultFederation::federated(vault, home, vec![me]))
        .await
        .expect("settings");
    assert_eq!(
        store
            .apply_member_account(vault, home, &copy_of(id, &unique_email("ada")))
            .await,
        Ok(MemberApply::Applied)
    );
    space_homed_at(store, other, id).await;
    let send = note(id);
    assert_eq!(
        SendSync::apply_replicated_send(store, home, &send).await,
        Ok(SendApply::Added)
    );
    (id, send.id)
}

#[tokio::test]
async fn copied_sends_go_with_the_vault_when_the_account_stays_for_a_space() {
    let store = memory().await;
    let (home, other) = (ServerId::random(), ServerId::random());

    let (ada, send) = copy_with_a_send(&store, home, other).await;
    gone(
        VaultErasure::withdraw_vault(&store, Owner::User(ada), home, 1, &VersionVector::new())
            .await,
    );
    assert!(UserRepo::by_id(&store, ada).await.expect("read").is_some());
    assert_eq!(SendSync::send_row(&store, send).await, Ok(None));

    // And when the server they came from is unpaired.
    let (bob, send) = copy_with_a_send(&store, home, other).await;
    store.forget_peer(home).await.expect("forgotten");
    assert!(UserRepo::by_id(&store, bob).await.expect("read").is_some());
    assert_eq!(SendSync::send_row(&store, send).await, Ok(None));
}

/// This server stopped copying a vault to C while C was down, then handed the home to B. When B
/// stops copying here too, or is unpaired, what was queued for C must not turn into an erasure.
#[tokio::test]
async fn a_queued_withdrawal_goes_with_the_vault_and_is_not_sent_as_an_erasure() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    for unpaired in [false, true] {
        let (b, c) = (ServerId::random(), ServerId::random());
        let vault = Owner::Space(SpaceId::random());
        store
            .put_vault(&VaultFederation::federated(vault, me, vec![c, b]))
            .await
            .expect("settings");
        take_off(&store, &VaultFederation::federated(vault, me, vec![b])).await;
        assert_eq!(store.pending_erasures(c).await.expect("queued").len(), 1);
        let mut handed = VaultFederation::federated(vault, b, vec![me]);
        handed.epoch = 2;
        store.put_vault(&handed).await.expect("B is the home");

        if unpaired {
            store.forget_peer(b).await.expect("forgotten");
        } else {
            gone(VaultErasure::withdraw_vault(&store, vault, b, 2, &VersionVector::new()).await);
        }

        assert!(store.pending_erasures(c).await.expect("pending").is_empty());
    }
}

#[tokio::test]
async fn a_restore_drops_the_queued_withdrawals_and_keeps_the_erasures() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let peer = ServerId::random();
    let (stopped, _) = account_with_items(&store, "ada", 1).await;
    let (erased, _) = account_with_items(&store, "bob", 1).await;
    for account in [&stopped, &erased] {
        store
            .put_vault(&VaultFederation::federated(
                Owner::User(account.id),
                me,
                vec![peer],
            ))
            .await
            .expect("settings");
    }
    // Ada's copy is stopped, Bob's account is erased: both are queued for the peer.
    take_off(&store, &VaultFederation::local(Owner::User(stopped.id), me)).await;
    AccountEraser::erase_user(&store, &erased)
        .await
        .expect("erased");
    assert_eq!(store.pending_erasures(peer).await.expect("queued").len(), 2);

    store.mark_restored().await.expect("as a restore does");

    let pending = store.pending_erasures(peer).await.expect("pending");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].vault, Owner::User(erased.id));
}

#[tokio::test]
async fn a_withdrawal_never_removes_an_account_that_lives_here() {
    let store = memory().await;
    let (ada, items) = account_with_items(&store, "ada", 2).await;
    let (home, me) = (ServerId::random(), ServerInfo::server_id(&store));
    store
        .put_vault(&VaultFederation::federated(
            Owner::User(ada.id),
            home,
            vec![me],
        ))
        .await
        .expect("settings");

    let refused =
        VaultErasure::withdraw_vault(&store, Owner::User(ada.id), home, 1, &VersionVector::new())
            .await;

    assert_eq!(refused, Ok(Withdrawal::OwnAccount));
    assert!(
        UserRepo::by_id(&store, ada.id)
            .await
            .expect("read")
            .is_some()
    );
    for item in items {
        assert!(ItemStore::get(&store, item).await.expect("read").is_some());
    }
}

#[tokio::test]
async fn a_withdrawn_space_goes_with_the_account_copies_that_were_only_here_for_it() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let home = ServerId::random();
    let copied = UserId::random();
    store
        .apply_member_account(
            Owner::User(copied),
            home,
            &copy_of(copied, &unique_email("ada")),
        )
        .await
        .expect("a copy");
    let (local, _) = account_with_items(&store, "bob", 1).await;
    let space = SpaceId::random();
    let now = datetime!(2026-06-01 12:00 UTC);
    let mut changes = SpaceChanges::new(space);
    changes.space = Some(Space {
        id: space,
        name: vec![1; 40],
        key_version: 1,
        keys_pending_since: None,
        created_at: now,
        updated_at: now,
    });
    for (user, role) in [(copied, SpaceRole::Owner), (local.id, SpaceRole::Member)] {
        let mut member = Member::invited(space, user, role, CustomPermissions::NONE, copied, now);
        member.state = MemberState::Confirmed;
        changes.members.push(member);
    }
    SpaceRepo::create(&store, changes).await.expect("a space");
    store
        .put_vault(&VaultFederation::federated(
            Owner::Space(space),
            home,
            vec![me],
        ))
        .await
        .expect("settings");

    let erased = gone(
        VaultErasure::withdraw_vault(&store, Owner::Space(space), home, 1, &VersionVector::new())
            .await,
    );

    assert_eq!(erased.accounts, 1);
    assert_eq!(SpaceRepo::load(&store, space).await, Ok(None));
    assert_eq!(UserRepo::by_id(&store, copied).await, Ok(None));
    assert!(
        UserRepo::by_id(&store, local.id)
            .await
            .expect("read")
            .is_some()
    );
}

/// An account that is here only as a member of a space homed at `home`, with nothing of its own.
async fn member_copy(store: &SqlStore, home: ServerId) -> (UserId, SpaceId) {
    let id = UserId::random();
    assert_eq!(
        store
            .apply_member_account(
                Owner::Space(SpaceId::random()),
                home,
                &copy_of(id, &unique_email("ada")),
            )
            .await,
        Ok(MemberApply::Applied)
    );
    (id, space_homed_at(store, home, id).await)
}

/// Three such accounts, each in a space of its own: one saved an item in its own vault here, one
/// made a Send here, one did neither.
async fn member_copies(
    store: &SqlStore,
    home: ServerId,
) -> ([(UserId, SpaceId); 3], ItemId, SendId) {
    let saved = member_copy(store, home).await;
    let sent = member_copy(store, home).await;
    let bare = member_copy(store, home).await;
    let item = ItemId::random();
    put(store, draft(item, Owner::User(saved.0), None, 1)).await;
    let send = note(sent.0);
    SendRepo::add_send(store, &send).await.expect("a Send");
    ([saved, sent, bare], item, send.id)
}

async fn kept_with_what_they_saved(
    store: &SqlStore,
    users: [UserId; 3],
    item: ItemId,
    send: SendId,
) {
    let [saved, sent, bare] = users;
    assert!(UserRepo::by_id(store, saved).await.expect("read").is_some());
    assert!(ItemStore::get(store, item).await.expect("read").is_some());
    assert!(UserRepo::by_id(store, sent).await.expect("read").is_some());
    assert!(
        SendSync::send_row(store, send)
            .await
            .expect("read")
            .is_some()
    );
    assert_eq!(UserRepo::by_id(store, bare).await, Ok(None));
    // What stays is this server's account: its person can set a password here.
    // An admin says whether they get a password here.
    for user in [saved, sent] {
        assert_eq!(MemberStore::became_home(store, user).await, Ok(true));
        assert_eq!(UserRepo::awaits_admin(store, user).await, Ok(true));
    }
}

#[tokio::test]
async fn a_withdrawn_space_takes_no_account_that_saved_something_of_its_own() {
    let store = memory().await;
    let home = ServerId::random();
    let (members, item, send) = member_copies(&store, home).await;

    for (_, space) in members {
        gone(
            VaultErasure::withdraw_vault(
                &store,
                Owner::Space(space),
                home,
                1,
                &VersionVector::new(),
            )
            .await,
        );
        assert_eq!(store.get_vault(Owner::Space(space)).await, Ok(None));
    }

    kept_with_what_they_saved(&store, members.map(|(user, _)| user), item, send).await;
}

#[tokio::test]
async fn unpairing_takes_no_account_that_saved_something_of_its_own() {
    let store = memory().await;
    let home = ServerId::random();
    let (members, item, send) = member_copies(&store, home).await;

    store.forget_peer(home).await.expect("forgotten");

    for (_, space) in members {
        assert_eq!(store.get_vault(Owner::Space(space)).await, Ok(None));
    }
    kept_with_what_they_saved(&store, members.map(|(user, _)| user), item, send).await;
}

/// Whether the account `user` could be given its first password now. Nothing is changed where it
/// couldn't.
async fn takes_a_password(store: &SqlStore, user: UserId) -> bool {
    let before = UserRepo::by_id(store, user)
        .await
        .expect("read")
        .expect("the account");
    let mut after = before.clone();
    after.opaque_record = Some(vec![7; 40]);
    ProfileRepo::replace_credentials(store, &before, &after)
        .await
        .expect("a write")
}

/// Anyone who homes a space can list a person in it, so a space never makes its home speak for an
/// account: withdrawn or unpaired, a copy goes to the home of its own vault or is kept.
#[tokio::test]
async fn a_kept_account_is_taken_over_by_no_space_and_waits_for_an_admin() {
    for unpaired in [false, true] {
        let store = memory().await;
        let (home, other) = (ServerId::random(), ServerId::random());
        let (ada, _) = copy_with_a_send(&store, home, other).await;
        assert!(
            !takes_a_password(&store, ada).await,
            "another server's copy"
        );

        if unpaired {
            store.forget_peer(home).await.expect("forgotten");
        } else {
            gone(
                VaultErasure::withdraw_vault(
                    &store,
                    Owner::User(ada),
                    home,
                    1,
                    &VersionVector::new(),
                )
                .await,
            );
        }

        // Neither the space's home nor the server it came from speaks for it again.
        let mut theirs = copy_of(ada, &unique_email("ada"));
        theirs.wrapped_root_key = vec![0xEE; 100];
        for by in [other, home] {
            assert_eq!(
                store
                    .apply_member_account(Owner::Space(SpaceId::random()), by, &theirs)
                    .await,
                Ok(MemberApply::Refused)
            );
        }
        assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(true));
        assert!(!takes_a_password(&store, ada).await, "not allowed yet");
        a_device_on(&store, ada).await;

        assert_eq!(
            AdminUserRepo::allow_kept(&store, ada).await,
            Ok(Allowed::Done)
        );
        assert_eq!(
            AdminUserRepo::allow_kept(&store, ada).await,
            Ok(Allowed::NotKept)
        );
        assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(false));
        assert!(takes_a_password(&store, ada).await);
    }
}

/// The server that does the unpairing marks no one as a copy of a server that is gone, and nor
/// does a space it takes over.
#[tokio::test]
async fn copies_of_a_server_that_is_gone_are_kept() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);

    let gone_home = ServerId::random();
    let (ada, _) = member_copy(&store, gone_home).await;
    PeerRepo::remove_peer(&store, gone_home)
        .await
        .expect("removed");
    assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(true));

    let never_paired = ServerId::random();
    let (bob, space) = member_copy(&store, never_paired).await;
    let mut promoted = VaultFederation::federated(Owner::Space(space), me, vec![never_paired]);
    promoted.epoch = 2;
    store.put_vault(&promoted).await.expect("the promotion");
    assert_eq!(UserRepo::awaits_admin(&store, bob).await, Ok(true));
}

/// A record decided on before a first password, and written after it, would take the password
/// away again; a first password decided on before a record makes the account a copy again would
/// be written on a copy.
#[tokio::test]
async fn a_share_and_a_first_password_are_decided_under_one_lock() {
    let kept_first = |user: UserId, me: ServerId, from: ServerId| {
        format!(
            "UPDATE replicated_accounts SET home = x'{}', origin = x'{}' WHERE user_id = x'{}'; \
             UPDATE users SET opaque_record = x'0707' WHERE id = x'{}';",
            me.0.simple(),
            from.0.simple(),
            user.0.simple(),
            user.0.simple()
        )
    };
    let shared_first = |user: UserId, from: ServerId| {
        format!(
            "UPDATE replicated_accounts SET home = x'{}', origin = NULL WHERE user_id = x'{}';",
            from.0.simple(),
            user.0.simple()
        )
    };

    // The record read a copy; the account was kept and given a password before the lock.
    let (store, dir) = common::file().await;
    let url = common::file_url(&dir.path().join("kemlock.db"));
    let me = ServerInfo::server_id(&store);
    let from = ServerId::random();
    let (ada, space) = member_copy(&store, from).await;
    at_the_lock(&url, &kept_first(ada, me, from)).await;
    let mut newer = copy_of(ada, &unique_email("ada"));
    newer.wrapped_root_key = vec![0xEE; 100];
    assert_eq!(
        store
            .apply_member_account(Owner::Space(space), from, &newer)
            .await,
        Ok(MemberApply::Refused)
    );
    let kept = UserRepo::by_id(&store, ada)
        .await
        .expect("read")
        .expect("the account");
    assert_eq!(kept.opaque_record, Some(vec![7, 7]));
    assert_ne!(kept.wrapped_root_key, newer.wrapped_root_key);

    // The first password read an allowed account; it was a copy again before the lock.
    let (store, dir) = common::file().await;
    let url = common::file_url(&dir.path().join("kemlock.db"));
    let (bob, _) = member_copy(&store, from).await;
    PeerRepo::remove_peer(&store, from).await.expect("removed");
    a_device_on(&store, bob).await;
    assert_eq!(
        AdminUserRepo::allow_kept(&store, bob).await,
        Ok(Allowed::Done)
    );
    at_the_lock(&url, &shared_first(bob, from)).await;
    assert!(!takes_a_password(&store, bob).await);
}

/// Has the next write lock run `sql` first, as another writer committed just before would.
async fn at_the_lock(url: &str, sql: &str) {
    let db = sea_orm::Database::connect(url)
        .await
        .expect("a raw connection");
    let trigger = format!("CREATE TRIGGER landed AFTER UPDATE ON server_meta BEGIN {sql} END");
    sea_orm::ConnectionTrait::execute_unprepared(&db, &trigger)
        .await
        .expect("the trigger is made");
    db.close().await.expect("closed");
}

async fn pair(store: &SqlStore, id: ServerId) {
    PeerRepo::insert_peer(
        store,
        &Peer {
            id,
            operator: "Office".to_owned(),
            identity_key: id.0.as_bytes().to_vec(),
            addresses: vec!["https://office.example.org".to_owned()],
            suites: Vec::new(),
            state: PeerState::Paired,
            paired_at: 1,
            last_seen: None,
        },
    )
    .await
    .expect("paired");
}

/// A device with a key on the account, so that allowing it leaves a way in.
async fn a_device_on(store: &SqlStore, user: UserId) -> DeviceId {
    let id = DeviceId::random();
    DeviceRepo::upsert(
        store,
        &kemlock_domain::Device {
            id,
            user,
            name: "A phone".to_owned(),
            kind: DeviceKind::KemlockAndroid,
            dpop_jkt: Some(format!("jkt-{}", id.0)),
            created_at: MADE_AT,
            last_seen_at: MADE_AT,
        },
    )
    .await
    .expect("a device");
    id
}

/// A copy that saved something here, so an unpairing keeps it.
async fn saved_copy(store: &SqlStore, home: ServerId) -> (UserId, SpaceId) {
    let (ada, space) = member_copy(store, home).await;
    put(store, draft(ItemId::random(), Owner::User(ada), None, 1)).await;
    (ada, space)
}

/// An offer made while the account was a copy, or after it was kept, must not hand it to whoever
/// offers its vault: accepting one would let that server replace its keys and devices.
#[tokio::test]
async fn an_offer_can_not_take_an_account_this_server_kept() {
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (from, hostile) = (ServerId::random(), ServerId::random());
    let (ada, _) = saved_copy(&store, from).await;
    let vault = Owner::User(ada);
    a_device_on(&store, ada).await;
    let offer = StoredOffer {
        vault,
        home: hostile,
        epoch: 1,
        replicas: vec![me],
        state: OfferState::Pending,
        received_at: 1,
    };
    store.put_offer(&offer).await.expect("offered");

    store.forget_peer(from).await.expect("forgotten");
    assert_eq!(store.offer(vault).await.expect("read"), None, "dropped");

    // The same offer again, before and after an admin allows the account.
    for allowed in [false, true] {
        if allowed {
            assert_eq!(
                AdminUserRepo::allow_kept(&store, ada).await,
                Ok(Allowed::Done)
            );
        }
        store.put_offer(&offer).await.expect("offered again");
        let accepted = StoredOffer {
            state: OfferState::Accepted,
            ..offer.clone()
        };
        let settings = VaultFederation::federated(vault, hostile, vec![me]);
        assert_eq!(
            store
                .accept_stored_offer(&offer, &accepted, &settings)
                .await,
            Ok(OfferWrite::SpokenForHere)
        );
        assert_eq!(store.get_vault(vault).await.expect("read"), None);
        assert_eq!(
            store.account_standing(ada).await,
            Ok(AccountStanding::Local)
        );
    }
}

/// While an account waits for an admin, the server it was kept from may still sign its devices
/// out, and an admin may let that server look after it again once it is paired.
#[tokio::test]
async fn a_kept_account_still_loses_devices_its_server_signs_out_and_can_be_given_back() {
    let store = memory().await;
    let (from, other) = (ServerId::random(), ServerId::random());
    let (ada, _) = saved_copy(&store, from).await;
    let account = UserRepo::by_id(&store, ada)
        .await
        .expect("read")
        .expect("the account");
    let phone = DeviceId::random();
    signed_in(&store, &account, phone, "phone-jkt").await;
    let listed = [SignedOutDevice {
        id: phone,
        registered_at: MADE_AT.unix_timestamp(),
        jkt: Some("phone-jkt".to_owned()),
    }];
    store.forget_peer(from).await.expect("forgotten");
    assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(true));
    assert_eq!(
        AdminUserRepo::give_back_kept(&store, ada).await,
        Ok(false),
        "not paired"
    );

    pair(&store, from).await;
    let row = AdminUserRepo::user_row(&store, ada)
        .await
        .expect("read")
        .expect("a row");
    assert!(row.can_return);
    assert_eq!(
        store
            .sign_out_copied_devices(other, ada, &[from], &listed)
            .await,
        Ok(0),
        "only the server it was kept from"
    );
    assert_eq!(
        store.sign_out_copied_devices(from, ada, &[], &listed).await,
        Ok(1)
    );
    assert!(
        DeviceRepo::get(&store, phone)
            .await
            .expect("read")
            .is_none()
    );
    assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(true));

    assert_eq!(AdminUserRepo::give_back_kept(&store, ada).await, Ok(true));
    assert_eq!(
        store.account_standing(ada).await,
        Ok(AccountStanding::Copy(from))
    );
    assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(false));
    assert_eq!(AdminUserRepo::give_back_kept(&store, ada).await, Ok(false));

    // Not one that was allowed, and not one with a password here.
    let third = ServerId::random();
    pair(&store, third).await;
    let (bob, _) = saved_copy(&store, third).await;
    a_device_on(&store, bob).await;
    let (cat, _) = saved_copy(&store, third).await;
    PeerRepo::remove_peer(&store, third).await.expect("removed");
    pair(&store, third).await;
    assert_eq!(
        AdminUserRepo::allow_kept(&store, bob).await,
        Ok(Allowed::Done)
    );
    assert_eq!(AdminUserRepo::give_back_kept(&store, bob).await, Ok(false));
    let mut kept = UserRepo::by_id(&store, cat)
        .await
        .expect("read")
        .expect("the account");
    kept.opaque_record = Some(vec![7; 40]);
    UserRepo::update(&store, &kept)
        .await
        .expect("a password from before it was kept");
    assert_eq!(AdminUserRepo::give_back_kept(&store, cat).await, Ok(false));
    // A newer password counts as one too.
    let mut newer = vec![0; kemlock_domain::OPAQUE2_RECORD_LEN];
    newer[0] = 2;
    kept.opaque_record = Some(newer);
    UserRepo::update(&store, &kept).await.expect("a password");
    assert_eq!(
        UserRepo::opaque2_record(&store, cat)
            .await
            .map(|r| r.is_some()),
        Ok(true)
    );
    assert_eq!(AdminUserRepo::give_back_kept(&store, cat).await, Ok(false));
    let row = AdminUserRepo::user_row(&store, cat)
        .await
        .expect("read")
        .expect("a row");
    assert!(!row.can_return);
}

/// Whoever held the account as a copy could leave ways back into it: allowing it here takes them
/// away.
#[tokio::test]
async fn allowing_a_kept_account_takes_away_the_ways_back_into_it() {
    let store = memory().await;
    let from = ServerId::random();
    let (ada, _) = saved_copy(&store, from).await;
    let mut credential = from.0.as_bytes().to_vec();
    credential.resize(32, 0xab);
    PasskeyRepo::insert_passkey(
        &store,
        &Passkey {
            id: PasskeyId::random(),
            user: ada,
            credential_id: credential,
            name: "Key".to_owned(),
            credential: br#"{"cred_id":"x","counter":0}"#.to_vec(),
            prf_wrap: None,
            created_at: MADE_AT,
            last_used_at: None,
        },
    )
    .await
    .expect("a passkey");
    SsoIdentityRepo::insert_identity(
        &store,
        &SsoIdentity {
            issuer: "https://idp.example.org".to_owned(),
            subject: ada.0.to_string(),
            user: ada,
            email: unique_email("sso"),
            linked_at: MADE_AT,
            last_login_at: MADE_AT,
            confirmed: true,
        },
    )
    .await
    .expect("linked");
    RecoveryKitRepo::insert_recovery_kit(
        &store,
        ada,
        &RecoveryKit {
            kit_id: "ABCDEFGH".to_owned(),
            wrapped_key: vec![3; 92],
            key_version: 1,
            created_at: MADE_AT,
        },
    )
    .await
    .expect("a kit");
    let contact = EmergencyGrant::invite(
        GrantId::random(),
        ada,
        Email::parse(&unique_email("contact")).expect("an address"),
        EmergencyKind::Takeover,
        7,
        MADE_AT,
    )
    .expect("a grant");
    EmergencyRepo::insert_grant(&store, &contact)
        .await
        .expect("invited");
    // A sign-in somebody asked for, and one already answered: either would add a device.
    let mut requests = Vec::new();
    for state in [ApprovalState::Pending, ApprovalState::Approved] {
        let request = AuthRequest {
            id: ApprovalId::random(),
            user: ada,
            device: DeviceId::random(),
            device_name: "another".to_owned(),
            device_kind: DeviceKind::KemlockWeb,
            public_key: vec![7; 1600],
            jkt: "another-jkt".to_owned(),
            ip: "203.0.113.0/24".to_owned(),
            state,
            sealed_key: None,
            answered_at: None,
            approver_auth_time: None,
            approver_device: None,
            approver_stamp: None,
            created_at: MADE_AT,
            expires_at: datetime!(2100-01-01 0:00 UTC),
        };
        ApprovalRepo::insert_request(&store, &request)
            .await
            .expect("an approval request");
        requests.push(request.id);
    }
    let asked = || async {
        let mut left = 0;
        for id in &requests {
            let held = ApprovalRepo::request(&store, *id).await.expect("read");
            left += usize::from(held.is_some());
        }
        left
    };
    let held = || async {
        (
            PasskeyRepo::passkeys_of(&store, ada)
                .await
                .expect("list")
                .len(),
            SsoIdentityRepo::identities_of(&store, ada)
                .await
                .expect("list")
                .len(),
            RecoveryKitRepo::recovery_kit(&store, ada)
                .await
                .expect("read")
                .is_some(),
            EmergencyRepo::grants_of_grantor(&store, ada)
                .await
                .expect("list")
                .len(),
        )
    };

    // Not kept: nothing is allowed, and nothing goes.
    assert_eq!(
        AdminUserRepo::allow_kept(&store, ada).await,
        Ok(Allowed::NotKept)
    );
    assert_eq!(held().await, (1, 1, true, 1));

    store.forget_peer(from).await.expect("forgotten");
    // No device and no password: the passkey and the link are the only ways in there would be.
    let can_allow = || async {
        AdminUserRepo::user_row(&store, ada)
            .await
            .expect("read")
            .expect("a row")
            .can_allow
    };
    assert!(!can_allow().await);
    assert_eq!(
        AdminUserRepo::allow_kept(&store, ada).await,
        Ok(Allowed::NoWayIn)
    );
    assert_eq!(held().await, (1, 1, true, 1), "nothing goes");
    assert_eq!(asked().await, 2);
    assert_eq!(UserRepo::awaits_admin(&store, ada).await, Ok(true));
    // A device whose sessions were ended has no key left, and can't sign in either.
    let phone = a_device_on(&store, ada).await;
    let jkt = format!("jkt-{}", phone.0);
    DeviceRepo::clear_key(&store, phone, &jkt)
        .await
        .expect("cleared");
    assert!(!can_allow().await);
    assert_eq!(
        AdminUserRepo::allow_kept(&store, ada).await,
        Ok(Allowed::NoWayIn)
    );

    a_device_on(&store, ada).await;
    assert!(can_allow().await);
    assert_eq!(
        AdminUserRepo::allow_kept(&store, ada).await,
        Ok(Allowed::Done)
    );
    assert_eq!(held().await, (0, 0, false, 0));
    assert_eq!(asked().await, 0);
}
