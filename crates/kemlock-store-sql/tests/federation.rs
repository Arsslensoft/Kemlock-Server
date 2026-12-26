//! The federation ports on SQL: peers, vault settings, cursors and home records round-trip, and
//! replicating versions between two stores gives the same heads, siblings and outcomes as the
//! in-memory store: duplicates ignored, a conflict kept as siblings, a merge that replaces both.

mod common;

use common::{draft, memory, put, user_owner};
use kemlock_app::federation_view::{Resolution, SiblingSet};
use kemlock_app::ports::{ItemStore, StoreError};
use kemlock_app::spaces::{EarlierPromotion, SpaceChainRepo};
use kemlock_domain::{ChangeId, Hlc, ItemId, Owner, Revision, ServerId, SpaceId, VersionVector};
use kemlock_federation::change::ChangeRecord;
use kemlock_federation::extra::{FedAdminRepo, OfferWrite};
use kemlock_federation::home::{HomeRecord, PromotionRecord, VaultFederation};
use kemlock_federation::ports::{
    ApplyOutcome, HomeStatus, LogSwitches, Peer, PeerRepo, PeerState, ReplicaStore,
    StoredHomeRecord, VaultRepo,
};
use kemlock_federation::relay::{LearnedKey, OriginKeys};
use kemlock_federation::signed::Signed;
use kemlock_federation::wire::ChangeKey;
use kemlock_store_sql::SqlStore;
use time::Duration;
use uuid::Uuid;

fn peer(n: u8) -> Peer {
    Peer {
        id: ServerId(uuid::Uuid::from_bytes([n; 16])),
        operator: format!("Operator {n}"),
        identity_key: vec![n; 1984],
        addresses: vec![format!("https://s{n}.example.org")],
        suites: vec!["kfed1-mlkem1024x25519-aes256gcm".to_owned()],
        state: PeerState::Paired,
        paired_at: 1_800_000_000,
        last_seen: None,
    }
}

#[tokio::test]
async fn peers_round_trip_and_their_state_and_switches_change() {
    let store = memory().await;
    let p = peer(1);
    store.insert_peer(&p).await.expect("insert");
    assert!(matches!(
        store.insert_peer(&p).await,
        Err(StoreError::Duplicate)
    ));
    assert_eq!(store.get_peer(p.id).await.expect("get"), Some(p.clone()));
    assert_eq!(store.get_peer(ServerId::random()).await.expect("get"), None);

    store.insert_peer(&peer(2)).await.expect("insert");
    assert_eq!(store.list_peers().await.expect("list").len(), 2);

    store
        .set_peer_state(p.id, PeerState::Revoked)
        .await
        .expect("state");
    store.touch_peer(p.id, 1_800_000_500).await.expect("touch");
    let got = store.get_peer(p.id).await.expect("get").expect("there");
    assert_eq!(got.state, PeerState::Revoked);
    assert_eq!(got.last_seen, Some(1_800_000_500));
    assert!(matches!(
        store
            .set_peer_state(ServerId::random(), PeerState::Paired)
            .await,
        Err(StoreError::NotFound)
    ));

    assert_eq!(
        store.log_switches(p.id).await.expect("switches"),
        LogSwitches::default()
    );
    let on = LogSwitches {
        send: true,
        pull: false,
    };
    store.set_log_switches(p.id, on).await.expect("set");
    assert_eq!(store.log_switches(p.id).await.expect("switches"), on);
    let both = LogSwitches {
        send: true,
        pull: true,
    };
    store.set_log_switches(p.id, both).await.expect("set again");
    assert_eq!(store.log_switches(p.id).await.expect("switches"), both);

    assert!(store.remove_peer(p.id).await.expect("remove"));
    assert!(!store.remove_peer(p.id).await.expect("remove again"));
    assert_eq!(store.get_peer(p.id).await.expect("get"), None);
}

#[tokio::test]
async fn vault_settings_cursors_and_home_records_round_trip() {
    let store = memory().await;
    let vault = user_owner();
    assert_eq!(store.get_vault(vault).await.expect("get"), None);
    let mut settings = VaultFederation::federated(
        vault,
        ServerId::random(),
        vec![ServerId::random(), ServerId::random()],
    );
    store.put_vault(&settings).await.expect("put");
    assert_eq!(
        store.get_vault(vault).await.expect("get"),
        Some(settings.clone())
    );
    // A promotion replaces the row.
    settings.epoch = 2;
    settings.promotion = Some(vec![9, 9]);
    settings.home_history = vec![(1, ServerId::random())];
    settings.replicas.reverse();
    store.put_vault(&settings).await.expect("put again");
    assert_eq!(
        store.get_vault(vault).await.expect("get"),
        Some(settings.clone())
    );
    assert_eq!(
        store.list_vaults().await.expect("list"),
        vec![settings.clone()]
    );

    let peer_id = ServerId::random();
    assert!(
        store
            .peer_cursor(peer_id, vault)
            .await
            .expect("cursor")
            .is_empty()
    );
    let mut cursor = VersionVector::new();
    cursor.observe(&ChangeId {
        origin: ServerId::random(),
        seq: 12,
        hlc: Hlc(1),
    });
    store
        .set_peer_cursor(peer_id, vault, &cursor)
        .await
        .expect("set");
    assert_eq!(
        store.peer_cursor(peer_id, vault).await.expect("cursor"),
        cursor
    );
    cursor.observe(&ChangeId {
        origin: ServerId::random(),
        seq: 3,
        hlc: Hlc(1),
    });
    store
        .set_peer_cursor(peer_id, vault, &cursor)
        .await
        .expect("set again");
    assert_eq!(
        store.peer_cursor(peer_id, vault).await.expect("cursor"),
        cursor
    );

    let record = |index: u64, epoch: u64, status: HomeStatus| StoredHomeRecord {
        signed: vec![index as u8; 20],
        record: HomeRecord {
            vault,
            index,
            epoch,
            kind: "member-added".to_owned(),
            payload: vec![1, 2, 3],
            signer: settings.home,
        },
        status,
    };
    assert!(
        store
            .put_home_record(&record(1, 1, HomeStatus::Applied))
            .await
            .expect("put")
    );
    assert!(
        !store
            .put_home_record(&record(1, 1, HomeStatus::Applied))
            .await
            .expect("again")
    );
    // Two passes writing one index at once: one writes it, the others are told it is held.
    let same = record(4, 1, HomeStatus::Quarantined);
    let (first, second, third) = tokio::join!(
        store.put_home_record(&same),
        store.put_home_record(&same),
        store.put_home_record(&same),
    );
    let written = [first, second, third].map(|r| r.expect("not an error"));
    assert_eq!(written.iter().filter(|w| **w).count(), 1, "{written:?}");
    store
        .delete_home_records(vault, &[4])
        .await
        .expect("tidied");

    assert!(
        store
            .put_home_record(&record(2, 1, HomeStatus::Quarantined))
            .await
            .expect("put")
    );
    assert!(
        store
            .put_home_record(&record(3, 2, HomeStatus::Applied))
            .await
            .expect("put")
    );
    let after_one = store.home_records(vault, 1, 10).await.expect("records");
    assert_eq!(
        after_one.iter().map(|r| r.record.index).collect::<Vec<_>>(),
        vec![2, 3]
    );
    assert_eq!(
        store
            .home_records(vault, 0, 2)
            .await
            .expect("records")
            .len(),
        2
    );
    let held = store.quarantined(vault).await.expect("quarantined");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].record.index, 2);

    // A quarantined record of the current epoch doesn't move the cursor; an older one does.
    let late = kemlock_federation::home::home_index(2, 1);
    assert!(
        store
            .put_home_record(&record(late, 2, HomeStatus::Quarantined))
            .await
            .expect("put")
    );
    let last = store.last_home_index_of(vault, settings.home, 2).await;
    assert_eq!(last.expect("index"), 3);
    let last = store.last_home_index_of(vault, settings.home, 3).await;
    assert_eq!(last.expect("index"), late);
}

/// What replication would send for the head and siblings of `owner`'s items on `from`.
async fn records_of(from: &SqlStore, owner: Owner) -> Vec<(ChangeRecord, Vec<u8>)> {
    let page = ReplicaStore::export_since(from, owner, &VersionVector::new(), 100)
        .await
        .expect("export");
    page.entries
        .into_iter()
        .map(|e| {
            (
                ChangeRecord::from_item(&e.item, e.lineage),
                e.signature.unwrap_or_else(|| b"signature".to_vec()),
            )
        })
        .collect()
}

async fn apply_all(to: &SqlStore, records: &[(ChangeRecord, Vec<u8>)]) -> Vec<ApplyOutcome> {
    let mut outcomes = Vec::new();
    for (record, signature) in records {
        outcomes.push(
            ReplicaStore::apply(to, record, signature)
                .await
                .expect("apply"),
        );
    }
    outcomes
}

#[tokio::test]
async fn a_version_of_a_space_keeps_the_collection_its_record_names_and_exports_it_again() {
    let a = memory().await;
    let b = memory().await;
    let space = Owner::Space(kemlock_domain::SpaceId::random());
    let id = ItemId::random();
    let collection = kemlock_domain::spaces::CollectionId(Uuid::new_v4());
    let moved_to = kemlock_domain::spaces::CollectionId(Uuid::new_v4());
    put(&a, draft(id, space, None, 1)).await;
    let (record, signature) = records_of(&a, space).await.remove(0);
    // The item is in the collection its newest version names, here and when it is sent on.
    let first = record.in_collection(Some(collection));
    assert_eq!(
        ReplicaStore::apply(&b, &first, &signature).await,
        Ok(ApplyOutcome::Applied)
    );
    let page = ReplicaStore::export_since(&b, space, &VersionVector::new(), 10)
        .await
        .expect("export");
    assert_eq!(page.entries[0].collection, Some(collection));

    // A newer version that names another collection moves it.
    put(&a, draft(id, space, Some(1), 2)).await;
    let newest = records_of(&a, space)
        .await
        .into_iter()
        .find(|(r, _)| r.revision == Revision(2))
        .expect("revision 2");
    let second = newest.0.in_collection(Some(moved_to));
    assert_eq!(
        ReplicaStore::apply(&b, &second, &newest.1).await,
        Ok(ApplyOutcome::Applied)
    );
    let page = ReplicaStore::export_since(&b, space, &VersionVector::new(), 10)
        .await
        .expect("export");
    assert!(page.entries.iter().all(|e| e.collection == Some(moved_to)));
    // A vault's item has none.
    let vault = user_owner();
    put(&a, draft(ItemId::random(), vault, None, 1)).await;
    let page = ReplicaStore::export_since(&a, vault, &VersionVector::new(), 10)
        .await
        .expect("export");
    assert!(page.entries.iter().all(|e| e.collection.is_none()));
}

#[tokio::test]
async fn replicated_versions_apply_once_conflict_into_siblings_and_resolve() {
    let a = memory().await;
    let b = memory().await;
    let owner = user_owner();
    let id = ItemId::random();

    // A writes revision 1; B applies it, and a second application is a duplicate.
    put(&a, draft(id, owner, None, 1)).await;
    let first = records_of(&a, owner).await;
    assert_eq!(apply_all(&b, &first).await, vec![ApplyOutcome::Applied]);
    assert_eq!(apply_all(&b, &first).await, vec![ApplyOutcome::Duplicate]);
    let at_b = kemlock_app::ports::ItemStore::get(&b, id)
        .await
        .expect("get")
        .expect("item");
    assert_eq!(at_b.change, first[0].0.change);

    // Both servers accept an edit while apart; B's is later.
    let mut edit_a = draft(id, owner, Some(1), 2);
    edit_a.ciphertext = Some(vec![0xA; 40]);
    put(&a, edit_a).await;
    let mut edit_b = draft(id, owner, Some(1), 2);
    edit_b.ciphertext = Some(vec![0xB; 40]);
    edit_b.updated_at += Duration::seconds(5);
    put(&b, edit_b).await;

    let from_a = records_of(&a, owner).await;
    let from_b = records_of(&b, owner).await;
    // At B the later version is already the head, so A's edit becomes its sibling; at A the
    // later version arrives and takes over as head, and A's own edit is demoted.
    assert_eq!(apply_all(&b, &from_a).await, vec![ApplyOutcome::Sibling]);
    assert_eq!(apply_all(&a, &from_b).await, vec![ApplyOutcome::Applied]);

    // Both agree on the head and on the one sibling.
    let head_a = kemlock_app::ports::ItemStore::get(&a, id)
        .await
        .expect("get")
        .expect("head");
    let head_b = kemlock_app::ports::ItemStore::get(&b, id)
        .await
        .expect("get")
        .expect("head");
    assert_eq!(head_a.change, head_b.change);
    assert_eq!(head_a.ciphertext, Some(vec![0xB; 40]));
    let sibs_a = ReplicaStore::siblings(&a, owner, id)
        .await
        .expect("siblings");
    let sibs_b = ReplicaStore::siblings(&b, owner, id)
        .await
        .expect("siblings");
    assert_eq!((sibs_a.len(), sibs_b.len()), (1, 1));
    assert_eq!(sibs_a[0].change, sibs_b[0].change);
    assert_eq!(sibs_a[0].ciphertext, Some(vec![0xA; 40]));

    // Both stores report every version they hold, and the summaries agree.
    assert_eq!(
        ReplicaStore::leaves(&a, owner).await.expect("leaves"),
        ReplicaStore::leaves(&b, owner).await.expect("leaves")
    );
    assert_eq!(
        ReplicaStore::latest(&a, owner).await.expect("latest"),
        ReplicaStore::latest(&b, owner).await.expect("latest")
    );
    // The page a device would sync (heads only) is unchanged by siblings; replication's page
    // also lists the sibling.
    let page = ReplicaStore::export_since(&a, owner, &VersionVector::new(), 100)
        .await
        .expect("export");
    assert_eq!(page.entries.len(), 2);
    let small = ReplicaStore::export_since(&a, owner, &VersionVector::new(), 1)
        .await
        .expect("export");
    assert!(small.more);
    assert_eq!(small.entries.len(), 1);

    // A merge written on B replaces both; B marks the siblings replaced and A applies it.
    let mut merged = draft(id, owner, Some(2), 3);
    merged.ciphertext = Some(vec![0xC; 40]);
    merged.updated_at += Duration::seconds(10);
    put(&b, merged).await;
    assert_eq!(
        ReplicaStore::resolve_siblings(
            &b,
            owner,
            id,
            &Resolution {
                actor: kemlock_domain::UserId::random(),
                merged: None,
            },
        )
        .await
        .expect("resolve"),
        1
    );
    assert!(
        ReplicaStore::siblings(&b, owner, id)
            .await
            .expect("siblings")
            .is_empty()
    );
    let from_b = records_of(&b, owner).await;
    let merged_record = from_b
        .iter()
        .find(|(r, _)| r.revision == Revision(3))
        .expect("the merged version is exported");
    assert!(
        merged_record.0.lineage.len() >= 3,
        "{:?}",
        merged_record.0.lineage
    );
    assert_eq!(
        apply_all(&a, std::slice::from_ref(merged_record)).await,
        vec![ApplyOutcome::Applied]
    );
    assert!(
        ReplicaStore::siblings(&a, owner, id)
            .await
            .expect("siblings")
            .is_empty()
    );
    let head = kemlock_app::ports::ItemStore::get(&a, id)
        .await
        .expect("get")
        .expect("head");
    assert_eq!(head.revision, Revision(3));

    // A version that was replaced never comes back, even from a server that still sends it.
    assert_eq!(apply_all(&a, &from_a).await, vec![ApplyOutcome::Duplicate]);
    assert!(
        ReplicaStore::siblings(&a, owner, id)
            .await
            .expect("siblings")
            .is_empty()
    );
}

#[tokio::test]
async fn a_signature_is_kept_once_and_an_item_id_of_another_owner_is_refused() {
    let a = memory().await;
    let b = memory().await;
    let owner = user_owner();
    let id = ItemId::random();
    let item = put(&a, draft(id, owner, None, 1)).await;
    let key = ChangeKey::of(&item.change);
    ReplicaStore::store_signature(&a, key, &[], b"first")
        .await
        .expect("store");
    ReplicaStore::store_signature(&a, key, &[], b"second")
        .await
        .expect("store");
    let page = ReplicaStore::export_since(&a, owner, &VersionVector::new(), 10)
        .await
        .expect("export");
    assert_eq!(page.entries[0].signature.as_deref(), Some(&b"first"[..]));

    // B already holds that id under another owner: the record is refused as taken.
    put(&b, draft(id, user_owner(), None, 1)).await;
    let records = records_of(&a, owner).await;
    let outcome = ReplicaStore::apply(&b, &records[0].0, &records[0].1).await;
    assert!(matches!(outcome, Err(StoreError::Duplicate)));
}

/// A peer's record with an HLC time at the top of the range used to raise `last_hlc` to it, and
/// the next local write then took a time the column can't hold: every write failed, across
/// restarts. The clock stops at the limit now, and the start-up repair sets it back.
#[tokio::test]
async fn a_record_with_a_huge_hlc_time_neither_stops_local_writes_nor_survives_a_restart() {
    let (store, dir) = common::file().await;
    let source = memory().await;
    let owner = user_owner();
    put(&source, draft(ItemId::random(), owner, None, 1)).await;
    let (mut record, signature) = records_of(&source, owner).await.remove(0);
    record.change.hlc = Hlc(u64::MAX >> 1);
    assert_eq!(
        ReplicaStore::apply(&store, &record, &signature)
            .await
            .expect("apply"),
        ApplyOutcome::Applied
    );

    // The clock is at the limit: a local write still goes through, at the limit.
    let written = put(&store, draft(ItemId::random(), user_owner(), None, 1)).await;
    assert_eq!(written.change.hlc, Hlc::MAX);

    // After a restart the clock is back at the wall clock.
    let url = common::file_url(&dir.path().join("kemlock.db"));
    drop(store);
    let store = SqlStore::connect(&url).await.expect("reconnect");
    let written = put(&store, draft(ItemId::random(), user_owner(), None, 1)).await;
    let now_ms = u64::try_from(time::OffsetDateTime::now_utc().unix_timestamp() * 1000)
        .expect("a time after 1970");
    assert!(
        written.change.hlc.millis() <= now_ms + 60_000,
        "the repaired clock is near the wall clock, not at {}",
        written.change.hlc.millis()
    );
    assert!(written.change.hlc.millis() >= now_ms - 60_000);
}

#[tokio::test]
async fn a_promotion_is_held_unless_the_saved_setting_says_auto() {
    use kemlock_federation::extra::{FedAdminRepo, PromotionMode};
    let store = memory().await;
    assert_eq!(store.promotion_mode().await, Ok(PromotionMode::Hold));
    store
        .put_setting("setting.federation_promotion", "auto")
        .await
        .expect("saved");
    assert_eq!(store.promotion_mode().await, Ok(PromotionMode::Auto));
    // Anything else, a misspelling included, holds.
    store
        .put_setting("setting.federation_promotion", "atuo")
        .await
        .expect("saved");
    assert_eq!(store.promotion_mode().await, Ok(PromotionMode::Hold));
}

#[tokio::test]
async fn past_keys_and_pending_addresses_are_kept_per_peer_and_go_with_the_peer() {
    use kemlock_federation::keyrecs::{KeyStore, PendingAddresses};
    let store = memory().await;
    let p = peer(1);
    store.insert_peer(&p).await.expect("insert");
    assert!(store.past_keys(p.id).await.expect("keys").is_empty());

    store
        .push_past_key(p.id, &[1; 1984], 100)
        .await
        .expect("push");
    store
        .push_past_key(p.id, &[2; 1984], 200)
        .await
        .expect("push");
    let kept = store.past_keys(p.id).await.expect("keys");
    assert_eq!(
        kept.iter()
            .map(|k| (k.key[0], k.replaced_at))
            .collect::<Vec<_>>(),
        vec![(1, 100), (2, 200)],
        "oldest first"
    );

    let pending = PendingAddresses {
        peer: p.id,
        operator: "Operator 1".to_owned(),
        addresses: vec!["https://moved.example.org".to_owned()],
        suites: vec!["kfed1-mlkem1024x25519-aes256gcm".to_owned()],
        received_at: 300,
    };
    store.put_pending_addresses(&pending).await.expect("put");
    assert_eq!(
        store.pending_addresses(p.id).await,
        Ok(Some(pending.clone()))
    );
    assert_eq!(
        store.list_pending_addresses().await,
        Ok(vec![pending.clone()])
    );
    // A second change replaces the first.
    let newer = PendingAddresses {
        received_at: 400,
        ..pending
    };
    store.put_pending_addresses(&newer).await.expect("replace");
    assert_eq!(store.list_pending_addresses().await, Ok(vec![newer]));
    store.clear_pending_addresses(p.id).await.expect("clear");
    assert_eq!(store.pending_addresses(p.id).await, Ok(None));

    // Unpairing forgets the history, so a later pairing starts clean.
    store
        .put_pending_addresses(&PendingAddresses {
            peer: p.id,
            operator: String::new(),
            addresses: Vec::new(),
            suites: Vec::new(),
            received_at: 500,
        })
        .await
        .expect("put");
    assert!(store.remove_peer(p.id).await.expect("remove"));
    assert!(store.past_keys(p.id).await.expect("keys").is_empty());
    assert_eq!(store.list_pending_addresses().await, Ok(Vec::new()));
}

#[tokio::test]
async fn the_addresses_the_admin_chose_are_kept_per_peer_and_go_with_the_peer() {
    use kemlock_federation::extra::FedAdminRepo;
    let store = memory().await;
    let p = peer(1);
    store.insert_peer(&p).await.expect("insert");
    assert!(
        store
            .trusted_addresses(p.id)
            .await
            .expect("read")
            .is_empty()
    );
    let lan = "http://192.168.1.5:8080".to_owned();
    let public = "https://s1.example.org".to_owned();
    store
        .trust_addresses(p.id, &[lan.clone(), public.clone()])
        .await
        .expect("trust");
    // Again, and with a blank: no duplicates, nothing empty.
    store
        .trust_addresses(p.id, &[lan.clone(), String::new()])
        .await
        .expect("trust again");
    assert_eq!(
        store.trusted_addresses(p.id).await,
        Ok(vec![lan.clone(), public.clone()]),
        "sorted, once each"
    );
    assert!(
        store
            .trusted_addresses(ServerId::random())
            .await
            .expect("read")
            .is_empty()
    );
    assert!(store.remove_peer(p.id).await.expect("remove"));
    assert!(
        store
            .trusted_addresses(p.id)
            .await
            .expect("read")
            .is_empty()
    );
}

fn signature_of(writer: kemlock_domain::UserId, fill: u8) -> kemlock_domain::WriteSignature {
    kemlock_domain::WriteSignature {
        writer,
        key_version: 1,
        signature: vec![fill; kemlock_domain::WriteSignature::SIGNATURE_LEN],
    }
}

#[tokio::test]
async fn a_writer_signature_travels_with_a_version_and_the_flag_is_set_only_by_the_owner() {
    use kemlock_app::ports::ItemStore;
    let a = memory().await;
    let b = memory().await;
    let writer = kemlock_domain::UserId::random();
    let owner = Owner::User(writer);
    let id = ItemId::random();
    let mut signed = draft(id, owner, None, 1);
    signed.signature = Some(signature_of(writer, 7));
    put(&a, signed).await;
    // A signature does not set the flag, here or at the peer.
    assert!(
        !ItemStore::signed_writes_required(&a, owner)
            .await
            .expect("flag")
    );
    assert!(
        !ReplicaStore::owner_signed_only(&b, owner)
            .await
            .expect("flag")
    );

    // The signature is in the record, and applying it keeps it and sets the flag at B.
    let records = records_of(&a, owner).await;
    assert_eq!(records[0].0.write, Some(signature_of(writer, 7)));
    assert_eq!(apply_all(&b, &records).await, vec![ApplyOutcome::Applied]);
    let held = ItemStore::get(&b, id).await.expect("get").expect("item");
    assert_eq!(held.signature, Some(signature_of(writer, 7)));
    assert!(
        !ReplicaStore::owner_signed_only(&b, owner)
            .await
            .expect("flag")
    );
    // The flag is the owner's to set, and a peer takes it from the home.
    ReplicaStore::set_owner_signed_only(&b, owner, true)
        .await
        .expect("set");
    assert!(
        ReplicaStore::owner_signed_only(&b, owner)
            .await
            .expect("flag")
    );
    ReplicaStore::set_owner_signed_only(&b, owner, false)
        .await
        .expect("cleared");
    assert!(
        !ReplicaStore::owner_signed_only(&b, owner)
            .await
            .expect("flag")
    );

    // A sibling keeps its signature too.
    let mut edit_a = draft(id, owner, Some(1), 2);
    edit_a.signature = Some(signature_of(writer, 8));
    put(&a, edit_a).await;
    let mut edit_b = draft(id, owner, Some(1), 2);
    edit_b.signature = Some(signature_of(writer, 9));
    edit_b.updated_at += Duration::seconds(5);
    put(&b, edit_b).await;
    let from_a = records_of(&a, owner).await;
    assert!(
        apply_all(&b, &from_a)
            .await
            .contains(&ApplyOutcome::Sibling)
    );
    let siblings = ReplicaStore::siblings(&b, owner, id)
        .await
        .expect("siblings");
    assert_eq!(siblings.len(), 1);
    assert_eq!(siblings[0].signature, Some(signature_of(writer, 8)));
}

#[tokio::test]
async fn a_record_that_names_the_head_at_a_lower_revision_is_refused_and_leaves_no_trace() {
    use kemlock_app::ports::ItemStore;
    let a = memory().await;
    let owner = user_owner();
    let id = ItemId::random();
    put(&a, draft(id, owner, None, 1)).await;
    put(&a, draft(id, owner, Some(1), 2)).await;
    let head = put(&a, draft(id, owner, Some(2), 3)).await;

    let mut replay = ChangeRecord::from_item(&head, vec![ChangeKey::of(&head.change)]);
    replay.change = ChangeId {
        origin: ServerId::random(),
        seq: 1,
        hlc: Hlc(head.change.hlc.0 + 1_000_000),
    };
    replay.revision = Revision(2);
    assert_eq!(
        ReplicaStore::apply(&a, &replay, b"signature")
            .await
            .expect("apply"),
        ApplyOutcome::Refused
    );
    let held = ItemStore::get(&a, id).await.expect("get").expect("item");
    assert_eq!(held.change, head.change);
    assert_eq!(held.revision, Revision(3));
}

#[tokio::test]
async fn a_record_that_changes_an_items_kind_is_refused() {
    use kemlock_app::ports::ItemStore;
    let a = memory().await;
    let owner = user_owner();
    let id = ItemId::random();
    put(&a, draft(id, owner, None, 1)).await;
    let head = put(&a, draft(id, owner, Some(1), 2)).await;

    // A later change that names the head and gives the item another kind is refused and leaves
    // the item as it was.
    let mut other_kind = ChangeRecord::from_item(&head, vec![ChangeKey::of(&head.change)]);
    other_kind.change = ChangeId {
        origin: ServerId::random(),
        seq: 1,
        hlc: Hlc(head.change.hlc.0 + 1_000_000),
    };
    other_kind.revision = Revision(3);
    other_kind.kind = kemlock_domain::ItemKind::try_from("note".to_owned()).expect("a kind");
    assert_eq!(
        ReplicaStore::apply(&a, &other_kind, b"signature")
            .await
            .expect("apply"),
        ApplyOutcome::Refused
    );
    let held = ItemStore::get(&a, id).await.expect("get").expect("item");
    assert_eq!(held.change, head.change);
    assert_eq!(held.kind, head.kind);
    assert_eq!(held.format, kemlock_domain::ItemFormat::Kem1);
}

#[tokio::test]
async fn a_vault_pinned_to_revision_ranking_stays_pinned() {
    let store = memory().await;
    let vault = user_owner();
    assert_eq!(store.revision_ranked(vault).await, Ok(false));
    store.pin_revision_ranking(vault).await.expect("pinned");
    // A second pin is not an error.
    store
        .pin_revision_ranking(vault)
        .await
        .expect("pinned again");
    assert_eq!(store.revision_ranked(vault).await, Ok(true));
    let other = Owner::User(kemlock_domain::UserId::random());
    assert_eq!(store.revision_ranked(other).await, Ok(false));
}

#[tokio::test]
async fn held_rotations_are_kept_once_for_each_key_up_to_a_few_and_go_with_the_peer() {
    use kemlock_federation::keyrecs::{HeldRotation, KeyStore, MAX_HELD_ROTATIONS};
    let store = memory().await;
    let p = peer(1);
    store.insert_peer(&p).await.expect("insert");
    let held = |n: usize| HeldRotation {
        server: p.id,
        fingerprint: format!("{n:064x}"),
        issued_at: 100,
        received_at: 200 + n as u64,
        envelope: vec![n as u8; 40],
    };
    assert_eq!(store.held_rotations().await, Ok(Vec::new()));

    assert_eq!(store.put_held_rotation(&held(0)).await, Ok(true));
    // The same key again is the same rotation.
    assert_eq!(store.put_held_rotation(&held(0)).await, Ok(true));
    assert_eq!(store.held_rotations().await, Ok(vec![held(0)]));
    for n in 1..MAX_HELD_ROTATIONS {
        assert_eq!(store.put_held_rotation(&held(n)).await, Ok(true));
    }
    // One more than the limit is refused, and the ones held stay.
    assert_eq!(
        store.put_held_rotation(&held(MAX_HELD_ROTATIONS)).await,
        Ok(false)
    );
    assert_eq!(
        store.held_rotations().await.expect("list").len(),
        MAX_HELD_ROTATIONS
    );

    store.drop_held_rotations(p.id).await.expect("dropped");
    assert_eq!(store.held_rotations().await, Ok(Vec::new()));
    // Removing the peer takes what was held for it.
    store.put_held_rotation(&held(1)).await.expect("held");
    assert!(store.remove_peer(p.id).await.expect("removed"));
    assert_eq!(store.held_rotations().await, Ok(Vec::new()));
}

#[tokio::test]
async fn a_learned_key_is_kept_for_each_vault_and_replaced_only_in_its_own() {
    let store = memory().await;
    let (v1, v2) = (user_owner(), user_owner());
    let server = ServerId::random();
    let learned = |vault: Owner, key: u8, via: u8| LearnedKey {
        vault,
        server,
        key: vec![key; 1984],
        via: ServerId(uuid::Uuid::from_bytes([via; 16])),
        learned_at: 1_800_000_000,
    };
    store
        .put_learned_key(&learned(v1, 1, 7))
        .await
        .expect("kept");
    store
        .put_learned_key(&learned(v2, 2, 8))
        .await
        .expect("kept");
    let held = store.learned_keys().await.expect("keys");
    assert_eq!(held.len(), 2, "one for each vault");
    assert_eq!(held.iter().find(|l| l.vault == v1).expect("v1").key[0], 1);
    assert_eq!(held.iter().find(|l| l.vault == v2).expect("v2").key[0], 2);

    store
        .put_learned_key(&learned(v1, 3, 7))
        .await
        .expect("replaced");
    let held = store.learned_keys().await.expect("keys");
    assert_eq!(held.len(), 2);
    assert_eq!(held.iter().find(|l| l.vault == v1).expect("v1").key[0], 3);
    assert_eq!(held.iter().find(|l| l.vault == v2).expect("v2").key[0], 2);

    // Removing a key takes the copies of that key and no other key of the server.
    store
        .remove_learned_key(server, &vec![3; 1984])
        .await
        .expect("removed");
    let held = store.learned_keys().await.expect("keys");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].vault, v2);
    store
        .remove_learned_key(server, &vec![2; 1984])
        .await
        .expect("removed");
    assert!(store.learned_keys().await.expect("keys").is_empty());
}

#[tokio::test]
async fn pairing_again_writes_over_a_revoked_peer_and_forgets_its_old_key() {
    use kemlock_federation::extra::FedAdminRepo;
    use kemlock_federation::keyrecs::{KeyStore, PendingAddresses};
    let store = memory().await;
    let old = peer(1);
    store.insert_peer(&old).await.expect("insert");
    store
        .set_peer_state(old.id, PeerState::Revoked)
        .await
        .expect("revoked");
    store
        .trust_addresses(old.id, &["http://192.168.1.5".to_owned()])
        .await
        .expect("trusted");
    store
        .put_pending_addresses(&PendingAddresses {
            peer: old.id,
            operator: old.operator.clone(),
            addresses: vec!["https://moved.example.org".to_owned()],
            suites: old.suites.clone(),
            received_at: 5,
        })
        .await
        .expect("waiting");

    let mut again = peer(2);
    again.id = old.id;
    store
        .pin_pairing(&again, Some("http://192.168.1.5"), None)
        .await
        .expect("paired again");

    assert_eq!(
        store.get_peer(old.id).await.expect("get"),
        Some(again.clone())
    );
    assert_eq!(store.pending_addresses(old.id).await.expect("read"), None);
    assert_eq!(
        store.trusted_addresses(old.id).await.expect("trusted"),
        vec!["http://192.168.1.5".to_owned()]
    );
}

#[tokio::test]
async fn an_approval_is_written_only_while_what_was_read_still_waits() {
    use kemlock_federation::extra::{FedAdminRepo, StoredOffer};
    use kemlock_federation::keyrecs::{KeyStore, PendingAddresses};
    use kemlock_federation::message::OfferState;
    let store = memory().await;
    let p = peer(1);
    store.insert_peer(&p).await.expect("insert");

    let waiting = PendingAddresses {
        peer: p.id,
        operator: p.operator.clone(),
        addresses: vec!["https://moved.example.org".to_owned()],
        suites: p.suites.clone(),
        received_at: 5,
    };
    store
        .put_pending_addresses(&waiting)
        .await
        .expect("waiting");
    let mut other = waiting.clone();
    other.addresses = vec!["https://other.example.org".to_owned()];
    assert!(
        !store
            .approve_pending_addresses(&other)
            .await
            .expect("answered")
    );
    assert!(
        store
            .approve_pending_addresses(&waiting)
            .await
            .expect("approved")
    );
    let moved = store.get_peer(p.id).await.expect("get").expect("peer");
    assert_eq!(moved.addresses, waiting.addresses);
    assert_eq!(
        store.trusted_addresses(p.id).await.expect("trusted"),
        waiting.addresses
    );
    assert_eq!(store.pending_addresses(p.id).await.expect("read"), None);

    let vault = user_owner();
    let offer = StoredOffer {
        vault,
        home: p.id,
        epoch: 1,
        replicas: vec![ServerId::random()],
        state: OfferState::Pending,
        received_at: 5,
    };
    store.put_offer(&offer).await.expect("offered");
    let accepted = StoredOffer {
        state: OfferState::Accepted,
        ..offer.clone()
    };
    let settings = VaultFederation::federated(vault, p.id, offer.replicas.clone());
    let stale = StoredOffer {
        epoch: 2,
        ..offer.clone()
    };
    assert_eq!(
        store
            .accept_stored_offer(&stale, &accepted, &settings)
            .await,
        Ok(OfferWrite::Changed)
    );
    assert_eq!(store.get_vault(vault).await.expect("read"), None);
    assert_eq!(
        store
            .accept_stored_offer(&offer, &accepted, &settings)
            .await,
        Ok(OfferWrite::Written)
    );
    assert_eq!(store.get_vault(vault).await.expect("read"), Some(settings));
    assert_eq!(store.offer(vault).await.expect("read"), Some(accepted));
}

#[tokio::test]
async fn the_promotions_before_the_current_one_are_kept_in_order() {
    let store = memory().await;
    let vault = user_owner();
    let mut settings = VaultFederation::federated(vault, peer(1).id, vec![peer(2).id]);
    store.put_vault(&settings).await.expect("put");
    for promotion in [1u8, 2, 2, 3] {
        settings.promotion = Some(vec![promotion; 3]);
        store.put_vault(&settings).await.expect("put");
    }
    assert_eq!(
        store.earlier_promotions(vault).await.expect("read"),
        vec![vec![1; 3], vec![2; 3]]
    );
}

#[tokio::test]
async fn an_export_stops_at_its_byte_limit_and_goes_on_from_there() {
    let store = memory().await;
    let owner = user_owner();
    for _ in 0..70 {
        put(&store, draft(ItemId::random(), owner, None, 1)).await;
    }
    // Lineage is fixed by the first export; the second reads it.
    for _ in 0..2 {
        let mut since = VersionVector::new();
        let mut seen = 0;
        loop {
            let page = ReplicaStore::export_since_within(&store, owner, &since, 500, 1)
                .await
                .expect("a page");
            assert!(page.entries.len() <= 32, "{}", page.entries.len());
            seen += page.entries.len();
            since = page.next;
            if !page.more {
                break;
            }
        }
        assert_eq!(seen, 70);
    }
}

#[tokio::test]
async fn the_rotations_before_the_newest_are_kept_to_pass_on() {
    use kemlock_federation::descriptor::VALIDITY_SECS;
    use kemlock_federation::keyrecs::{KeyStore, StoredKeyRecord};
    let store = memory().await;
    let server = ServerId::random();
    let record = |kind: &str, issued_at: u64| StoredKeyRecord {
        server,
        kind: kind.to_owned(),
        issued_at,
        envelope: issued_at.to_be_bytes().to_vec(),
    };
    let start = 1_800_000_000;
    for issued_at in [start, start + 10, start + 20] {
        assert_eq!(
            store.put_key_record(&record("rotation", issued_at)).await,
            Ok(true)
        );
    }
    assert_eq!(
        store.put_key_record(&record("rotation", start + 20)).await,
        Ok(false)
    );
    store
        .put_key_record(&record("revocation", start + 30))
        .await
        .expect("kept");
    let mut kept = store.key_records().await.expect("records");
    kept.sort_by_key(|r| r.issued_at);
    assert_eq!(
        kept,
        [
            record("rotation", start),
            record("rotation", start + 10),
            record("rotation", start + 20),
            record("revocation", start + 30),
        ]
    );

    // One so old that nothing would take it goes when a newer one comes.
    let late = start + 10 + VALIDITY_SECS;
    store
        .put_key_record(&record("rotation", late))
        .await
        .expect("kept");
    let mut kept = store.key_records().await.expect("records");
    kept.sort_by_key(|r| r.issued_at);
    assert_eq!(
        kept,
        [
            record("rotation", start + 10),
            record("rotation", start + 20),
            record("revocation", start + 30),
            record("rotation", late),
        ]
    );
}

#[tokio::test]
async fn waiting_versions_are_counted_by_what_the_vector_leaves_out() {
    let store = memory().await;
    let owner = user_owner();
    for _ in 0..3 {
        put(&store, draft(ItemId::random(), owner, None, 1)).await;
    }
    let none = VersionVector::new();
    let (count, oldest) = ReplicaStore::count_uncovered(&store, owner, &none, 100)
        .await
        .expect("counted");
    assert_eq!(count, 3);
    assert!(oldest.is_some());
    // Counted to one past the limit, which says there are more.
    let (count, _) = ReplicaStore::count_uncovered(&store, owner, &none, 1)
        .await
        .expect("counted");
    assert_eq!(count, 2);
    let latest = ReplicaStore::latest(&store, owner).await.expect("latest");
    assert_eq!(
        ReplicaStore::count_uncovered(&store, owner, &latest, 100).await,
        Ok((0, None))
    );
}

#[tokio::test]
async fn forgetting_a_peer_takes_it_out_of_our_vaults_and_leaves_no_offer_of_it() {
    use kemlock_app::ports::ServerInfo;
    use kemlock_federation::extra::{FedAdminRepo, StoredOffer};
    use kemlock_federation::message::OfferState;
    use kemlock_federation::ports::VaultRepo;
    let store = memory().await;
    let me = ServerInfo::server_id(&store);
    let (gone, stays) = (peer(1), peer(2));
    store.insert_peer(&gone).await.expect("insert");
    store.insert_peer(&stays).await.expect("insert");
    let (shared, only) = (user_owner(), user_owner());
    store
        .put_vault(&VaultFederation::federated(
            shared,
            me,
            vec![gone.id, stays.id],
        ))
        .await
        .expect("settings");
    store
        .put_vault(&VaultFederation::federated(only, me, vec![gone.id]))
        .await
        .expect("settings");
    // A vault homed here that does not list the peer, with the peer's own claim on it waiting.
    let claimed = user_owner();
    let claim = kemlock_federation::home::PromotionRecord {
        vault: claimed,
        epoch: 1,
        new_home: gone.id,
        previous_home: stays.id,
        issued_at: 5,
        replicas: vec![me],
    }
    .sign(
        &kemlock_federation::testing::identity(
            1,
            5,
            &kemlock_federation::suite::Suite::IMPLEMENTED,
        )
        .signing,
    );
    // Only the record's fields are read here, so which key signed it does not matter.
    let claim = claim.expect("signed").encode();
    store
        .put_vault(&VaultFederation {
            held_demotion: vec![claim],
            ..VaultFederation::federated(claimed, me, vec![stays.id])
        })
        .await
        .expect("settings");
    let theirs = user_owner();
    store
        .put_offer(&StoredOffer {
            vault: theirs,
            home: gone.id,
            epoch: 1,
            replicas: vec![me],
            state: OfferState::Pending,
            received_at: 5,
        })
        .await
        .expect("offered");

    assert!(store.remove_peer(gone.id).await.expect("remove"));
    let shared = store.get_vault(shared).await.expect("read").expect("kept");
    assert_eq!(shared.replicas, vec![stays.id]);
    let only = store.get_vault(only).await.expect("read").expect("kept");
    assert!(only.replicas.is_empty());
    assert_eq!(only.policy, kemlock_federation::home::Policy::Local);
    let claimed = store.get_vault(claimed).await.expect("read").expect("kept");
    assert!(claimed.held_demotion.is_empty());
    assert_eq!(claimed.replicas, vec![stays.id]);
    assert_eq!(store.offer(theirs).await.expect("read"), None);
}

#[tokio::test]
async fn settings_are_written_only_over_the_ones_that_were_read() {
    use kemlock_federation::ports::VaultRepo;
    let store = memory().await;
    let vault = user_owner();
    let (home, other) = (ServerId::random(), ServerId::random());
    let read = VaultFederation::federated(vault, home, vec![other]);
    assert_eq!(store.replace_vault(None, &read).await, Ok(true));
    assert_eq!(store.replace_vault(None, &read).await, Ok(false));

    // A promotion lands between a read and a write made from it.
    let mut promoted = read.clone();
    promoted.home = other;
    promoted.epoch = read.epoch + 1;
    promoted.replicas = vec![home];
    assert_eq!(store.replace_vault(Some(&read), &promoted).await, Ok(true));
    let mut late = read.clone();
    late.held_demotion = vec![vec![1, 2, 3]];
    assert_eq!(store.replace_vault(Some(&read), &late).await, Ok(false));
    assert_eq!(store.get_vault(vault).await, Ok(Some(promoted)));
}

/// What a space's chain that missed promotions is checked against: the current one, and each
/// earlier one with the epoch it made and its new home.
#[tokio::test]
async fn a_moved_spaces_gate_lists_the_promotions_it_kept() {
    let store = memory().await;
    let space = SpaceId::random();
    let vault = Owner::Space(space);
    let me = ReplicaStore::server_id(&store);
    let other = peer(1).id;
    let envelope = |epoch: u64, new_home: ServerId, previous_home: ServerId| {
        let record = PromotionRecord {
            vault,
            epoch,
            new_home,
            previous_home,
            issued_at: 1_800_000_000,
            replicas: vec![previous_home],
        };
        Signed {
            body: record.to_body(),
            // The gate reads records this server checked when it applied them.
            signature: vec![0; kemlock_crypto::sig1::SIGNATURE_LEN],
        }
        .encode()
    };
    let (there, back) = (envelope(2, other, me), envelope(3, me, other));
    let mut settings = VaultFederation::federated(vault, me, vec![other]);
    store.put_vault(&settings).await.expect("put");
    for (epoch, home, replica, promotion) in [(2, other, me, &there), (3, me, other, &back)] {
        settings.epoch = epoch;
        settings.home = home;
        settings.replicas = vec![replica];
        settings.promotion = Some(promotion.clone());
        store.put_vault(&settings).await.expect("put");
    }

    let gate = store
        .chain_home_gate(space)
        .await
        .expect("read")
        .expect("federated");
    assert!(gate.is_home);
    assert_eq!(gate.epoch, 3);
    assert_eq!(gate.promotion, Some(kemlock_crypto::hash::sha256(&back)));
    assert_eq!(
        gate.earlier,
        vec![EarlierPromotion {
            epoch: 2,
            home: *other.as_bytes(),
            promotion: kemlock_crypto::hash::sha256(&there),
        }]
    );
}

#[tokio::test]
async fn the_siblings_of_several_owners_come_as_one_set_for_each_item() {
    let here = memory().await;
    let (sam, ana, zed) = (user_owner(), user_owner(), user_owner());
    // Two writes of one item on two servers leave one version beside the head here.
    let mut beside = Vec::new();
    for (owner, fill) in [(sam, 1), (ana, 2), (zed, 3)] {
        let id = ItemId::random();
        let mut mine = draft(id, owner, None, 1);
        mine.ciphertext = Some(vec![fill; 40]);
        ItemStore::put(&here, mine).await.expect("written here");
        for other in [fill + 10, fill + 20] {
            let elsewhere = memory().await;
            let mut theirs = draft(id, owner, None, 1);
            theirs.ciphertext = Some(vec![other; 40]);
            ItemStore::put(&elsewhere, theirs)
                .await
                .expect("written there");
            let page = ReplicaStore::export_since(&elsewhere, owner, &VersionVector::new(), 10)
                .await
                .expect("export");
            let entry = &page.entries[0];
            let record = ChangeRecord::from_item(&entry.item, entry.lineage.clone());
            ReplicaStore::apply(&here, &record, b"signature")
                .await
                .expect("applied");
        }
        beside.push((owner, id));
    }

    let versions = FedAdminRepo::siblings_of_owners(&here, &[sam, ana])
        .await
        .expect("read");
    let sets = SiblingSet::group(versions);
    let mut found: Vec<(Owner, ItemId, usize)> = sets
        .iter()
        .map(|set| (set.siblings[0].owner, set.item, set.siblings.len()))
        .collect();
    found.sort_by_key(|(_, id, _)| *id);
    let mut wanted = vec![(sam, beside[0].1, 2), (ana, beside[1].1, 2)];
    wanted.sort_by_key(|(_, id, _)| *id);
    assert_eq!(found, wanted);
    for set in &sets {
        assert!(set.siblings.iter().all(|version| version.id == set.item));
    }
    assert!(
        FedAdminRepo::siblings_of_owners(&here, &[])
            .await
            .expect("read")
            .is_empty()
    );
}
