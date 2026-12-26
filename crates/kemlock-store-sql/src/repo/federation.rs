//! The federation ports (`PeerRepo`, `VaultRepo`, `ReplicaStore`) on `SqlStore`.
//!
//! Replication state lives beside the items: `peers`, `vault_federation`, `peer_cursors`,
//! `peer_log_switches`, `home_records`, and per version `change_meta` (lineage and the origin's
//! signature) and `item_siblings` (versions held beside an item's head). A write that touches
//! versions (`apply`, `export_*`, `resolve_siblings`, `store_signature`) is one transaction on the
//! writer that starts by locking the `server_meta` row, as item writes do, so replication and
//! device writes queue instead of interleaving. It decides with `kemlock_federation::conflict`,
//! the same code the in-memory store uses.

use super::federation_forget::{
    drop_pending_offers, former_peer_key, release_copies_of, release_members_of_the_gone,
};
use crate::convert::{corrupt, from_i64, to_i64};
use crate::error::{StoreResult, map_db};
use crate::store::SqlStore;
use crate::tables::federation::{
    change_meta, home_records, item_siblings, peer_cursors, peer_log_switches, peers,
    vault_federation,
};
use crate::tables::federation_insight::{peer_mismatches, peer_security};
use crate::tables::federation_keys::{
    peer_held_rotations, peer_key_history, peer_pending_addresses, peer_trusted_addresses,
};
use crate::tables::federation_logs::peer_events;
use crate::tables::federation_wiring::{
    federation_erasures, federation_withheld as withheld, peer_acknowledgements, peer_blob_cursors,
    replicated_accounts, vault_offers, vault_rank_pins,
};
use crate::tables::items::{self, owner_parts};
use crate::tables::space_tables::item_collections;
use crate::tables::{
    auth_requests, changes, devices, email_changes, refresh_tokens, server_meta, settings,
};
use kemlock_app::federation_view::Resolution;
use kemlock_app::ports::StoreError;
use kemlock_domain::{Item, ItemId, Owner, Revision, ServerId, UserId, VersionVector};
use kemlock_federation::FedError;
use kemlock_federation::change::{ChangeRecord, MAX_LINEAGE};
use kemlock_federation::conflict::{self, Rank, Version};
use kemlock_federation::hashtree::{Leaf, leaf_digest};
use kemlock_federation::home::{
    Policy, VaultFederation, home_index, keep_earlier, pack_held, peek_promotion, unpack_held,
};
use kemlock_federation::ports::{
    ApplyOutcome, ExportPage, Exported, LogSwitches, Peer, PeerRepo, PeerState, ReplicaStore,
    StoredHomeRecord, VaultRepo,
};
use kemlock_federation::wire::{ChangeKey, pack_keys, unpack_keys};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    AccessMode, ColumnTrait, Condition, DatabaseTransaction, DbBackend, EntityTrait,
    IsolationLevel, PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, TransactionTrait,
};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

fn fed(e: FedError) -> StoreError {
    StoreError::Backend(e.to_string())
}

fn key_of(origin: Uuid, seq: i64) -> Result<ChangeKey, StoreError> {
    Ok(ChangeKey {
        origin: ServerId(origin),
        seq: from_i64(seq, "sequence number")?,
    })
}

/// Commits when the work succeeded and rolls back when it didn't.
/// How many versions (or items) are read at once while an export is held to its bytes.
const EXPORT_STEP: u32 = 32;

fn size_of_entries(entries: &[Exported]) -> usize {
    entries
        .iter()
        .map(|e| e.item.ciphertext.as_ref().map_or(0, Vec::len))
        .sum()
}

/// Ends a transaction that only read: rolling back is the same as committing.
async fn end(txn: DatabaseTransaction) {
    if let Err(rollback) = txn.rollback().await {
        tracing::warn!(%rollback, "closing a federation read failed");
    }
}

async fn finish<T>(
    txn: DatabaseTransaction,
    result: Result<T, StoreError>,
) -> Result<T, StoreError> {
    match result {
        Ok(value) => {
            txn.commit().await.store()?;
            Ok(value)
        }
        Err(err) => {
            if let Err(rollback) = txn.rollback().await {
                tracing::warn!(%rollback, "rollback after a failed federation write failed");
            }
            Err(err)
        }
    }
}

/// Writes `peer` over whatever row its id has: what was known of an earlier pairing (past and
/// waiting keys, a mismatch, how far it was read, its log switches and acknowledgement) goes, so
/// the new pairing starts from nothing. The addresses the admin chose stay.
pub(super) async fn replace_peer_in(
    txn: &DatabaseTransaction,
    peer: &Peer,
) -> Result<(), StoreError> {
    let id = peer.id.0;
    peer_key_history::Entity::delete_many()
        .filter(peer_key_history::Column::Peer.eq(id))
        .exec(txn)
        .await
        .store()?;
    peer_pending_addresses::Entity::delete_many()
        .filter(peer_pending_addresses::Column::Peer.eq(id))
        .exec(txn)
        .await
        .store()?;
    peer_held_rotations::Entity::delete_many()
        .filter(peer_held_rotations::Column::Server.eq(id))
        .exec(txn)
        .await
        .store()?;
    peer_mismatches::Entity::delete_by_id(id)
        .exec(txn)
        .await
        .store()?;
    peer_security::Entity::delete_by_id(id)
        .exec(txn)
        .await
        .store()?;
    peer_cursors::Entity::delete_many()
        .filter(peer_cursors::Column::Peer.eq(id))
        .exec(txn)
        .await
        .store()?;
    peer_blob_cursors::Entity::delete_many()
        .filter(peer_blob_cursors::Column::Peer.eq(id))
        .exec(txn)
        .await
        .store()?;
    peer_log_switches::Entity::delete_by_id(id)
        .exec(txn)
        .await
        .store()?;
    peer_acknowledgements::Entity::delete_by_id(id)
        .exec(txn)
        .await
        .store()?;
    peers::Entity::delete_by_id(id).exec(txn).await.store()?;
    peers::Entity::insert(peers::active(peer)?)
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Takes the `server_meta` row's lock by rewriting a column with its own value, as item writes do.
impl SqlStore {
    /// A transaction that reads one state of the database and takes no write lock.
    async fn snapshot(&self) -> Result<DatabaseTransaction, StoreError> {
        let db = self.reader();
        // SQLite has no isolation levels to set: a read transaction in WAL mode is one snapshot.
        let (isolation, access) = if db.get_database_backend() == DbBackend::Sqlite {
            (None, None)
        } else {
            (
                Some(IsolationLevel::RepeatableRead),
                Some(AccessMode::ReadOnly),
            )
        };
        db.begin_with_config(isolation, access).await.store()
    }
}

pub(super) async fn lock_meta(txn: &DatabaseTransaction) -> Result<(), StoreError> {
    server_meta::Entity::update_many()
        .col_expr(
            server_meta::Column::LastHlc,
            Expr::col(server_meta::Column::LastHlc),
        )
        .filter(server_meta::Column::Id.eq(server_meta::ROW_ID))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// The home changed the servers of a vault: queues an erasure for each one it left out, which
/// the replication job passes on, and drops what was queued for those it names.
async fn queue_withdrawals(
    txn: &DatabaseTransaction,
    held: &VaultFederation,
    next: &VaultFederation,
) -> Result<(), StoreError> {
    let (owner_type, owner_id) = owner_parts(next.owner);
    if !next.replicas.is_empty() {
        federation_erasures::Entity::delete_many()
            .filter(federation_erasures::Column::OwnerType.eq(owner_type))
            .filter(federation_erasures::Column::OwnerId.eq(owner_id))
            .filter(federation_erasures::Column::Peer.is_in(next.replicas.iter().map(|p| p.0)))
            .exec(txn)
            .await
            .store()?;
    }
    let queued_at = OffsetDateTime::now_utc().unix_timestamp();
    for peer in held.replicas.iter().filter(|p| !next.replicas.contains(p)) {
        let queued = federation_erasures::Entity::insert(federation_erasures::ActiveModel {
            peer: Set(peer.0),
            owner_type: Set(owner_type),
            owner_id: Set(owner_id),
            queued_at: Set(queued_at),
        })
        .on_conflict(
            OnConflict::columns([
                federation_erasures::Column::Peer,
                federation_erasures::Column::OwnerType,
                federation_erasures::Column::OwnerId,
            ])
            .do_nothing_on([
                federation_erasures::Column::Peer,
                federation_erasures::Column::OwnerType,
                federation_erasures::Column::OwnerId,
            ])
            .to_owned(),
        )
        .exec(txn)
        .await;
        match queued {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {}
            Err(err) => return Err(map_db(err)),
        }
    }
    Ok(())
}

/// Writes a vault's federation row, and for a personal vault that is federated, or homed here
/// whatever its policy, moves the account copy's marker to the vault's home with it: after a
/// promotion the copy follows the new home, so that unpairing the old one can't take the account
/// with it, and a vault this server made local stays this server's account.
pub(super) async fn write_vault(
    txn: &DatabaseTransaction,
    vault: &VaultFederation,
) -> Result<(), StoreError> {
    let mut row = vault_federation::active(vault)?;
    let (owner_type, owner_id) = owner_parts(vault.owner);
    let held = vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?;
    let me = server_meta::Entity::find_by_id(server_meta::ROW_ID)
        .one(txn)
        .await
        .store()?
        .map(|meta| meta.server_id);
    // Another server was the home until this write, and this one is from it on.
    let came_back =
        me == Some(vault.home.0) && held.as_ref().is_some_and(|held| held.home != vault.home.0);
    if let Some(held) = held {
        let mut earlier = unpack_held(held.promotion_chain.as_deref())
            .map_err(|_| corrupt("earlier promotions"))?;
        keep_earlier(
            &mut earlier,
            held.promotion.as_deref(),
            vault.promotion.as_deref(),
        );
        row.promotion_chain = Set(pack_held(&earlier));
        vault_federation::Entity::update_many()
            .set(vault_federation::ActiveModel {
                owner_type: NotSet,
                owner_id: NotSet,
                ..row
            })
            .filter(vault_federation::Column::OwnerType.eq(owner_type))
            .filter(vault_federation::Column::OwnerId.eq(owner_id))
            .exec(txn)
            .await
            .store()?;
    } else {
        vault_federation::Entity::insert(row)
            .exec(txn)
            .await
            .store()?;
    }
    let follows = vault.policy == Policy::Federated || me == Some(vault.home.0);
    if let Owner::User(user) = vault.owner
        && came_back
    {
        end_unregistered_sessions(txn, user).await?;
    }
    if let Owner::User(user) = vault.owner
        && follows
    {
        replicated_accounts::Entity::update_many()
            .col_expr(replicated_accounts::Column::Home, Expr::value(vault.home.0))
            .col_expr(
                replicated_accounts::Column::Origin,
                Expr::value(Option::<Uuid>::None),
            )
            .filter(replicated_accounts::Column::UserId.eq(user.0))
            // Only where it moves: what it was said to come from stays with where it is.
            .filter(replicated_accounts::Column::Home.ne(vault.home.0))
            .exec(txn)
            .await
            .store()?;
        if me == Some(vault.home.0) {
            drop_pending_offers(txn, user).await?;
        }
    }
    if let Owner::Space(space) = vault.owner
        && me == Some(vault.home.0)
    {
        release_members_of_the_gone(txn, space, vault.home).await?;
    }
    Ok(())
}

/// The server is the home of `user`'s vault again. For an account that began here, what was
/// opened or asked for while another server spoke for it ends with the change of home: every
/// device that did not register here with the key it has now loses its key, which its access
/// tokens and open sockets are checked against, and its refresh tokens, and no approval or change
/// of address waits on. A copy of another server's account keeps all of it: its home was the
/// authority until now, and the devices it listed stay its devices.
async fn end_unregistered_sessions(
    txn: &DatabaseTransaction,
    user: UserId,
) -> Result<(), StoreError> {
    if replicated_accounts::Entity::find_by_id(user.0)
        .one(txn)
        .await
        .store()?
        .is_some()
    {
        return Ok(());
    }
    let unregistered: Vec<Uuid> = devices::Entity::find()
        .filter(devices::Column::UserId.eq(user.0))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .filter(|device| device.dpop_jkt.is_none() || device.registered_jkt != device.dpop_jkt)
        .map(|device| device.id)
        .collect();
    if !unregistered.is_empty() {
        refresh_tokens::Entity::delete_many()
            .filter(refresh_tokens::Column::DeviceId.is_in(unregistered.clone()))
            .exec(txn)
            .await
            .store()?;
        devices::Entity::update_many()
            .col_expr(
                devices::Column::DpopJkt,
                Expr::value(Option::<String>::None),
            )
            .filter(devices::Column::Id.is_in(unregistered))
            .exec(txn)
            .await
            .store()?;
    }
    auth_requests::Entity::delete_many()
        .filter(auth_requests::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    email_changes::Entity::delete_many()
        .filter(email_changes::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

fn items_of(owner: Owner) -> Condition {
    let (owner_type, owner_id) = owner_parts(owner);
    Condition::all()
        .add(items::Column::OwnerType.eq(owner_type))
        .add(items::Column::OwnerId.eq(owner_id))
}

fn siblings_of(owner: Owner) -> Condition {
    let (owner_type, owner_id) = owner_parts(owner);
    Condition::all()
        .add(item_siblings::Column::OwnerType.eq(owner_type))
        .add(item_siblings::Column::OwnerId.eq(owner_id))
}

/// Head rows whose change `since` does not cover.
fn uncovered_items(since: &VersionVector) -> Condition {
    let mut any = Condition::any();
    let mut known = Vec::new();
    for (origin, seen) in since.iter() {
        known.push(origin.0);
        any = any.add(
            Condition::all()
                .add(items::Column::Origin.eq(origin.0))
                .add(items::Column::Seq.gt(i64::try_from(seen).unwrap_or(i64::MAX))),
        );
    }
    any.add(items::Column::Origin.is_not_in(known))
}

/// Sibling rows whose change `since` does not cover.
fn uncovered_siblings(since: &VersionVector) -> Condition {
    let mut any = Condition::any();
    let mut known = Vec::new();
    for (origin, seen) in since.iter() {
        known.push(origin.0);
        any = any.add(
            Condition::all()
                .add(item_siblings::Column::Origin.eq(origin.0))
                .add(item_siblings::Column::Seq.gt(i64::try_from(seen).unwrap_or(i64::MAX))),
        );
    }
    any.add(item_siblings::Column::Origin.is_not_in(known))
}

/// Whether `owner` has a version, head or sibling, that `since` does not cover.
pub(super) async fn holds_uncovered(
    txn: &DatabaseTransaction,
    owner: Owner,
    since: &VersionVector,
) -> Result<bool, StoreError> {
    let mut heads = items::Entity::find().filter(items_of(owner));
    let mut siblings = item_siblings::Entity::find().filter(siblings_of(owner));
    if !since.is_empty() {
        heads = heads.filter(uncovered_items(since));
        siblings = siblings.filter(uncovered_siblings(since));
    }
    Ok(heads.one(txn).await.store()?.is_some() || siblings.one(txn).await.store()?.is_some())
}

/// The head of an item and its siblings.
async fn held_versions(
    txn: &DatabaseTransaction,
    id: ItemId,
) -> Result<(Option<Item>, Vec<Item>), StoreError> {
    let head = items::Entity::find_by_id(id.0)
        .one(txn)
        .await
        .store()?
        .map(items::Model::into_domain)
        .transpose()?;
    let siblings = item_siblings::Entity::find()
        .filter(item_siblings::Column::ItemId.eq(id.0))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(item_siblings::Model::into_item)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((head, siblings))
}

fn keys_of(items: &[Item]) -> HashSet<ChangeKey> {
    items.iter().map(|i| ChangeKey::of(&i.change)).collect()
}

/// A change's stored lineage and signature.
async fn meta_of(
    txn: &DatabaseTransaction,
    key: ChangeKey,
) -> Result<Option<(Vec<ChangeKey>, Option<Vec<u8>>)>, StoreError> {
    let row = change_meta::Entity::find_by_id((key.origin.0, to_i64(key.seq, "sequence number")?))
        .one(txn)
        .await
        .store()?;
    row.map(|r| {
        unpack_keys(&r.lineage)
            .map(|l| (l, r.signature))
            .map_err(fed)
    })
    .transpose()
}

/// The lineage of a change this server accepted: every earlier change of the item in the log
/// except the versions currently held as siblings, nearest first.
async fn derive_lineage(
    txn: &DatabaseTransaction,
    item: &Item,
    siblings: &HashSet<ChangeKey>,
) -> Result<Vec<ChangeKey>, StoreError> {
    let own = ChangeKey::of(&item.change);
    let rows = changes::Entity::find()
        .filter(changes::Column::ItemId.eq(item.id.0))
        .filter(changes::Column::Hlc.lt(to_i64(item.change.hlc.0, "hlc")?))
        .order_by_desc(changes::Column::Hlc)
        .order_by_desc(changes::Column::Origin)
        .order_by_desc(changes::Column::Seq)
        .limit(u64::try_from(MAX_LINEAGE + siblings.len() + 1).unwrap_or(u64::MAX))
        .all(txn)
        .await
        .store()?;
    let mut lineage = Vec::new();
    for row in rows {
        let key = key_of(row.origin, row.seq)?;
        if key == own || siblings.contains(&key) {
            continue;
        }
        lineage.push(key);
        if lineage.len() == MAX_LINEAGE {
            break;
        }
    }
    Ok(lineage)
}

/// The lineage and signature of a version, fixing the lineage of a change this server accepted
/// the first time it is needed.
async fn ensure_meta(
    txn: &DatabaseTransaction,
    server: ServerId,
    item: &Item,
    siblings: &HashSet<ChangeKey>,
) -> Result<(Vec<ChangeKey>, Option<Vec<u8>>), StoreError> {
    let key = ChangeKey::of(&item.change);
    if let Some(meta) = meta_of(txn, key).await? {
        return Ok(meta);
    }
    if item.change.origin != server {
        return Ok((Vec::new(), None));
    }
    let lineage = derive_lineage(txn, item, siblings).await?;
    change_meta::Entity::insert(change_meta::ActiveModel {
        origin: Set(key.origin.0),
        seq: Set(to_i64(key.seq, "sequence number")?),
        lineage: Set(pack_keys(&lineage)),
        signature: Set(None),
    })
    .exec(txn)
    .await
    .store()?;
    Ok((lineage, None))
}

/// [`ensure_meta`], writing only when `write`: `None` when the lineage still has to be fixed.
async fn export_meta(
    txn: &DatabaseTransaction,
    server: ServerId,
    item: &Item,
    siblings: &HashSet<ChangeKey>,
    write: bool,
) -> Result<Option<(Vec<ChangeKey>, Option<Vec<u8>>)>, StoreError> {
    if write {
        return ensure_meta(txn, server, item, siblings).await.map(Some);
    }
    if let Some(meta) = meta_of(txn, ChangeKey::of(&item.change)).await? {
        return Ok(Some(meta));
    }
    Ok((item.change.origin != server).then(|| (Vec::new(), None)))
}

/// The collection each item of a space is in, for the versions about to be exported.
async fn collections_of(
    txn: &DatabaseTransaction,
    items: &[ItemId],
) -> Result<HashMap<Uuid, kemlock_domain::spaces::CollectionId>, StoreError> {
    if items.is_empty() {
        return Ok(HashMap::new());
    }
    Ok(item_collections::Entity::find()
        .filter(item_collections::Column::ItemId.is_in(items.iter().map(|i| i.0)))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(|row| {
            (
                row.item_id,
                kemlock_domain::spaces::CollectionId(row.collection_id),
            )
        })
        .collect())
}

async fn export_in(
    txn: &DatabaseTransaction,
    server: ServerId,
    owner: Owner,
    since: &VersionVector,
    limit: u32,
    write: bool,
) -> Result<Option<ExportPage>, StoreError> {
    if write {
        lock_meta(txn).await?;
    }
    let limit = limit.max(1);
    let page_len = usize::try_from(limit).unwrap_or(usize::MAX);

    let mut head_query = items::Entity::find().filter(items_of(owner));
    let mut sibling_query = item_siblings::Entity::find().filter(siblings_of(owner));
    if !since.is_empty() {
        head_query = head_query.filter(uncovered_items(since));
        sibling_query = sibling_query.filter(uncovered_siblings(since));
    }
    let heads = head_query
        .order_by_asc(items::Column::Origin)
        .order_by_asc(items::Column::Seq)
        .limit(u64::from(limit) + 1)
        .all(txn)
        .await
        .store()?;
    let siblings = sibling_query
        .order_by_asc(item_siblings::Column::Origin)
        .order_by_asc(item_siblings::Column::Seq)
        .limit(u64::from(limit) + 1)
        .all(txn)
        .await
        .store()?;

    let mut versions: Vec<Item> = Vec::with_capacity(heads.len() + siblings.len());
    for row in heads {
        versions.push(row.into_domain()?);
    }
    for row in siblings {
        versions.push(row.into_item()?);
    }
    // Each list is a prefix of its uncovered rows in (origin, seq) order, so the first `limit` of
    // the merged list is a prefix of all of them.
    versions.sort_by_key(|i| ChangeKey::of(&i.change));
    let more = versions.len() > page_len;
    versions.truncate(page_len);

    let mut next = since.clone();
    let collections = collections_of(
        txn,
        &versions
            .iter()
            .filter(|i| matches!(i.owner, Owner::Space(_)))
            .map(|i| i.id)
            .collect::<Vec<_>>(),
    )
    .await?;
    let mut entries = Vec::with_capacity(versions.len());
    for item in versions {
        next.observe(&item.change);
        let (_, siblings) = held_versions(txn, item.id).await?;
        let Some((lineage, signature)) =
            export_meta(txn, server, &item, &keys_of(&siblings), write).await?
        else {
            return Ok(None);
        };
        entries.push(Exported {
            collection: collections.get(&item.id.0).copied(),
            item,
            lineage,
            signature,
        });
    }
    Ok(Some(ExportPage {
        entries,
        next,
        more,
    }))
}

async fn export_items_in(
    txn: &DatabaseTransaction,
    server: ServerId,
    owner: Owner,
    ids: &[ItemId],
    write: bool,
) -> Result<Option<Vec<Exported>>, StoreError> {
    if write {
        lock_meta(txn).await?;
    }
    let collections = if matches!(owner, Owner::Space(_)) {
        collections_of(txn, ids).await?
    } else {
        HashMap::new()
    };
    let mut out = Vec::new();
    for id in ids {
        let (head, siblings) = held_versions(txn, *id).await?;
        let sibling_keys = keys_of(&siblings);
        for item in head.into_iter().chain(siblings) {
            if item.owner != owner {
                continue;
            }
            let Some((lineage, signature)) =
                export_meta(txn, server, &item, &sibling_keys, write).await?
            else {
                return Ok(None);
            };
            out.push(Exported {
                collection: collections.get(&item.id.0).copied(),
                item,
                lineage,
                signature,
            });
        }
    }
    Ok(Some(out))
}

async fn store_signature_in(
    txn: &DatabaseTransaction,
    key: ChangeKey,
    lineage: &[ChangeKey],
    signature: &[u8],
) -> Result<(), StoreError> {
    lock_meta(txn).await?;
    let seq = to_i64(key.seq, "sequence number")?;
    let row = change_meta::Entity::find_by_id((key.origin.0, seq))
        .one(txn)
        .await
        .store()?;
    match row {
        Some(row) if row.signature.is_none() => {
            change_meta::Entity::update_many()
                .col_expr(
                    change_meta::Column::Signature,
                    Expr::value(signature.to_vec()),
                )
                .filter(change_meta::Column::Origin.eq(key.origin.0))
                .filter(change_meta::Column::Seq.eq(seq))
                .exec(txn)
                .await
                .store()?;
        }
        Some(_) => {}
        None => {
            change_meta::Entity::insert(change_meta::ActiveModel {
                origin: Set(key.origin.0),
                seq: Set(seq),
                lineage: Set(pack_keys(lineage)),
                signature: Set(Some(signature.to_vec())),
            })
            .exec(txn)
            .await
            .store()?;
        }
    }
    Ok(())
}

async fn apply_in(
    txn: &DatabaseTransaction,
    server: ServerId,
    record: &ChangeRecord,
    signature: &[u8],
    rank: Rank,
) -> Result<ApplyOutcome, StoreError> {
    lock_meta(txn).await?;
    let key = record.key();
    let seq = to_i64(key.seq, "sequence number")?;
    // Every change is applied once: one that is in the log, held or since replaced, is done.
    if changes::Entity::find_by_id((key.origin.0, seq))
        .one(txn)
        .await
        .store()?
        .is_some()
    {
        return Ok(ApplyOutcome::Duplicate);
    }
    let incoming = record.to_item().map_err(fed)?;

    let (head, siblings) = held_versions(txn, record.item).await?;
    if head.as_ref().is_some_and(|h| h.owner != record.owner) {
        // The id belongs to another owner here: say it is taken, and nothing about that item.
        return Err(StoreError::Duplicate);
    }
    // An item keeps the format and the kind it was made with: a record that says otherwise (a
    // different label on an item, to slip past the writer checks) is refused, whoever signed it.
    if head
        .iter()
        .chain(siblings.iter())
        .any(|held| held.format != incoming.format || held.kind != incoming.kind)
    {
        return Ok(ApplyOutcome::Refused);
    }
    let sibling_keys = keys_of(&siblings);
    let mut held_items: Vec<Item> = head.iter().cloned().collect();
    held_items.extend(siblings);
    let mut held = Vec::with_capacity(held_items.len());
    for item in &held_items {
        // A local version's lineage is fixed before anything that could change it joins the log.
        let (lineage, _) = ensure_meta(txn, server, item, &sibling_keys).await?;
        held.push(Version {
            key: ChangeKey::of(&item.change),
            hlc: item.change.hlc,
            revision: item.revision,
            lineage,
        });
    }
    let held_head = head.as_ref().map(|h| ChangeKey::of(&h.change));
    let merge = conflict::merge_ranked(&held, held_head, &Version::of(record), rank);
    if merge.regressed {
        // A version replaces the head only at a higher revision (docs/federation.md, "Rollback").
        return Ok(ApplyOutcome::Refused);
    }
    if !merge.kept {
        return Ok(ApplyOutcome::Duplicate);
    }

    let mut by_key: HashMap<ChangeKey, Item> = held_items
        .into_iter()
        .map(|i| (ChangeKey::of(&i.change), i))
        .collect();
    by_key.insert(key, incoming.clone());
    let new_head = by_key.remove(&merge.head).ok_or_else(|| {
        StoreError::Backend("a merge named a version it was not given".to_owned())
    })?;
    let new_siblings: Vec<Item> = merge
        .siblings
        .iter()
        .filter_map(|k| by_key.remove(k))
        .collect();

    let head_row = items::active(&new_head)?;
    if head.is_some() {
        items::Entity::update_many()
            .set(items::ActiveModel {
                id: NotSet,
                ..head_row
            })
            .filter(items::Column::Id.eq(record.item.0))
            .exec(txn)
            .await
            .store()?;
    } else {
        items::Entity::insert(head_row).exec(txn).await.store()?;
    }
    item_siblings::Entity::delete_many()
        .filter(item_siblings::Column::ItemId.eq(record.item.0))
        .exec(txn)
        .await
        .store()?;
    for sibling in &new_siblings {
        item_siblings::Entity::insert(item_siblings::active(sibling)?)
            .exec(txn)
            .await
            .store()?;
    }
    changes::Entity::insert(changes::active(&incoming)?)
        .exec(txn)
        .await
        .store()?;
    change_meta::Entity::insert(change_meta::ActiveModel {
        origin: Set(key.origin.0),
        seq: Set(seq),
        lineage: Set(pack_keys(&record.lineage)),
        signature: Set(Some(signature.to_vec())),
    })
    .exec(txn)
    .await
    .store()?;

    // A later write here must carry an HLC time after the one just received.
    let meta = server_meta::Entity::find_by_id(server_meta::ROW_ID)
        .one(txn)
        .await
        .store()?
        .ok_or_else(|| StoreError::Backend("server_meta has no row".to_owned()))?;
    if record.change.hlc.0 > from_i64(meta.last_hlc, "hlc")? {
        server_meta::Entity::update_many()
            .col_expr(
                server_meta::Column::LastHlc,
                Expr::value(to_i64(record.change.hlc.0, "hlc")?),
            )
            .filter(server_meta::Column::Id.eq(server_meta::ROW_ID))
            .exec(txn)
            .await
            .store()?;
    }
    // The item is in the collection its newest version names.
    if merge.head == key
        && let (Owner::Space(space), Some(collection)) = (record.owner, record.collection)
    {
        match super::spaces::link_item(txn, record.item, space, collection).await {
            Ok(()) => {}
            // The record names a collection of another space: the item keeps the link it had
            // (if any) and the batch goes on.
            Err(StoreError::Duplicate) => {
                tracing::warn!(item = %record.item.0, "a federated record names another space's collection; not linked");
            }
            Err(other) => return Err(other),
        }
    }
    Ok(if merge.head == key {
        ApplyOutcome::Applied
    } else {
        ApplyOutcome::Sibling
    })
}

async fn resolve_in(
    txn: &DatabaseTransaction,
    server: ServerId,
    owner: Owner,
    id: ItemId,
    resolution: &Resolution,
) -> Result<u64, StoreError> {
    lock_meta(txn).await?;
    if let Owner::Space(space) = owner {
        super::spaces::authorize_resolve(txn, resolution.actor, space, id).await?;
    }
    let (head, siblings) = held_versions(txn, id).await?;
    let Some(head) = head else {
        return Ok(0);
    };
    if head.owner != owner {
        return Ok(0);
    }
    // A version that stays is no part of what the head replaced.
    let sibling_keys = keys_of(&siblings);
    let dropped: Vec<Item> = siblings
        .into_iter()
        .filter(|sibling| resolution.drops(sibling, head.revision))
        .collect();
    if dropped.is_empty() {
        return Ok(0);
    }
    let (lineage, signature) = ensure_meta(txn, server, &head, &sibling_keys).await?;
    if signature.is_some() {
        return Err(StoreError::Backend(
            "the head was already sent to a peer, so it can no longer replace its siblings"
                .to_owned(),
        ));
    }
    // The siblings dropped go to the front of the lineage, latest first.
    let mut ordered = dropped.clone();
    ordered.sort_by_key(|i| std::cmp::Reverse((i.change.hlc, ChangeKey::of(&i.change))));
    let mut combined: Vec<ChangeKey> = ordered.iter().map(|i| ChangeKey::of(&i.change)).collect();
    for key in lineage {
        if !combined.contains(&key) {
            combined.push(key);
        }
    }
    combined.truncate(MAX_LINEAGE);
    let head_key = ChangeKey::of(&head.change);
    change_meta::Entity::update_many()
        .col_expr(
            change_meta::Column::Lineage,
            Expr::value(pack_keys(&combined)),
        )
        .filter(change_meta::Column::Origin.eq(head_key.origin.0))
        .filter(change_meta::Column::Seq.eq(to_i64(head_key.seq, "sequence number")?))
        .exec(txn)
        .await
        .store()?;
    let mut gone = Condition::any();
    for sibling in &dropped {
        let key = ChangeKey::of(&sibling.change);
        gone = gone.add(
            Condition::all()
                .add(item_siblings::Column::Origin.eq(key.origin.0))
                .add(item_siblings::Column::Seq.eq(to_i64(key.seq, "sequence number")?)),
        );
    }
    item_siblings::Entity::delete_many()
        .filter(item_siblings::Column::ItemId.eq(id.0))
        .filter(gone)
        .exec(txn)
        .await
        .store()?;
    Ok(dropped.len() as u64)
}

impl ReplicaStore for SqlStore {
    async fn share_file(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        self.put_shared_file(name, bytes).await
    }

    fn server_id(&self) -> ServerId {
        self.origin()
    }

    async fn export_since(
        &self,
        owner: Owner,
        since: &VersionVector,
        limit: u32,
    ) -> Result<ExportPage, StoreError> {
        // Read from a snapshot, so a pull holds no writer up.
        let snapshot = self.snapshot().await?;
        let read = export_in(&snapshot, self.origin(), owner, since, limit, false).await;
        end(snapshot).await;
        if let Some(page) = read? {
            return Ok(page);
        }
        // The lineage of a change accepted here is fixed at its first export: under the lock.
        let txn = self.writer().begin().await.store()?;
        let result = export_in(&txn, self.origin(), owner, since, limit, true).await;
        finish(txn, result)
            .await?
            .ok_or_else(|| corrupt("an export without lineage"))
    }

    async fn count_uncovered(
        &self,
        owner: Owner,
        since: &VersionVector,
        limit: u32,
    ) -> Result<(u64, Option<u64>), StoreError> {
        // Times only, on the reader: no ciphertext is loaded and writers aren't held up. A console
        // page asks for every peer and vault.
        let mut heads = items::Entity::find().filter(items_of(owner));
        let mut siblings = item_siblings::Entity::find().filter(siblings_of(owner));
        if !since.is_empty() {
            heads = heads.filter(uncovered_items(since));
            siblings = siblings.filter(uncovered_siblings(since));
        }
        let most = u64::from(limit) + 1;
        let heads: Vec<time::OffsetDateTime> = heads
            .select_only()
            .column(items::Column::UpdatedAt)
            .order_by_asc(items::Column::UpdatedAt)
            .limit(most)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let siblings: Vec<i64> = siblings
            .select_only()
            .column(item_siblings::Column::UpdatedAtMs)
            .order_by_asc(item_siblings::Column::UpdatedAtMs)
            .limit(most)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let count = (heads.len() as u64 + siblings.len() as u64).min(most);
        let oldest = heads
            .first()
            .map(|at| at.unix_timestamp())
            .into_iter()
            .chain(siblings.first().map(|ms| ms / 1000))
            .filter_map(|at| u64::try_from(at).ok())
            .min();
        Ok((count, oldest))
    }

    async fn export_since_within(
        &self,
        owner: Owner,
        since: &VersionVector,
        limit: u32,
        max_bytes: usize,
    ) -> Result<ExportPage, StoreError> {
        let mut page = ExportPage {
            entries: Vec::new(),
            next: since.clone(),
            more: true,
        };
        let mut bytes = 0;
        let mut left = limit.max(1);
        while page.more && left > 0 && bytes <= max_bytes {
            let step = self
                .export_since(owner, &page.next, left.min(EXPORT_STEP))
                .await?;
            if step.entries.is_empty() {
                page.more = step.more;
                break;
            }
            left = left.saturating_sub(u32::try_from(step.entries.len()).unwrap_or(u32::MAX));
            bytes += size_of_entries(&step.entries);
            page.next = step.next;
            page.more = step.more;
            page.entries.extend(step.entries);
        }
        Ok(page)
    }

    async fn export_items(
        &self,
        owner: Owner,
        items: &[ItemId],
    ) -> Result<Vec<Exported>, StoreError> {
        let snapshot = self.snapshot().await?;
        let read = export_items_in(&snapshot, self.origin(), owner, items, false).await;
        end(snapshot).await;
        if let Some(entries) = read? {
            return Ok(entries);
        }
        let txn = self.writer().begin().await.store()?;
        let result = export_items_in(&txn, self.origin(), owner, items, true).await;
        finish(txn, result)
            .await?
            .ok_or_else(|| corrupt("an export without lineage"))
    }

    async fn export_items_within(
        &self,
        owner: Owner,
        items: &[ItemId],
        max_bytes: usize,
    ) -> Result<(Vec<Exported>, bool), StoreError> {
        let mut out = Vec::new();
        let mut bytes = 0;
        for (step, ids) in items.chunks(EXPORT_STEP as usize).enumerate() {
            if bytes > max_bytes {
                return Ok((out, step * (EXPORT_STEP as usize) < items.len()));
            }
            let entries = self.export_items(owner, ids).await?;
            bytes += size_of_entries(&entries);
            out.extend(entries);
        }
        Ok((out, false))
    }

    async fn store_signature(
        &self,
        key: ChangeKey,
        lineage: &[ChangeKey],
        signature: &[u8],
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let result = store_signature_in(&txn, key, lineage, signature).await;
        finish(txn, result).await
    }

    async fn apply_ranked(
        &self,
        record: &ChangeRecord,
        signature: &[u8],
        rank: Rank,
    ) -> Result<ApplyOutcome, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let result = apply_in(&txn, self.origin(), record, signature, rank).await;
        finish(txn, result).await
    }

    async fn holds_change(&self, key: ChangeKey) -> Result<bool, StoreError> {
        Ok(
            changes::Entity::find_by_id((key.origin.0, to_i64(key.seq, "sequence number")?))
                .one(self.reader())
                .await
                .store()?
                .is_some(),
        )
    }

    async fn newest_change_of(
        &self,
        origin: ServerId,
    ) -> Result<Option<(u64, kemlock_domain::Hlc)>, StoreError> {
        changes::Entity::find()
            .filter(changes::Column::Origin.eq(origin.0))
            .order_by_desc(changes::Column::Seq)
            .one(self.reader())
            .await
            .store()?
            .map(|row| {
                Ok((
                    from_i64(row.seq, "sequence number")?,
                    kemlock_domain::Hlc(from_i64(row.hlc, "hlc")?),
                ))
            })
            .transpose()
    }

    async fn set_owner_signed_only(&self, owner: Owner, required: bool) -> Result<(), StoreError> {
        if required {
            kemlock_app::ports::ItemStore::require_signed_writes(
                self,
                owner,
                time::OffsetDateTime::now_utc(),
            )
            .await
        } else {
            kemlock_app::ports::ItemStore::clear_signed_writes(self, owner).await
        }
    }

    async fn owner_signed_only(&self, owner: Owner) -> Result<bool, StoreError> {
        kemlock_app::ports::ItemStore::signed_writes_required(self, owner).await
    }

    async fn revision_ranked(&self, owner: Owner) -> Result<bool, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        Ok(vault_rank_pins::Entity::find_by_id((owner_type, owner_id))
            .one(self.writer())
            .await
            .store()?
            .is_some())
    }

    async fn pin_revision_ranking(&self, owner: Owner) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        let inserted = vault_rank_pins::Entity::insert(vault_rank_pins::ActiveModel {
            owner_type: Set(owner_type),
            owner_id: Set(owner_id),
            pinned_at: Set(time::OffsetDateTime::now_utc().unix_timestamp()),
        })
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) => Ok(()),
            // Pinned already, or by another write between the read and this one.
            Err(err) if crate::error::is_unique_violation(&err) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn leaves(&self, owner: Owner) -> Result<Vec<Leaf>, StoreError> {
        let heads: Vec<(Uuid, Uuid, i64, i64)> = items::Entity::find()
            .select_only()
            .column(items::Column::Id)
            .column(items::Column::Origin)
            .column(items::Column::Seq)
            .column(items::Column::Revision)
            .filter(items_of(owner))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let siblings: Vec<(Uuid, Uuid, i64, i64)> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .column(item_siblings::Column::Origin)
            .column(item_siblings::Column::Seq)
            .column(item_siblings::Column::Revision)
            .filter(siblings_of(owner))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut by_item: HashMap<Uuid, Vec<(ChangeKey, Revision)>> = HashMap::new();
        for (id, origin, seq, revision) in heads.into_iter().chain(siblings) {
            by_item.entry(id).or_default().push((
                key_of(origin, seq)?,
                Revision(from_i64(revision, "revision")?),
            ));
        }
        let mut leaves: Vec<Leaf> = by_item
            .into_iter()
            .map(|(id, versions)| {
                let item = ItemId(id);
                Leaf {
                    item,
                    digest: leaf_digest(item, &versions),
                }
            })
            .collect();
        leaves.sort_by_key(|l| l.item);
        Ok(leaves)
    }

    async fn latest(&self, owner: Owner) -> Result<VersionVector, StoreError> {
        let heads: Vec<(Uuid, i64)> = items::Entity::find()
            .select_only()
            .column(items::Column::Origin)
            .column_as(items::Column::Seq.max(), "max_seq")
            .filter(items_of(owner))
            .group_by(items::Column::Origin)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let siblings: Vec<(Uuid, i64)> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::Origin)
            .column_as(item_siblings::Column::Seq.max(), "max_seq")
            .filter(siblings_of(owner))
            .group_by(item_siblings::Column::Origin)
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut vector = VersionVector::new();
        for (origin, seq) in heads.into_iter().chain(siblings) {
            let key = key_of(origin, seq)?;
            vector.merge(&std::iter::once((key.origin, key.seq)).collect());
        }
        Ok(vector)
    }

    async fn siblings(&self, owner: Owner, item: ItemId) -> Result<Vec<Item>, StoreError> {
        item_siblings::Entity::find()
            .filter(item_siblings::Column::ItemId.eq(item.0))
            .filter(siblings_of(owner))
            .order_by_asc(item_siblings::Column::Origin)
            .order_by_asc(item_siblings::Column::Seq)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(item_siblings::Model::into_item)
            .collect()
    }

    async fn resolve_siblings(
        &self,
        owner: Owner,
        item: ItemId,
        resolution: &Resolution,
    ) -> Result<u64, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let result = resolve_in(&txn, self.origin(), owner, item, resolution).await;
        finish(txn, result).await
    }
}

impl PeerRepo for SqlStore {
    async fn insert_peer(&self, peer: &Peer) -> Result<(), StoreError> {
        peers::Entity::insert(peers::active(peer)?)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn get_peer(&self, id: ServerId) -> Result<Option<Peer>, StoreError> {
        peers::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(peers::Model::into_domain)
            .transpose()
    }

    async fn list_peers(&self) -> Result<Vec<Peer>, StoreError> {
        peers::Entity::find()
            .order_by_asc(peers::Column::PairedAt)
            .order_by_asc(peers::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(peers::Model::into_domain)
            .collect()
    }

    async fn set_peer_state(&self, id: ServerId, state: PeerState) -> Result<(), StoreError> {
        let done = peers::Entity::update_many()
            .col_expr(peers::Column::State, Expr::value(state.as_str().to_owned()))
            .filter(peers::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        if done.rows_affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn touch_peer(&self, id: ServerId, at: u64) -> Result<(), StoreError> {
        let done = peers::Entity::update_many()
            .col_expr(
                peers::Column::LastSeen,
                Expr::value(to_i64(at, "last_seen")?),
            )
            .filter(peers::Column::Id.eq(id.0))
            .exec(self.writer())
            .await
            .store()?;
        if done.rows_affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn remove_peer(&self, id: ServerId) -> Result<bool, StoreError> {
        let me = ReplicaStore::server_id(self);
        // All of it or none: what stays behind would be there again for a new pairing.
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        // Our vaults lose it from their replica order, so a server paired again holds nothing an
        // admin didn't choose again. Its promotions go from every vault held here.
        let held = vault_federation::Entity::find().all(&txn).await.store()?;
        for row in held {
            let mut vault = row.into_domain()?;
            // Nothing a server that is no longer a peer signed waits to be accepted.
            let waiting = vault.held_demotion.len();
            vault
                .held_demotion
                .retain(|r| !peek_promotion(r).is_ok_and(|p| p.new_home == id));
            let listed = vault.home == me && vault.replicas.contains(&id);
            if !listed && vault.held_demotion.len() == waiting {
                continue;
            }
            if listed {
                vault.replicas.retain(|r| *r != id);
                if vault.replicas.is_empty() {
                    vault.policy = Policy::Local;
                }
            }
            write_vault(&txn, &vault).await?;
        }
        // The accounts copied from it are not left marked as copies of a server that is gone.
        release_copies_of(&txn, id, me).await?;
        if let Some(address) = peers::Entity::find_by_id(id.0)
            .one(&txn)
            .await
            .store()?
            .and_then(|peer| peer.addresses.lines().next().map(str::to_owned))
        {
            let row = settings::ActiveModel {
                key: Set(former_peer_key(id.0)),
                value: Set(address),
            };
            settings::Entity::delete_by_id(former_peer_key(id.0))
                .exec(&txn)
                .await
                .store()?;
            settings::Entity::insert(row).exec(&txn).await.store()?;
        }
        vault_offers::Entity::delete_many()
            .filter(vault_offers::Column::Home.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_events::Entity::delete_many()
            .filter(peer_events::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        withheld::Entity::delete_many()
            .filter(withheld::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_acknowledgements::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        // What the peer was still to be told has no one to tell it.
        federation_erasures::Entity::delete_many()
            .filter(federation_erasures::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_cursors::Entity::delete_many()
            .filter(peer_cursors::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_security::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        peer_mismatches::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        peer_key_history::Entity::delete_many()
            .filter(peer_key_history::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_pending_addresses::Entity::delete_many()
            .filter(peer_pending_addresses::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_trusted_addresses::Entity::delete_many()
            .filter(peer_trusted_addresses::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_held_rotations::Entity::delete_many()
            .filter(peer_held_rotations::Column::Server.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_blob_cursors::Entity::delete_many()
            .filter(peer_blob_cursors::Column::Peer.eq(id.0))
            .exec(&txn)
            .await
            .store()?;
        peer_log_switches::Entity::delete_by_id(id.0)
            .exec(&txn)
            .await
            .store()?;
        let done = peers::Entity::delete_by_id(id.0).exec(&txn).await.store()?;
        txn.commit().await.store()?;
        Ok(done.rows_affected > 0)
    }

    async fn log_switches(&self, id: ServerId) -> Result<LogSwitches, StoreError> {
        Ok(peer_log_switches::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(|row| LogSwitches {
                send: row.send,
                pull: row.pull,
            })
            .unwrap_or_default())
    }

    async fn set_log_switches(
        &self,
        id: ServerId,
        switches: LogSwitches,
    ) -> Result<(), StoreError> {
        let exists = peer_log_switches::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .is_some();
        if exists {
            peer_log_switches::Entity::update_many()
                .col_expr(peer_log_switches::Column::Send, Expr::value(switches.send))
                .col_expr(peer_log_switches::Column::Pull, Expr::value(switches.pull))
                .filter(peer_log_switches::Column::Peer.eq(id.0))
                .exec(self.writer())
                .await
                .store()?;
        } else {
            peer_log_switches::Entity::insert(peer_log_switches::ActiveModel {
                peer: Set(id.0),
                send: Set(switches.send),
                pull: Set(switches.pull),
            })
            .exec(self.writer())
            .await
            .store()?;
        }
        Ok(())
    }
}

impl VaultRepo for SqlStore {
    async fn get_vault(&self, owner: Owner) -> Result<Option<VaultFederation>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        vault_federation::Entity::find_by_id((owner_type, owner_id))
            .one(self.reader())
            .await
            .store()?
            .map(vault_federation::Model::into_domain)
            .transpose()
    }

    async fn earlier_promotions(&self, owner: Owner) -> Result<Vec<Vec<u8>>, StoreError> {
        let chain = vault_federation::Entity::find_by_id(owner_parts(owner))
            .one(self.reader())
            .await
            .store()?
            .and_then(|row| row.promotion_chain);
        unpack_held(chain.as_deref()).map_err(|_| corrupt("earlier promotions"))
    }

    async fn put_vault(&self, vault: &VaultFederation) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // As every write of a vault's home: a delete that reads the home holds this lock.
        lock_meta(&txn).await?;
        write_vault(&txn, vault).await?;
        // A failure above drops the transaction, which rolls it back.
        txn.commit().await.store()
    }

    async fn replace_vault(
        &self,
        expected: Option<&VaultFederation>,
        next: &VaultFederation,
    ) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        let held = vault_federation::Entity::find_by_id(owner_parts(next.owner))
            .one(&txn)
            .await
            .store()?
            .map(vault_federation::Model::into_domain)
            .transpose()?;
        if held.as_ref() != expected {
            return Ok(false);
        }
        write_vault(&txn, next).await?;
        let me = self.origin();
        if next.home == me
            && let Some(held) = held.filter(|held| held.home == me)
        {
            queue_withdrawals(&txn, &held, next).await?;
        }
        txn.commit().await.store()?;
        Ok(true)
    }

    async fn list_vaults(&self) -> Result<Vec<VaultFederation>, StoreError> {
        vault_federation::Entity::find()
            .order_by_asc(vault_federation::Column::OwnerType)
            .order_by_asc(vault_federation::Column::OwnerId)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(vault_federation::Model::into_domain)
            .collect()
    }

    async fn peer_cursor(&self, peer: ServerId, vault: Owner) -> Result<VersionVector, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        match peer_cursors::Entity::find_by_id((peer.0, owner_type, owner_id))
            .one(self.reader())
            .await
            .store()?
        {
            Some(row) => VersionVector::from_cursor_bytes(&row.cursor_bytes)
                .map_err(|_| corrupt("peer cursor")),
            None => Ok(VersionVector::new()),
        }
    }

    async fn set_peer_cursor(
        &self,
        peer: ServerId,
        vault: Owner,
        cursor: &VersionVector,
    ) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let bytes = cursor.to_cursor_bytes();
        let exists = peer_cursors::Entity::find_by_id((peer.0, owner_type, owner_id))
            .one(self.writer())
            .await
            .store()?
            .is_some();
        if exists {
            peer_cursors::Entity::update_many()
                .col_expr(peer_cursors::Column::CursorBytes, Expr::value(bytes))
                .filter(peer_cursors::Column::Peer.eq(peer.0))
                .filter(peer_cursors::Column::OwnerType.eq(owner_type))
                .filter(peer_cursors::Column::OwnerId.eq(owner_id))
                .exec(self.writer())
                .await
                .store()?;
        } else {
            peer_cursors::Entity::insert(peer_cursors::ActiveModel {
                peer: Set(peer.0),
                owner_type: Set(owner_type),
                owner_id: Set(owner_id),
                cursor_bytes: Set(bytes),
            })
            .exec(self.writer())
            .await
            .store()?;
        }
        Ok(())
    }

    async fn put_home_record(&self, stored: &StoredHomeRecord) -> Result<bool, StoreError> {
        let (owner_type, owner_id) = owner_parts(stored.record.vault);
        let idx = to_i64(stored.record.index, "home record index")?;
        let exists = home_records::Entity::find_by_id((owner_type, owner_id, idx))
            .one(self.writer())
            .await
            .store()?
            .is_some();
        if exists {
            return Ok(false);
        }
        // Another pass may have written this index since the read above: the key says so.
        match home_records::Entity::insert(home_records::active(stored)?)
            .exec(self.writer())
            .await
            .store()
        {
            Ok(_) => Ok(true),
            Err(StoreError::Duplicate) => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn home_records(
        &self,
        vault: Owner,
        after: u64,
        limit: u32,
    ) -> Result<Vec<StoredHomeRecord>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        home_records::Entity::find()
            .filter(home_records::Column::OwnerType.eq(owner_type))
            .filter(home_records::Column::OwnerId.eq(owner_id))
            .filter(home_records::Column::Idx.gt(i64::try_from(after).unwrap_or(i64::MAX)))
            .order_by_asc(home_records::Column::Idx)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(home_records::Model::into_domain)
            .collect()
    }

    async fn delete_home_records(&self, vault: Owner, indexes: &[u64]) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        for chunk in indexes.chunks(400) {
            let held = chunk
                .iter()
                .map(|index| to_i64(*index, "home record index"))
                .collect::<Result<Vec<i64>, StoreError>>()?;
            home_records::Entity::delete_many()
                .filter(home_records::Column::OwnerType.eq(owner_type))
                .filter(home_records::Column::OwnerId.eq(owner_id))
                .filter(home_records::Column::Idx.is_in(held))
                .exec(self.writer())
                .await
                .store()?;
        }
        Ok(())
    }

    async fn home_record_count(&self, vault: Owner) -> Result<u64, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        home_records::Entity::find()
            .filter(home_records::Column::OwnerType.eq(owner_type))
            .filter(home_records::Column::OwnerId.eq(owner_id))
            .count(self.reader())
            .await
            .store()
    }

    async fn last_home_index_of(
        &self,
        vault: Owner,
        signer: ServerId,
        epoch: u64,
    ) -> Result<u64, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let current = to_i64(home_index(epoch, 0), "home record index")?;
        let last = home_records::Entity::find()
            .filter(home_records::Column::OwnerType.eq(owner_type))
            .filter(home_records::Column::OwnerId.eq(owner_id))
            .filter(home_records::Column::Signer.eq(signer.0))
            .filter(
                Condition::any()
                    .add(home_records::Column::Status.ne("quarantined"))
                    .add(home_records::Column::Idx.lt(current)),
            )
            .order_by_desc(home_records::Column::Idx)
            .one(self.reader())
            .await
            .store()?;
        last.map_or(Ok(0), |row| from_i64(row.idx, "home record index"))
    }

    async fn quarantined(&self, vault: Owner) -> Result<Vec<StoredHomeRecord>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        home_records::Entity::find()
            .filter(home_records::Column::OwnerType.eq(owner_type))
            .filter(home_records::Column::OwnerId.eq(owner_id))
            .filter(home_records::Column::Status.eq("quarantined"))
            .order_by_asc(home_records::Column::Idx)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(home_records::Model::into_domain)
            .collect()
    }
}
