//! The privacy ports on `SqlStore`: the retention settings, the event and sign-in logs with their
//! addresses, what an export lists, erasing an account, and the retention job's deletes.
//!
//! Erasing an account is one transaction: nothing is half erased. Only the transaction's own
//! handle is used inside it: on SQLite the writer pool holds one connection, so a call through
//! `self.writer()` while the transaction is open would wait for itself.

use super::federation::holds_uncovered;
use super::federation_forget::{keep_copy, own_home, rehome_copy, shared_elsewhere};
use super::items::lock_meta;
use crate::convert::{corrupt, utc};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::admin::user_state;
use crate::tables::attachments;
use crate::tables::blob_deletions;
use crate::tables::change_password_requests;
use crate::tables::changes;
use crate::tables::email_confirmations;
use crate::tables::erased_owners;
use crate::tables::events;
use crate::tables::federation::{
    change_meta, home_records, item_siblings, peer_cursors, vault_federation,
};
use crate::tables::federation_keys::learned_keys;
use crate::tables::federation_logs::peer_events;
use crate::tables::federation_wiring::{
    erased_accounts, federation_replicated_sends, signed_out_devices,
};
use crate::tables::federation_wiring::{
    federation_erasures, peer_blob_cursors, replicated_accounts, vault_offers, vault_rank_pins,
};
use crate::tables::items;
use crate::tables::items::{owner_from, owner_parts};
use crate::tables::pending_erasures;
use crate::tables::revoked_families;
use crate::tables::sends;
use crate::tables::settings;
use crate::tables::sign_in_log;
use crate::tables::signed_manifests;
use crate::tables::space_recovery;
use crate::tables::space_report_meta;
use crate::tables::space_tables::{
    collection_grants, collection_keys, collections, group_members, groups, item_collections,
    members, spaces,
};
use crate::tables::sso::identities;
use crate::tables::sync_horizon;
use crate::tables::{auth_requests, device_key_copies, devices, emergency_access};
use crate::tables::{dedup_owners, duplicate_dismissals, item_tags, policies, space_chain};
use crate::tables::{
    refresh_tokens, report_email_proofs, report_quotas, second_step_attempts, step_up_attempts,
    two_factor, two_factor_recovery, users,
};
use kemlock_app::ports::{DeviceRepo, Event, ItemStore, StoreError, TwoFactorRepo};
use kemlock_app::privacy::{
    AccountData, AccountEraser, ErasedRows, NewSignIn, PrivacyLog, PrivacySettings, RetentionStore,
    TwoFactorInfo,
};
use kemlock_app::spaces::{OWNER_REQUIRED, SpaceRepo};
use kemlock_domain::privacy::{Retention, SignInEntry, StoredEvent, stored_ip};
use kemlock_domain::spaces::Member;
use kemlock_domain::{BlobId, Device, Item, Owner, ServerId, SpaceId, User, UserId, VersionVector};
use kemlock_federation::extra::{VaultErased, Withdrawal};
use kemlock_federation::home::Policy;
use kemlock_federation::message::OfferState;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use time::OffsetDateTime;

/// How long past its link's expiry a held signup is kept before the retention job erases it.
const HELD_SIGNUP_GRACE: time::Duration = time::Duration::days(7);
use uuid::Uuid;

/// The `settings` key of the retention settings, as JSON.
const RETENTION_KEY: &str = "privacy.retention";

/// What replaces a name or an email in an event's target.
const ERASED: &str = "[erased]";

/// How many ids go into one `IN (...)` list.
const CHUNK: usize = 500;

/// How many queued files one pass of the file job takes.
const QUEUE_PAGE: u64 = 1000;

impl SqlStore {
    /// A small named value the server keeps for itself (`settings`), if there is one.
    pub async fn setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(settings::Entity::find_by_id(key.to_owned())
            .one(self.reader())
            .await
            .store()?
            .map(|row| row.value))
    }

    /// Saves a named value, replacing what was there.
    pub async fn put_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        let row = settings::ActiveModel {
            key: sea_orm::ActiveValue::Set(key.to_owned()),
            value: sea_orm::ActiveValue::Set(value.to_owned()),
        };
        let conflict = OnConflict::column(settings::Column::Key)
            .update_column(settings::Column::Value)
            .to_owned();
        match settings::Entity::insert(row)
            .on_conflict(conflict)
            .exec(self.writer())
            .await
        {
            Ok(_) => Ok(()),
            // MySQL counts a replaced row with identical values as zero rows affected.
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
            Err(err) => Err(map_db(err)),
        }
    }
}

impl PrivacySettings for SqlStore {
    async fn retention(&self) -> Result<Retention, StoreError> {
        let mut retention = match self.setting(RETENTION_KEY).await? {
            None => Retention::default(),
            Some(text) => serde_json::from_str(&text).map_err(|_| corrupt("retention settings"))?,
        };
        self.overlay_retention(&mut retention);
        Ok(retention)
    }

    async fn save_retention(&self, retention: &Retention) -> Result<(), StoreError> {
        retention
            .validate()
            .map_err(|e| StoreError::Backend(format!("retention settings refused: {e}")))?;
        let text = serde_json::to_string(retention)
            .map_err(|e| StoreError::Backend(format!("retention settings: {e}")))?;
        self.put_setting(RETENTION_KEY, &text).await
    }
}

impl PrivacyLog for SqlStore {
    async fn record_event(&self, event: Event, ip: Option<IpAddr>) -> Result<(), StoreError> {
        let stored = match ip {
            Some(ip) => Some(stored_ip(ip, &PrivacySettings::retention(self).await?)),
            None => None,
        };
        events::Entity::insert(events::active_with_ip(event, stored))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn record_sign_in(&self, entry: NewSignIn) -> Result<(), StoreError> {
        let stored = match entry.ip {
            Some(ip) => Some(stored_ip(ip, &PrivacySettings::retention(self).await?)),
            None => None,
        };
        sign_in_log::Entity::insert(sign_in_log::active(&entry, stored))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn events_of(&self, user: UserId) -> Result<Vec<StoredEvent>, StoreError> {
        let rows = events::Entity::find()
            .filter(events::Column::Actor.eq(user.0))
            .order_by_asc(events::Column::At)
            .order_by_asc(events::Column::Id)
            .all(self.reader())
            .await
            .store()?;
        Ok(rows.into_iter().map(stored_event).collect())
    }

    async fn sign_ins_of(&self, user: UserId) -> Result<Vec<SignInEntry>, StoreError> {
        sign_in_log::Entity::find()
            .filter(sign_in_log::Column::UserId.eq(user.0))
            .order_by_asc(sign_in_log::Column::At)
            .order_by_asc(sign_in_log::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sign_in_log::Model::into_domain)
            .collect()
    }

    async fn events_between(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<StoredEvent>, StoreError> {
        let rows = events::Entity::find()
            .filter(events::Column::At.gte(utc(from)))
            .filter(events::Column::At.lt(utc(to)))
            .order_by_asc(events::Column::At)
            .order_by_asc(events::Column::Id)
            .all(self.reader())
            .await
            .store()?;
        Ok(rows.into_iter().map(stored_event).collect())
    }

    async fn sign_ins_between(
        &self,
        from: OffsetDateTime,
        to: OffsetDateTime,
    ) -> Result<Vec<SignInEntry>, StoreError> {
        sign_in_log::Entity::find()
            .filter(sign_in_log::Column::At.gte(utc(from)))
            .filter(sign_in_log::Column::At.lt(utc(to)))
            .order_by_asc(sign_in_log::Column::At)
            .order_by_asc(sign_in_log::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sign_in_log::Model::into_domain)
            .collect()
    }
}

fn stored_event(row: events::Model) -> StoredEvent {
    StoredEvent {
        id: row.id,
        actor: row.actor.map(UserId),
        device: row.device.map(kemlock_domain::DeviceId),
        action: row.action,
        target: row.target,
        at: row.at,
        ip: row.ip,
    }
}

/// How many items one page of an export reads.
const VAULT_PAGE: u32 = 500;

impl AccountData for SqlStore {
    async fn devices(&self, user: UserId) -> Result<Vec<Device>, StoreError> {
        DeviceRepo::list(self, user).await
    }

    async fn vault(&self, user: UserId) -> Result<Vec<Item>, StoreError> {
        let owner = [Owner::User(user)];
        let mut cursor = VersionVector::new();
        let mut all = Vec::new();
        loop {
            let page = ItemStore::changes_since(self, &owner, &cursor, VAULT_PAGE).await?;
            all.extend(page.items);
            if !page.more {
                return Ok(all);
            }
            cursor = page.next;
        }
    }

    async fn memberships(&self, user: UserId) -> Result<Vec<Member>, StoreError> {
        SpaceRepo::memberships(self, user).await
    }

    async fn two_factor(&self, user: UserId) -> Result<Vec<TwoFactorInfo>, StoreError> {
        Ok(TwoFactorRepo::list(self, user)
            .await?
            .into_iter()
            .map(|t| TwoFactorInfo {
                method: t.method.as_str().to_owned(),
                enabled: t.enabled,
                created_at: t.created_at,
            })
            .collect())
    }
}

// ---------------------------------------------------------------------------------------------
// Erasing an account.

/// The text with every needle replaced by `[erased]`, matching without regard to ASCII case;
/// `None` when no needle was in it.
fn redact(text: &str, needles: &[String]) -> Option<String> {
    let mut out = text.to_owned();
    let mut changed = false;
    for needle in needles.iter().filter(|n| !n.is_empty()) {
        let needle = needle.to_ascii_lowercase();
        let mut from = 0;
        while from <= out.len() {
            let Some(found) = out.to_ascii_lowercase()[from..].find(&needle) else {
                break;
            };
            let at = from + found;
            out.replace_range(at..at + needle.len(), ERASED);
            from = at + ERASED.len();
            changed = true;
        }
    }
    changed.then_some(out)
}

/// Writes down, in the erasing transaction, files that are about to lose their rows.
async fn queue_blobs(txn: &DatabaseTransaction, blobs: &[BlobId]) -> Result<(), StoreError> {
    let queued_at = OffsetDateTime::now_utc().unix_timestamp();
    for chunk in blobs.chunks(CHUNK) {
        let rows = chunk.iter().map(|blob| blob_deletions::ActiveModel {
            blob_id: Set(blob.to_uuid()),
            queued_at: Set(queued_at),
        });
        let queued = blob_deletions::Entity::insert_many(rows)
            .on_conflict(
                OnConflict::column(blob_deletions::Column::BlobId)
                    .do_nothing_on([blob_deletions::Column::BlobId])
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

/// Notes that the account `user` was erased here, so that no other server's record of it makes it
/// again. Not for the copies of an unpaired server, which may come back. `me` tells whether it was
/// a copy, whose marker outlives the account's rows.
pub(super) async fn mark_account_erased(
    txn: &DatabaseTransaction,
    user: Uuid,
    me: Uuid,
) -> Result<bool, StoreError> {
    let was_copy = replicated_accounts::Entity::find_by_id(user)
        .one(txn)
        .await
        .store()?
        .is_some_and(|copy| copy.home != me);
    erased_accounts::Entity::delete_by_id(user)
        .exec(txn)
        .await
        .store()?;
    erased_accounts::Entity::insert(erased_accounts::ActiveModel {
        user_id: Set(user),
        erased_at: Set(OffsetDateTime::now_utc().unix_timestamp()),
        was_copy: Set(was_copy),
        returnable: Set(false),
        reported: Set(false),
    })
    .exec(txn)
    .await
    .store()?;
    Ok(was_copy)
}

/// Marks the erasure of a copied account as an admin's: accepting the person's own vault again
/// clears it. The offer of that vault that was already accepted goes too, so that the next one
/// is put to the admin. Nothing for an account that began here.
pub(super) async fn let_copy_return<C: ConnectionTrait>(
    db: &C,
    user: Uuid,
    vault_held: bool,
) -> Result<(), StoreError> {
    let marked = erased_accounts::Entity::update_many()
        .col_expr(erased_accounts::Column::Returnable, Expr::value(true))
        .filter(erased_accounts::Column::UserId.eq(user))
        .filter(erased_accounts::Column::WasCopy.eq(true))
        .exec(db)
        .await
        .store()?;
    if marked.rows_affected == 0 {
        return Ok(());
    }
    let mut offers = vault_offers::Entity::delete_many()
        .filter(vault_offers::Column::OwnerType.eq(i16::from(Owner::TYPE_USER)))
        .filter(vault_offers::Column::OwnerId.eq(user));
    // A vault that was held had been accepted, whatever its offer says since (a change of its
    // servers that was declined). Otherwise a refusal stays a refusal.
    if !vault_held {
        offers = offers.filter(vault_offers::Column::State.eq(OfferState::Accepted.as_str()));
    }
    offers.exec(db).await.store()?;
    Ok(())
}

/// Notes that `owner` is gone, so a write that waited for this transaction is refused.
async fn mark_erased(
    txn: &DatabaseTransaction,
    owner_type: i16,
    owner_id: Uuid,
) -> Result<(), StoreError> {
    let marked = erased_owners::Entity::insert(erased_owners::ActiveModel {
        owner_type: Set(owner_type),
        owner_id: Set(owner_id),
        erased_at: Set(OffsetDateTime::now_utc().unix_timestamp()),
    })
    .on_conflict(
        OnConflict::columns([
            erased_owners::Column::OwnerType,
            erased_owners::Column::OwnerId,
        ])
        .do_nothing_on([
            erased_owners::Column::OwnerType,
            erased_owners::Column::OwnerId,
        ])
        .to_owned(),
    )
    .exec(txn)
    .await;
    match marked {
        Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
        Err(err) => Err(map_db(err)),
    }
}

/// Deletes the rows of one owner (a person's vault or a space's items): attachments, items, the
/// change log and what hangs on it, and the federation rows. Files that need deleting are added to
/// `out`.
pub(super) async fn delete_owner_data(
    txn: &DatabaseTransaction,
    owner_type: i16,
    owner_id: Uuid,
    me: ServerId,
    out: &mut ErasedRows,
) -> Result<(), StoreError> {
    mark_erased(txn, owner_type, owner_id).await?;
    let files = attachments::Entity::find()
        .filter(attachments::Column::OwnerType.eq(owner_type))
        .filter(attachments::Column::OwnerId.eq(owner_id))
        .all(txn)
        .await
        .store()?;
    let blobs: Vec<BlobId> = files.iter().map(|f| BlobId::from_uuid(f.blob_id)).collect();
    queue_blobs(txn, &blobs).await?;
    out.blobs.extend(blobs);

    attachments::Entity::delete_many()
        .filter(attachments::Column::OwnerType.eq(owner_type))
        .filter(attachments::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;

    signed_manifests::Entity::delete_by_id(owner_from(owner_type, owner_id)?.to_string())
        .exec(txn)
        .await
        .store()?;

    // The lineage rows of the owner's changes are keyed by (origin, seq).
    let log = changes::Entity::find()
        .filter(changes::Column::OwnerType.eq(owner_type))
        .filter(changes::Column::OwnerId.eq(owner_id))
        .all(txn)
        .await
        .store()?;
    let mut by_origin: HashMap<Uuid, Vec<i64>> = HashMap::new();
    for change in &log {
        by_origin.entry(change.origin).or_default().push(change.seq);
    }
    for (origin, seqs) in by_origin {
        for chunk in seqs.chunks(CHUNK) {
            change_meta::Entity::delete_many()
                .filter(change_meta::Column::Origin.eq(origin))
                .filter(change_meta::Column::Seq.is_in(chunk.to_vec()))
                .exec(txn)
                .await
                .store()?;
        }
    }

    let removed = items::Entity::delete_many()
        .filter(items::Column::OwnerType.eq(owner_type))
        .filter(items::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    out.items += removed.rows_affected;
    changes::Entity::delete_many()
        .filter(changes::Column::OwnerType.eq(owner_type))
        .filter(changes::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    sync_horizon::Entity::delete_many()
        .filter(sync_horizon::Column::OwnerType.eq(owner_type))
        .filter(sync_horizon::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    crate::tables::signed_writes::Entity::delete_many()
        .filter(crate::tables::signed_writes::Column::OwnerType.eq(owner_type))
        .filter(crate::tables::signed_writes::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    // A vault this server is the home of: its replicas hold copies that must go too. The erasure
    // is queued here, in this transaction, because the settings that name the replicas are
    // deleted just below; the replication job tells each peer in its next session.
    if let Some(settings) = vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?
        && settings.home == me.0
        && settings.policy == Policy::Federated.as_str()
    {
        let queued_at = OffsetDateTime::now_utc().unix_timestamp();
        for peer in settings.replicas.as_chunks::<16>().0 {
            let peer = Uuid::from_bytes(*peer);
            let queued = federation_erasures::Entity::insert(federation_erasures::ActiveModel {
                peer: Set(peer),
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
    }
    item_siblings::Entity::delete_many()
        .filter(item_siblings::Column::OwnerType.eq(owner_type))
        .filter(item_siblings::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    home_records::Entity::delete_many()
        .filter(home_records::Column::OwnerType.eq(owner_type))
        .filter(home_records::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    peer_cursors::Entity::delete_many()
        .filter(peer_cursors::Column::OwnerType.eq(owner_type))
        .filter(peer_cursors::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    // What peers vouched for in this vault: keys that check only its changes.
    learned_keys::Entity::delete_many()
        .filter(learned_keys::Column::OwnerType.eq(owner_type))
        .filter(learned_keys::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    vault_federation::Entity::delete_many()
        .filter(vault_federation::Column::OwnerType.eq(owner_type))
        .filter(vault_federation::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    // The duplicate cleaner's tags, its switch and the "not duplicates" answers.
    item_tags::Entity::delete_many()
        .filter(item_tags::Column::OwnerType.eq(owner_type))
        .filter(item_tags::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    dedup_owners::Entity::delete_by_id((owner_type, owner_id))
        .exec(txn)
        .await
        .store()?;
    duplicate_dismissals::Entity::delete_many()
        .filter(duplicate_dismissals::Column::OwnerType.eq(owner_type))
        .filter(duplicate_dismissals::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Deletes a space and everything in it.
pub(super) async fn delete_space(
    txn: &DatabaseTransaction,
    space: Uuid,
    me: ServerId,
    out: &mut ErasedRows,
) -> Result<(), StoreError> {
    lock_meta(txn).await?;
    let group_ids: Vec<Uuid> = groups::Entity::find()
        .filter(groups::Column::SpaceId.eq(space))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(|g| g.id)
        .collect();
    for chunk in group_ids.chunks(CHUNK) {
        group_members::Entity::delete_many()
            .filter(group_members::Column::GroupId.is_in(chunk.to_vec()))
            .exec(txn)
            .await
            .store()?;
    }
    groups::Entity::delete_many()
        .filter(groups::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;

    let collection_ids: Vec<Uuid> = collections::Entity::find()
        .filter(collections::Column::SpaceId.eq(space))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(|c| c.id)
        .collect();
    for chunk in collection_ids.chunks(CHUNK) {
        collection_grants::Entity::delete_many()
            .filter(collection_grants::Column::CollectionId.is_in(chunk.to_vec()))
            .exec(txn)
            .await
            .store()?;
        collection_keys::Entity::delete_many()
            .filter(collection_keys::Column::CollectionId.is_in(chunk.to_vec()))
            .exec(txn)
            .await
            .store()?;
    }
    collections::Entity::delete_many()
        .filter(collections::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    item_collections::Entity::delete_many()
        .filter(item_collections::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    change_password_requests::Entity::delete_many()
        .filter(change_password_requests::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_report_meta::Entity::delete_by_id(space)
        .exec(txn)
        .await
        .store()?;
    space_recovery::Entity::delete_many()
        .filter(space_recovery::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    members::Entity::delete_many()
        .filter(members::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_chain::records::Entity::delete_many()
        .filter(space_chain::records::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_chain::seals::Entity::delete_many()
        .filter(space_chain::seals::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_chain::names::Entity::delete_many()
        .filter(space_chain::names::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_chain::pending::Entity::delete_many()
        .filter(space_chain::pending::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    space_chain::held::Entity::delete_many()
        .filter(space_chain::held::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    policies::Entity::delete_many()
        .filter(policies::Column::SpaceId.eq(space))
        .exec(txn)
        .await
        .store()?;
    delete_owner_data(txn, i16::from(Owner::TYPE_SPACE), space, me, out).await?;
    spaces::Entity::delete_by_id(space)
        .exec(txn)
        .await
        .store()?;
    out.spaces_removed += 1;
    Ok(())
}

/// Spaces `user` owns alone while others (not revoked) are still in them.
async fn blocking<C: sea_orm::ConnectionTrait>(
    db: &C,
    user: Uuid,
) -> Result<Vec<SpaceId>, StoreError> {
    let owned = members::Entity::find()
        .filter(members::Column::UserId.eq(user))
        .filter(members::Column::Role.eq("owner"))
        .filter(members::Column::State.is_in(["accepted", "confirmed"]))
        .all(db)
        .await
        .store()?;
    let mut out = Vec::new();
    for mine in owned {
        let others = members::Entity::find()
            .filter(members::Column::SpaceId.eq(mine.space_id))
            .filter(members::Column::UserId.ne(user))
            .filter(members::Column::State.ne("revoked"))
            .all(db)
            .await
            .store()?;
        // An owner counts only while their account exists: a row an erased account left is no
        // one who can manage the space.
        let mut another_owner = false;
        for other in others
            .iter()
            .filter(|o| o.role == "owner" && (o.state == "accepted" || o.state == "confirmed"))
        {
            let account = users::Entity::find_by_id(other.user_id)
                .one(db)
                .await
                .store()?;
            if account.is_some() {
                another_owner = true;
                break;
            }
        }
        if !others.is_empty() && !another_owner {
            out.push(SpaceId(mine.space_id));
        }
    }
    Ok(out)
}

/// Everything of one account, in the caller's transaction.
async fn erase_in(
    txn: &DatabaseTransaction,
    user: &User,
    me: ServerId,
) -> Result<ErasedRows, StoreError> {
    // The writer's lock before any read, as item and space writes take it first: none lands
    // between the reads here and the deletes.
    lock_meta(txn).await?;
    let uid = user.id.0;
    if users::Entity::find_by_id(uid)
        .one(txn)
        .await
        .store()?
        .is_none()
    {
        return Err(StoreError::NotFound);
    }
    // The last admin can't go. Counted here, in the erasing transaction, with the admins' rows
    // locked (PostgreSQL and MySQL; SQLite has one writer), so two admins erasing each other at
    // the same moment can't both see the other still standing and leave none.
    if user.is_admin() {
        let mut admins = users::Entity::find()
            .filter(users::Column::Role.eq(users::ROLE_ADMIN))
            .order_by_asc(users::Column::Id);
        if txn.get_database_backend() != sea_orm::DbBackend::Sqlite {
            admins = admins.lock_exclusive();
        }
        let others = admins
            .all(txn)
            .await
            .store()?
            .into_iter()
            .filter(|row| row.id != uid)
            .count();
        if others == 0 {
            return Err(StoreError::Backend(
                kemlock_app::privacy::LAST_ADMIN.to_owned(),
            ));
        }
    }
    let mut out = ErasedRows::default();

    // Spaces: the account's place in each, and the spaces it was alone in.
    let places = members::Entity::find()
        .filter(members::Column::UserId.eq(uid))
        .all(txn)
        .await
        .store()?;
    for place in &places {
        let others = members::Entity::find()
            .filter(members::Column::SpaceId.eq(place.space_id))
            .filter(members::Column::UserId.ne(uid))
            .filter(members::Column::State.ne("revoked"))
            .all(txn)
            .await
            .store()?;
        if others.is_empty() {
            delete_space(txn, place.space_id, me, &mut out).await?;
            continue;
        }
        out.fellows
            .extend(others.iter().map(|other| UserId(other.user_id)));
        let group_ids: Vec<Uuid> = groups::Entity::find()
            .filter(groups::Column::SpaceId.eq(place.space_id))
            .all(txn)
            .await
            .store()?
            .into_iter()
            .map(|g| g.id)
            .collect();
        for chunk in group_ids.chunks(CHUNK) {
            group_members::Entity::delete_many()
                .filter(group_members::Column::UserId.eq(uid))
                .filter(group_members::Column::GroupId.is_in(chunk.to_vec()))
                .exec(txn)
                .await
                .store()?;
        }
        let collection_ids: Vec<Uuid> = collections::Entity::find()
            .filter(collections::Column::SpaceId.eq(place.space_id))
            .all(txn)
            .await
            .store()?
            .into_iter()
            .map(|c| c.id)
            .collect();
        for chunk in collection_ids.chunks(CHUNK) {
            collection_keys::Entity::delete_many()
                .filter(collection_keys::Column::UserId.eq(uid))
                .filter(collection_keys::Column::CollectionId.is_in(chunk.to_vec()))
                .exec(txn)
                .await
                .store()?;
            collection_grants::Entity::delete_many()
                .filter(
                    collection_grants::Column::GranteeType.eq(collection_grants::GRANTEE_MEMBER),
                )
                .filter(collection_grants::Column::GranteeId.eq(uid))
                .filter(collection_grants::Column::CollectionId.is_in(chunk.to_vec()))
                .exec(txn)
                .await
                .store()?;
        }
        space_recovery::Entity::delete_many()
            .filter(space_recovery::Column::SpaceId.eq(place.space_id))
            .filter(space_recovery::Column::UserId.eq(uid))
            .exec(txn)
            .await
            .store()?;
        members::Entity::delete_many()
            .filter(members::Column::SpaceId.eq(place.space_id))
            .filter(members::Column::UserId.eq(uid))
            .exec(txn)
            .await
            .store()?;
        out.space_memberships += 1;
    }

    // The Sends go in this transaction, so a refused or failed erasure keeps them.
    let theirs = sends::Entity::find()
        .filter(sends::Column::OwnerId.eq(uid))
        .all(txn)
        .await
        .store()?;
    let blobs: Vec<BlobId> = theirs
        .iter()
        .filter_map(|send| send.file_blob_id)
        .map(BlobId::from_uuid)
        .collect();
    queue_blobs(txn, &blobs).await?;
    out.blobs.extend(blobs);
    out.sends = sends::Entity::delete_many()
        .filter(sends::Column::OwnerId.eq(uid))
        .exec(txn)
        .await
        .store()?
        .rows_affected;

    // The account's own vault.
    out.vault_held = vault_federation::Entity::find_by_id((i16::from(Owner::TYPE_USER), uid))
        .one(txn)
        .await
        .store()?
        .is_some();
    delete_owner_data(txn, i16::from(Owner::TYPE_USER), uid, me, &mut out).await?;

    // Sessions, devices and what hangs on them.
    let device_ids: Vec<Uuid> = devices::Entity::find()
        .filter(devices::Column::UserId.eq(uid))
        .all(txn)
        .await
        .store()?
        .into_iter()
        .map(|d| d.id)
        .collect();
    out.refresh_tokens = refresh_tokens::Entity::delete_many()
        .filter(refresh_tokens::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?
        .rows_affected;
    for chunk in device_ids.chunks(CHUNK) {
        device_key_copies::Entity::delete_many()
            .filter(device_key_copies::Column::DeviceId.is_in(chunk.to_vec()))
            .exec(txn)
            .await
            .store()?;
    }
    signed_out_devices::Entity::delete_many()
        .filter(signed_out_devices::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    out.devices = devices::Entity::delete_many()
        .filter(devices::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?
        .rows_affected;
    two_factor::Entity::delete_many()
        .filter(two_factor::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    two_factor_recovery::Entity::delete_many()
        .filter(two_factor_recovery::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    report_email_proofs::Entity::delete_many()
        .filter(report_email_proofs::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    report_quotas::Entity::delete_many()
        .filter(report_quotas::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    // The asks the account made as a space's manager go with it: nothing names who asked once
    // the account is gone.
    change_password_requests::Entity::delete_many()
        .filter(change_password_requests::Column::RequestedBy.eq(uid))
        .exec(txn)
        .await
        .store()?;
    second_step_attempts::Entity::delete_many()
        .filter(second_step_attempts::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    step_up_attempts::Entity::delete_many()
        .filter(step_up_attempts::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    auth_requests::Entity::delete_many()
        .filter(auth_requests::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    identities::Entity::delete_many()
        .filter(identities::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    // Emergency access the account gave, and what others gave it (by id or by its email).
    emergency_access::Entity::delete_many()
        .filter(
            Condition::any()
                .add(emergency_access::Column::GrantorId.eq(uid))
                .add(emergency_access::Column::GranteeId.eq(uid))
                .add(emergency_access::Column::GranteeEmail.eq(user.email.as_str())),
        )
        .exec(txn)
        .await
        .store()?;

    // Logs: the sign-in log goes; the event log stays, without name, email or address.
    out.sign_ins = sign_in_log::Entity::delete_many()
        .filter(sign_in_log::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?
        .rows_affected;
    pending_erasures::Entity::delete_by_id(uid)
        .exec(txn)
        .await
        .store()?;

    let mut needles = vec![user.email.as_str().to_owned()];
    if let Some(name) = user.name.as_deref().map(str::trim) {
        // A short name would match inside ordinary words.
        if name.chars().count() >= 3 {
            needles.push(name.to_owned());
        }
    }
    let mut mentioned = Condition::any().add(events::Column::Actor.eq(uid));
    for needle in &needles {
        mentioned = mentioned.add(events::Column::Target.contains(needle.as_str()));
    }
    let candidates = events::Entity::find()
        .filter(events::Column::Target.is_not_null())
        .filter(mentioned)
        .all(txn)
        .await
        .store()?;
    for row in candidates {
        let Some(new_target) = row.target.as_deref().and_then(|t| redact(t, &needles)) else {
            continue;
        };
        events::Entity::update_many()
            .col_expr(events::Column::Target, Expr::val(new_target))
            .filter(events::Column::Id.eq(row.id))
            .exec(txn)
            .await
            .store()?;
        out.events_scrubbed += 1;
    }
    let dropped = events::Entity::update_many()
        .col_expr(events::Column::Ip, Expr::cust("NULL"))
        .col_expr(events::Column::IpFull, Expr::cust("NULL"))
        .filter(events::Column::Actor.eq(uid))
        .filter(
            Condition::any()
                .add(events::Column::Ip.is_not_null())
                .add(events::Column::IpFull.is_not_null()),
        )
        .exec(txn)
        .await
        .store()?;
    out.events_scrubbed += dropped.rows_affected;

    crate::tables::account_bundles::Entity::delete_many()
        .filter(crate::tables::account_bundles::Column::UserId.eq(uid))
        .exec(txn)
        .await
        .store()?;
    users::Entity::delete_by_id(uid).exec(txn).await.store()?;
    Ok(out)
}

/// A replica's copy of a vault its home erased, in the caller's transaction: the vault's items and
/// everything that hangs on them, the offer, and, for a personal vault, the copied account (one
/// that lives here only for the vault; an account of this server is never touched). The attachment
/// files whose rows went are returned for the caller to delete. An event records it, with no name,
/// email or vault id.
pub(crate) async fn erase_replica_vault(
    txn: &DatabaseTransaction,
    me: ServerId,
    vault: Owner,
) -> Result<VaultErased, StoreError> {
    lock_meta(txn).await?;
    let (owner_type, owner_id) = owner_parts(vault);
    let copied = match vault {
        // A copy this server became the home of is an account of its own.
        Owner::User(user) => replicated_accounts::Entity::find_by_id(user.0)
            .one(txn)
            .await
            .store()?
            .is_some_and(|copy| copy.home != me.0),
        Owner::Space(_) => false,
    };
    // A personal vault whose account is not a copy is this server's own: its items are the
    // account's, and a new home (an admin here accepted its promotion) must not wipe them.
    if matches!(vault, Owner::User(_)) && !copied {
        // `Duplicate` is how the store says "this account is yours": the replica answers a refusal
        // the home takes as final (`kemlock_federation::erasure::ERASE_LOCAL_ACCOUNT`).
        return Err(StoreError::Duplicate);
    }
    let mut rows = ErasedRows::default();
    let mut accounts = 0;
    let account = if copied {
        users::Entity::find_by_id(owner_id).one(txn).await.store()?
    } else {
        None
    };
    match account {
        Some(model) => {
            // The copy is an account like any other as far as its rows go: devices, tokens, the
            // vault and the row itself.
            rows = erase_in(txn, &model.into_domain()?, me).await?;
            accounts = 1;
        }
        None => delete_owner_data(txn, owner_type, owner_id, me, &mut rows).await?,
    }
    if copied {
        // Its home erased it, held here or not: no record of a space brings it back.
        mark_account_erased(txn, owner_id, me.0).await?;
        replicated_accounts::Entity::delete_by_id(owner_id)
            .exec(txn)
            .await
            .store()?;
    }
    forget_replica_extras(txn, owner_type, owner_id).await?;
    Ok(VaultErased {
        items: rows.items,
        blobs: rows.blobs,
        accounts,
    })
}

/// The copy of a vault the server `home` stopped copying here, deleted in the caller's
/// transaction as an unpairing deletes it: a space whole, a personal vault with the account copy
/// that was here for it, and the account copies of `home` that were only here as members of this
/// space. An account that stays for another vault keeps its row. No account is remembered as
/// erased, so the vault can be copied here again. Nothing is deleted for the personal vault of an
/// account that lives here, while a version is held that `has` doesn't cover, or while the vault's
/// owner has a Send that was made here. The vault's row is read again under the lock: a promotion
/// since the caller read it stops this.
pub(crate) async fn withdraw_replica_vault(
    txn: &DatabaseTransaction,
    me: ServerId,
    vault: Owner,
    home: ServerId,
    epoch: u64,
    has: &VersionVector,
) -> Result<Withdrawal, StoreError> {
    lock_meta(txn).await?;
    let (owner_type, owner_id) = owner_parts(vault);
    let unchanged = vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?
        .is_some_and(|row| {
            row.home == home.0 && u64::try_from(row.epoch).is_ok_and(|held| held == epoch)
        });
    if !unchanged {
        return Ok(Withdrawal::Moved);
    }
    let mut rows = ErasedRows::default();
    let mut accounts = 0;
    let account = match vault {
        Owner::User(_) => users::Entity::find_by_id(owner_id).one(txn).await.store()?,
        Owner::Space(_) => None,
    };
    let copy = replicated_accounts::Entity::find_by_id(owner_id)
        .one(txn)
        .await
        .store()?
        .is_some_and(|copy| copy.home != me.0);
    if account.is_some() && !copy {
        return Ok(Withdrawal::OwnAccount);
    }
    if holds_uncovered(txn, vault, has).await? {
        return Ok(Withdrawal::Untaken);
    }
    if matches!(vault, Owner::User(_)) && holds_own_send(txn, owner_id).await? {
        return Ok(Withdrawal::Sends);
    }
    match vault {
        Owner::User(_) => {
            let member = members::Entity::find()
                .filter(members::Column::UserId.eq(owner_id))
                .one(txn)
                .await
                .store()?
                .is_some();
            match account {
                Some(model) if !member => {
                    rows = erase_in(txn, &model.into_domain()?, me).await?;
                    accounts = 1;
                    replicated_accounts::Entity::delete_by_id(owner_id)
                        .exec(txn)
                        .await
                        .store()?;
                }
                // Also a member of a space held here: the account stays for it, without the
                // Sends that came with this vault.
                _ => {
                    delete_owner_data(txn, owner_type, owner_id, me, &mut rows).await?;
                    drop_copied_sends(txn, owner_id, None, &mut rows).await?;
                    // Whoever still shares something of the account speaks for it now.
                    if copy {
                        rehome_copy(txn, UserId(owner_id), home, me).await?;
                    }
                }
            }
        }
        Owner::Space(space) => {
            let held: Vec<Uuid> = members::Entity::find()
                .filter(members::Column::SpaceId.eq(space.0))
                .all(txn)
                .await
                .store()?
                .into_iter()
                .map(|m| m.user_id)
                .collect();
            if spaces::Entity::find_by_id(space.0)
                .one(txn)
                .await
                .store()?
                .is_some()
            {
                delete_space(txn, space.0, me, &mut rows).await?;
            } else {
                delete_owner_data(txn, owner_type, owner_id, me, &mut rows).await?;
            }
            for user in held {
                let from_home = replicated_accounts::Entity::find_by_id(user)
                    .one(txn)
                    .await
                    .store()?
                    .is_some_and(|copy| copy.home == home.0);
                let needed = members::Entity::find()
                    .filter(members::Column::UserId.eq(user))
                    .one(txn)
                    .await
                    .store()?
                    .is_some()
                    || vault_federation::Entity::find_by_id((i16::from(Owner::TYPE_USER), user))
                        .one(txn)
                        .await
                        .store()?
                        .is_some();
                if !from_home {
                    continue;
                }
                // What the person saved here in a vault of their own goes nowhere else, so an
                // account that holds any of it stays when the space goes.
                if needed || holds_own_data(txn, user).await? {
                    rehome_copy(txn, UserId(user), home, me).await?;
                    continue;
                }
                if let Some(model) = users::Entity::find_by_id(user).one(txn).await.store()? {
                    let theirs = erase_in(txn, &model.into_domain()?, me).await?;
                    rows.items += theirs.items;
                    rows.blobs.extend(theirs.blobs);
                    accounts += 1;
                }
                replicated_accounts::Entity::delete_by_id(user)
                    .exec(txn)
                    .await
                    .store()?;
            }
        }
    }
    drop_withdrawals(txn, owner_type, owner_id).await?;
    forget_replica_extras(txn, owner_type, owner_id).await?;
    Ok(Withdrawal::Erased(VaultErased {
        items: rows.items,
        blobs: rows.blobs,
        accounts,
    }))
}

/// Whether the personal vault of `user` holds anything here: an item or one of its other
/// versions, an attachment or a Send. Ask only of a vault no other server copies here.
async fn holds_own_data(txn: &DatabaseTransaction, user: Uuid) -> Result<bool, StoreError> {
    let owner = Owner::User(UserId(user));
    let owner_type = i16::from(Owner::TYPE_USER);
    Ok(holds_uncovered(txn, owner, &VersionVector::new()).await?
        || attachments::Entity::find()
            .filter(attachments::Column::OwnerType.eq(owner_type))
            .filter(attachments::Column::OwnerId.eq(user))
            .one(txn)
            .await
            .store()?
            .is_some()
        || sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(user))
            .one(txn)
            .await
            .store()?
            .is_some())
}

/// Drops what is queued for other servers about a vault that leaves this one though nobody
/// deleted it here: those entries were withdrawals, and with its settings gone each would be
/// sent as an erasure. Only for such a vault: the erasures of one deleted here must stay.
pub(super) async fn drop_withdrawals(
    txn: &DatabaseTransaction,
    owner_type: i16,
    owner_id: Uuid,
) -> Result<(), StoreError> {
    federation_erasures::Entity::delete_many()
        .filter(federation_erasures::Column::OwnerType.eq(owner_type))
        .filter(federation_erasures::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Deletes the Sends of `user` that were copied here, from `from` or from any server, so their
/// links stop opening. A Send made here stays.
pub(super) async fn drop_copied_sends(
    txn: &DatabaseTransaction,
    user: Uuid,
    from: Option<ServerId>,
    out: &mut ErasedRows,
) -> Result<(), StoreError> {
    let held = sends::Entity::find()
        .filter(sends::Column::OwnerId.eq(user))
        .all(txn)
        .await
        .store()?;
    let mut blobs = Vec::new();
    for send in held {
        let copied = federation_replicated_sends::Entity::find_by_id(send.id)
            .one(txn)
            .await
            .store()?
            .is_some_and(|mark| from.is_none_or(|from| mark.from_server == from.0));
        if !copied {
            continue;
        }
        federation_replicated_sends::Entity::delete_by_id(send.id)
            .exec(txn)
            .await
            .store()?;
        sends::Entity::delete_by_id(send.id)
            .exec(txn)
            .await
            .store()?;
        blobs.extend(send.file_blob_id.map(BlobId::from_uuid));
    }
    queue_blobs(txn, &blobs).await?;
    out.blobs.extend(blobs);
    Ok(())
}

/// Whether `user` has a Send that was made on this server: one that no other server copied here.
async fn holds_own_send(txn: &DatabaseTransaction, user: Uuid) -> Result<bool, StoreError> {
    let sends = sends::Entity::find()
        .filter(sends::Column::OwnerId.eq(user))
        .all(txn)
        .await
        .store()?;
    for send in sends {
        if federation_replicated_sends::Entity::find_by_id(send.id)
            .one(txn)
            .await
            .store()?
            .is_none()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What federation keeps beside a replica's copy of a vault, and the event that says it went.
async fn forget_replica_extras(
    txn: &DatabaseTransaction,
    owner_type: i16,
    owner_id: Uuid,
) -> Result<(), StoreError> {
    // What federation keeps beside the vault's items: the event log copies the peers sent.
    peer_events::Entity::delete_many()
        .filter(peer_events::Column::OwnerType.eq(owner_type))
        .filter(peer_events::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    vault_offers::Entity::delete_by_id((owner_type, owner_id))
        .exec(txn)
        .await
        .store()?;
    vault_rank_pins::Entity::delete_by_id((owner_type, owner_id))
        .exec(txn)
        .await
        .store()?;
    peer_blob_cursors::Entity::delete_many()
        .filter(peer_blob_cursors::Column::OwnerType.eq(owner_type))
        .filter(peer_blob_cursors::Column::OwnerId.eq(owner_id))
        .exec(txn)
        .await
        .store()?;
    events::Entity::insert(events::active_with_ip(
        Event {
            actor: None,
            device: None,
            action: "federation.vault_erased",
            target: None,
            at: OffsetDateTime::now_utc(),
        },
        None,
    ))
    .exec(txn)
    .await
    .store()?;
    Ok(())
}

/// What must still hold as an account is erased.
#[derive(Clone, Copy)]
enum When {
    Now,
    /// Its erasure is still scheduled for this time or earlier.
    Due(OffsetDateTime),
    /// No server but this peer speaks for the copy.
    StillOf(ServerId),
}

impl SqlStore {
    /// Erases an account in one transaction. It refuses (`OWNER_REQUIRED`) while the account is
    /// the only owner of a space that has other members.
    pub(super) async fn erase_account(&self, user: &User) -> Result<ErasedRows, StoreError> {
        self.erase_account_when(user, true, When::Now)
            .await?
            .ok_or(StoreError::NotFound)
    }

    /// Erases the account copy `user` of the unpaired `peer`, without the owner check: the peer's
    /// spaces go with the peer, and a copy that was the owner of a space with local members is
    /// the peer's to lose. `None`, and nothing erased, when another server speaks for it by now.
    pub(super) async fn erase_copy_of(
        &self,
        user: &User,
        peer: ServerId,
    ) -> Result<Option<ErasedRows>, StoreError> {
        self.erase_account_when(user, false, When::StillOf(peer))
            .await
    }

    /// Erases an account in one transaction, only while `when` still holds (`None` otherwise).
    /// It is read in the erasing transaction, after its locks: a scheduled erasure
    /// goes first, so a cancellation is either seen here or waits and finds nothing.
    async fn erase_account_when(
        &self,
        user: &User,
        check_owners: bool,
        when: When,
    ) -> Result<Option<ErasedRows>, StoreError> {
        // The spaces to lock, read outside the transaction: on MySQL a transaction reads, ever
        // after, what was there at its first plain read, which must come after the locks.
        let places = if self.writer().get_database_backend() == sea_orm::DbBackend::Sqlite {
            Vec::new()
        } else {
            members::Entity::find()
                .filter(members::Column::UserId.eq(user.id.0))
                .order_by_asc(members::Column::SpaceId)
                .all(self.reader())
                .await
                .store()?
        };
        let txn = self.writer().begin().await.store()?;
        // Always first, before any space row: every other write takes the two in this order.
        lock_meta(&txn).await?;
        // Then each space row (`FOR UPDATE`), as `write_changes_keeping_owner` does before it
        // counts owners: an owner who steps down at the same moment waits for this transaction,
        // or this one waits for theirs, so the two can't each see the other as the owner that
        // stays.
        for place in &places {
            spaces::Entity::find_by_id(place.space_id)
                .lock_exclusive()
                .one(&txn)
                .await
                .store()?;
        }
        if let When::StillOf(peer) = when {
            if own_home(&txn, user.id, peer).await?.is_some() {
                txn.rollback().await.store()?;
                return Ok(None);
            }
            if shared_elsewhere(&txn, user.id, peer).await?
                || holds_data_the_peer_never_had(&txn, user.id.0).await?
            {
                keep_copy(&txn, user.id, peer, self.origin()).await?;
                txn.commit().await.store()?;
                return Ok(None);
            }
        }
        if let When::Due(now) = when {
            let taken = pending_erasures::Entity::delete_many()
                .filter(pending_erasures::Column::UserId.eq(user.id.0))
                .filter(pending_erasures::Column::DueAt.lte(utc(now)))
                .exec(&txn)
                .await
                .store()?;
            if taken.rows_affected == 0 {
                txn.rollback().await.store()?;
                return Ok(None);
            }
        }
        let checked = if check_owners {
            match blocking(&txn, user.id.0).await {
                Ok(blocked) if blocked.is_empty() => erase_in(&txn, user, self.origin()).await,
                Ok(_) => Err(StoreError::Backend(OWNER_REQUIRED.to_owned())),
                Err(err) => Err(err),
            }
        } else {
            erase_in(&txn, user, self.origin()).await
        };
        let checked = match checked {
            // The removal of the peer it came from: what was to be withdrawn is not to be erased.
            Ok(rows) if matches!(when, When::StillOf(_)) => {
                drop_withdrawals(&txn, i16::from(Owner::TYPE_USER), user.id.0)
                    .await
                    .map(|()| rows)
            }
            // A person or an admin erased the account, not the removal of the peer it came from.
            Ok(rows) => mark_account_erased(&txn, user.id.0, self.origin().0)
                .await
                .map(|_| rows),
            other => other,
        };
        match checked {
            Ok(rows) => {
                txn.commit().await.store()?;
                Ok(Some(rows))
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed erasure failed");
                }
                Err(err)
            }
        }
    }
}

/// Whether the account copy `user` holds things in a personal vault no other server copies
/// here: the server its account came from never had them, so they don't go with it.
async fn holds_data_the_peer_never_had(
    txn: &DatabaseTransaction,
    user: Uuid,
) -> Result<bool, StoreError> {
    let copied = vault_federation::Entity::find_by_id((i16::from(Owner::TYPE_USER), user))
        .one(txn)
        .await
        .store()?
        .is_some();
    Ok(!copied && holds_own_data(txn, user).await?)
}

/// Whether no admin but `user` could sign in: none, or each disabled or due to be erased.
async fn no_other_admin<C: ConnectionTrait>(db: &C, user: Uuid) -> Result<bool, StoreError> {
    let others: Vec<Uuid> = users::Entity::find()
        .filter(users::Column::Role.eq(users::ROLE_ADMIN))
        .filter(users::Column::Id.ne(user))
        .all(db)
        .await
        .store()?
        .into_iter()
        .map(|row| row.id)
        .collect();
    let mut gone: HashSet<Uuid> = user_state::Entity::find()
        .filter(user_state::Column::UserId.is_in(others.clone()))
        .all(db)
        .await
        .store()?
        .into_iter()
        .map(|row| row.user_id)
        .collect();
    gone.extend(
        pending_erasures::Entity::find()
            .filter(pending_erasures::Column::UserId.is_in(others.clone()))
            .all(db)
            .await
            .store()?
            .into_iter()
            .map(|row| row.user_id),
    );
    Ok(others.iter().all(|id| gone.contains(id)))
}

impl AccountEraser for SqlStore {
    async fn blocking_spaces(&self, user: UserId) -> Result<Vec<SpaceId>, StoreError> {
        blocking(self.reader(), user.0).await
    }

    async fn is_last_admin(&self, user: UserId) -> Result<bool, StoreError> {
        no_other_admin(self.reader(), user.0).await
    }

    async fn queued_blobs(&self) -> Result<Vec<BlobId>, StoreError> {
        let db = self.reader();
        let queued: Vec<Uuid> = blob_deletions::Entity::find()
            .order_by_asc(blob_deletions::Column::QueuedAt)
            .limit(QUEUE_PAGE)
            .all(db)
            .await
            .store()?
            .into_iter()
            .map(|row| row.blob_id)
            .collect();
        // A file a row names again (a vault copied back from a peer) stays, and leaves the queue.
        let mut named: HashSet<Uuid> = HashSet::new();
        for chunk in queued.chunks(CHUNK) {
            named.extend(
                attachments::Entity::find()
                    .filter(attachments::Column::BlobId.is_in(chunk.to_vec()))
                    .all(db)
                    .await
                    .store()?
                    .into_iter()
                    .map(|row| row.blob_id),
            );
            named.extend(
                sends::Entity::find()
                    .filter(sends::Column::FileBlobId.is_in(chunk.to_vec()))
                    .all(db)
                    .await
                    .store()?
                    .into_iter()
                    .filter_map(|row| row.file_blob_id),
            );
        }
        for blob in &named {
            self.blob_deleted(BlobId::from_uuid(*blob)).await?;
        }
        Ok(queued
            .into_iter()
            .filter(|blob| !named.contains(blob))
            .map(BlobId::from_uuid)
            .collect())
    }

    async fn blob_deleted(&self, blob: BlobId) -> Result<(), StoreError> {
        blob_deletions::Entity::delete_by_id(blob.to_uuid())
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// The owners are checked again in the erasure's own transaction, under the spaces' row locks:
    /// the use case read them before, and a scheduled erasure runs long after it was asked for.
    async fn erase_user(&self, user: &User) -> Result<ErasedRows, StoreError> {
        self.erase_account(user).await
    }

    async fn erased_by_admin(&self, user: UserId, vault_held: bool) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        // A failure drops the transaction, which rolls it back.
        let_copy_return(&txn, user.0, vault_held).await?;
        txn.commit().await.store()
    }

    async fn erase_due_user(
        &self,
        user: &User,
        now: OffsetDateTime,
    ) -> Result<Option<ErasedRows>, StoreError> {
        self.erase_account_when(user, true, When::Due(now)).await
    }

    async fn schedule_erasure(
        &self,
        user: UserId,
        requested_at: OffsetDateTime,
        due: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = pending_erasures::ActiveModel {
            user_id: sea_orm::ActiveValue::Set(user.0),
            requested_at: sea_orm::ActiveValue::Set(utc(requested_at)),
            due_at: sea_orm::ActiveValue::Set(utc(due)),
        };
        let conflict = OnConflict::column(pending_erasures::Column::UserId)
            .update_columns([
                pending_erasures::Column::RequestedAt,
                pending_erasures::Column::DueAt,
            ])
            .to_owned();
        let txn = self.writer().begin().await.store()?;
        // The last admin is looked for where the schedule is written, one writer at a time, so
        // two admins who delete their accounts at once can't both see the other still standing.
        lock_meta(&txn).await?;
        let admin = users::Entity::find_by_id(user.0)
            .one(&txn)
            .await
            .store()?
            .is_some_and(|row| row.role == users::ROLE_ADMIN);
        if admin && no_other_admin(&txn, user.0).await? {
            txn.rollback().await.store()?;
            return Err(StoreError::Backend(
                kemlock_app::privacy::LAST_ADMIN.to_owned(),
            ));
        }
        let inserted = pending_erasures::Entity::insert(row)
            .on_conflict(conflict)
            .exec(&txn)
            .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => txn.commit().await.store(),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn scheduled_erasure(&self, user: UserId) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(pending_erasures::Entity::find_by_id(user.0)
            .one(self.reader())
            .await
            .store()?
            .map(|row| row.due_at))
    }

    async fn cancel_erasure(&self, user: UserId) -> Result<(), StoreError> {
        pending_erasures::Entity::delete_by_id(user.0)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn due_erasures(&self, now: OffsetDateTime) -> Result<Vec<UserId>, StoreError> {
        Ok(pending_erasures::Entity::find()
            .filter(pending_erasures::Column::DueAt.lte(utc(now)))
            .order_by_asc(pending_erasures::Column::DueAt)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| UserId(row.user_id))
            .collect())
    }
}

// ---------------------------------------------------------------------------------------------
// The retention job's deletes.

impl RetentionStore for SqlStore {
    async fn purge_events(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        Ok(events::Entity::delete_many()
            .filter(events::Column::At.lt(utc(before)))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected)
    }

    async fn purge_sign_ins(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        Ok(sign_in_log::Entity::delete_many()
            .filter(sign_in_log::Column::At.lt(utc(before)))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected)
    }

    async fn purge_refresh_tokens(
        &self,
        expired_before: OffsetDateTime,
        revoked_before: OffsetDateTime,
    ) -> Result<u64, StoreError> {
        let tokens = refresh_tokens::Entity::delete_many()
            .filter(refresh_tokens::Column::ExpiresAt.lt(utc(expired_before)))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        revoked_families::Entity::delete_many()
            .filter(revoked_families::Column::RevokedAt.lt(utc(revoked_before)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(tokens)
    }

    async fn drop_full_ips(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        let from_events = events::Entity::update_many()
            .col_expr(events::Column::IpFull, Expr::cust("NULL"))
            .filter(events::Column::IpFull.is_not_null())
            .filter(events::Column::At.lt(utc(before)))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        let from_sign_ins = sign_in_log::Entity::update_many()
            .col_expr(sign_in_log::Column::IpFull, Expr::cust("NULL"))
            .filter(sign_in_log::Column::IpFull.is_not_null())
            .filter(sign_in_log::Column::At.lt(utc(before)))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        Ok(from_events + from_sign_ins)
    }

    async fn purge_held_signups(&self, before: OffsetDateTime) -> Result<u64, StoreError> {
        // A week past the link's expiry, so a mail that came late, or verification turned back on,
        // doesn't cost anyone their account.
        let before = before - HELD_SIGNUP_GRACE;
        let expired = email_confirmations::Entity::find()
            .filter(email_confirmations::Column::ExpiresAt.lt(utc(before)))
            .all(self.writer())
            .await
            .store()?;
        let mut purged = 0u64;
        for hold in expired {
            let txn = self.writer().begin().await.store()?;
            let outcome = async {
                // Looked at again under the row's lock: the link may have been opened (the hold
                // is gone) or replaced (it runs again) since the list was read, and an account
                // that is confirmed now must never be erased here.
                let mut check = email_confirmations::Entity::find_by_id(hold.user_id)
                    .filter(email_confirmations::Column::ExpiresAt.lt(utc(before)));
                // SQLite has one writer and no row locks.
                if sea_orm::ConnectionTrait::get_database_backend(&txn)
                    != sea_orm::DbBackend::Sqlite
                {
                    check = check.lock_exclusive();
                }
                let still = check.one(&txn).await.store()?;
                if still.is_none() {
                    return Ok::<bool, StoreError>(false);
                }
                let Some(row) = users::Entity::find_by_id(hold.user_id)
                    .one(&txn)
                    .await
                    .store()?
                else {
                    return Ok(false);
                };
                let user = row.into_domain()?;
                // An account that holds anything has been used: verification was off, or it was
                // confirmed another way. It is never erased as a held signup.
                let (owner_type, owner_id) = owner_parts(kemlock_domain::Owner::User(user.id));
                let used = items::Entity::find()
                    .filter(items::Column::OwnerType.eq(owner_type))
                    .filter(items::Column::OwnerId.eq(owner_id))
                    .one(&txn)
                    .await
                    .store()?
                    .is_some();
                if used {
                    return Ok(false);
                }
                let rows = erase_in(&txn, &user, self.origin()).await?;
                if !rows.blobs.is_empty() {
                    // A held account can't have used its vault, so this should not happen.
                    tracing::warn!(
                        user = %user.id,
                        "a held signup had files; their rows went with it"
                    );
                }
                Ok(true)
            }
            .await;
            match outcome {
                Ok(erased) => {
                    txn.commit().await.store()?;
                    if erased {
                        purged += 1;
                    }
                }
                Err(err) => {
                    if let Err(rollback) = txn.rollback().await {
                        tracing::warn!(%rollback, "rollback after purging a held signup failed");
                    }
                    return Err(err);
                }
            }
        }
        Ok(purged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn needles(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn names_and_emails_are_replaced_whatever_their_case() {
        let n = needles(&["ada@example.org", "Ada Lovelace"]);
        assert_eq!(
            redact("invited ADA@Example.org as ada lovelace", &n),
            Some("invited [erased] as [erased]".to_owned())
        );
        assert_eq!(redact("item 123", &n), None);
    }

    #[test]
    fn a_needle_that_appears_in_the_marker_cannot_loop() {
        // "ed" is inside "[erased]": the replacement must not be searched again.
        assert_eq!(
            redact("ed met ed", &needles(&["ed"])),
            Some("[erased] met [erased]".to_owned())
        );
    }
}
