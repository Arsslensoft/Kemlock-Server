//! `FedAdminRepo`, `MemberStore`, `BlobSync`, `ErasureOutbox`, `VaultErasure` and `Leases` on
//! `SqlStore`: consent to a vault, the member accounts a replica keeps (copies without an OPAQUE
//! record), attachments as federation moves them, the erasures a home owes its replicas and a
//! replica's deletion of its copy, and the lease a replication job runs under.

use super::federation::{lock_meta, replace_peer_in, write_vault};
use super::privacy::{erase_replica_vault, withdraw_replica_vault};
use super::users::{insert_account, update_in};
use crate::convert::{corrupt, from_i64};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::attachments::{self, READY};
use crate::tables::devices;
use crate::tables::events;
use crate::tables::federation::{item_siblings, peers, vault_federation};
use crate::tables::federation_keys::peer_trusted_addresses;
use crate::tables::federation_wiring::{
    erased_accounts, federation_erasures, peer_acknowledgements, peer_blob_cursors,
    replicated_accounts, signed_out_devices, vault_offers,
};
use crate::tables::items::{self, owner_from, owner_parts};
use crate::tables::passkeys;
use crate::tables::settings;
use crate::tables::sso::identities;
use crate::tables::users;
use kemlock_app::manifests::{ManifestRepo, space_manifest_writer};
use kemlock_app::ports::{DeviceRepo, Event, StoreError, UserRepo};
use kemlock_app::spaces::SpaceRepo;
use kemlock_app::sso::{SignInMethods, SsoSettingsRepo};
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::spaces::MemberState;
use kemlock_domain::{
    Attachment, AttachmentId, BlobId, Device, DeviceId, Email, Item, ItemId, Owner, Role, ServerId,
    User, UserId, VersionVector,
};
use kemlock_federation::extra::{
    AccountStanding, Acknowledgement, BlobSync, ErasureOutbox, FedAdminRepo, Leases, MemberApply,
    MemberStore, OfferWrite, PendingErasure, PromotionMode, StoredOffer, VaultErased, VaultErasure,
    Withdrawal,
};
use kemlock_federation::home::{Policy, VaultFederation};
use kemlock_federation::insight::{MismatchRecord, PeerSecurityRecord, VaultInfo};
use kemlock_federation::members::{self, MemberAccount, MemberDevice, SignedOutDevice};
use kemlock_federation::ports::{Peer, ReplicaStore, VaultRepo};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, EntityTrait, QueryFilter, QueryOrder, QuerySelect,
    TransactionTrait,
};
use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;
use uuid::Uuid;

/// The setting `federation_promotion` as the console saves it, and the variable that overrides it.
const PROMOTION_SETTING: &str = "setting.federation_promotion";
/// Set once the stored member records of the kinds added since have been applied.
const RECORDS_REPLAYED_SETTING: &str = "federation_member_records_replayed";
const PROMOTION_ENV: &str = "KEMLOCK_FEDERATION_PROMOTION";

fn now_secs() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn from_secs(secs: i64, what: &str) -> Result<OffsetDateTime, StoreError> {
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| corrupt(what))
}

impl SqlStore {
    /// The server that speaks for the account `user`, when it is a copy kept here: the home of
    /// its federated personal vault (a promotion moves it, to this server too), and where there is
    /// none the server the copy came from. `None` for an account that began here.
    pub(super) async fn copy_home(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
        else {
            return Ok(None);
        };
        Ok(Some(
            match VaultRepo::get_vault(self, Owner::User(user)).await? {
                Some(vault) if vault.policy == Policy::Federated => vault.home,
                _ => ServerId(copy.home),
            },
        ))
    }

    /// Whether `user` is a copy another server speaks for. A copy this server became the home of
    /// is one of its own accounts.
    pub(super) async fn is_foreign_copy(&self, user: UserId) -> Result<bool, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(self.copy_home(user).await?.is_some_and(|home| home != me))
    }

    /// Whether this server's admin handed the personal vault of `user`, an account that began
    /// here, to `home`: the vault's row says `home` is its home and this server was one before.
    async fn handed_over(&self, user: UserId, home: ServerId) -> Result<bool, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(home != me
            && VaultRepo::get_vault(self, Owner::User(user))
                .await?
                .is_some_and(|vault| {
                    vault.policy == Policy::Federated
                        && vault.home == home
                        && vault.home_history.iter().any(|(_, was)| *was == me)
                }))
    }

    /// Takes what the new home of its vault says of an account that began here. The account stays
    /// this server's: its role, email and second step are its own, and nothing the home sends can
    /// sign anyone in here. A password record is kept only while the password it was made for is
    /// unchanged, and none is added. A device the home no longer lists goes, with its sessions. One
    /// it adds has not registered here, so it never signs in here by its key, this server home
    /// again or not ([`MemberStore::may_sign_in_by_key`]). An admin's account only ever loses
    /// devices, so that no other server can become an admin here.
    async fn follow_home(
        &self,
        current: User,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        let admin = current.is_admin();
        let mut changed = false;
        // What this server changed since the home last saw it stays.
        if !admin && account.updated_at >= current.updated_at.unix_timestamp() {
            let mut next = current.clone();
            next.name.clone_from(&account.name);
            next.kdf.clone_from(&account.kdf);
            next.wrapped_root_key.clone_from(&account.wrapped_root_key);
            next.public_bundle.clone_from(&account.public_bundle);
            next.bundle_signature.clone_from(&account.bundle_signature);
            next.sealed_private_keys
                .clone_from(&account.sealed_private_keys);
            next.key_version = account.key_version;
            next.updated_at = from_secs(account.updated_at, "a copied account's update time")?;
            if next.kdf != current.kdf
                || next.wrapped_root_key != current.wrapped_root_key
                || next.key_version != current.key_version
            {
                next.opaque_record = None;
            }
            if next != current {
                UserRepo::update(self, &next).await?;
                changed = true;
            }
        }
        let held = DeviceRepo::list(self, account.id).await?;
        let wanted: HashSet<DeviceId> = account.devices.iter().map(|d| d.id).collect();
        for device in &held {
            if !wanted.contains(&device.id) {
                DeviceRepo::remove(self, device.id).await?;
                changed = true;
            }
        }
        for registration in account.devices.iter().filter(|_| !admin) {
            if DeviceRepo::get(self, registration.id).await?.is_some() {
                continue;
            }
            let created_at = from_secs(registration.created_at, "a copied device's creation time")?;
            DeviceRepo::upsert(
                self,
                &Device {
                    id: registration.id,
                    user: account.id,
                    name: registration.name.clone(),
                    kind: registration.kind,
                    dpop_jkt: registration.dpop_jkt.clone(),
                    created_at,
                    last_seen_at: created_at,
                },
            )
            .await?;
            changed = true;
        }
        Ok(if changed {
            MemberApply::Applied
        } else {
            MemberApply::Unchanged
        })
    }
}

/// Adds `addresses` to the ones this server's admin trusts for `peer`.
pub(super) async fn trust_addresses_in(
    db: &impl ConnectionTrait,
    peer: ServerId,
    addresses: &[String],
) -> Result<(), StoreError> {
    for address in addresses {
        let address = address.trim();
        // The column is a key, so it has a length; a longer address is never trusted.
        if address.is_empty() || address.len() > 512 {
            continue;
        }
        let inserted =
            peer_trusted_addresses::Entity::insert(peer_trusted_addresses::ActiveModel {
                peer: Set(peer.0),
                address: Set(address.to_owned()),
            })
            // Already trusted: a failed insert would end a PostgreSQL transaction.
            .on_conflict(
                OnConflict::columns([
                    peer_trusted_addresses::Column::Peer,
                    peer_trusted_addresses::Column::Address,
                ])
                .do_nothing_on([
                    peer_trusted_addresses::Column::Peer,
                    peer_trusted_addresses::Column::Address,
                ])
                .to_owned(),
            )
            .exec(db)
            .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => {}
            Err(err) => return Err(map_db(err)),
        }
    }
    Ok(())
}

/// Replaces what a peer says of itself.
pub(super) async fn update_descriptor_in(
    db: &impl ConnectionTrait,
    peer: ServerId,
    operator: &str,
    addresses: &[String],
    suites: &[String],
) -> Result<(), StoreError> {
    peers::Entity::update_many()
        .col_expr(
            peers::Column::Operator,
            Expr::value(operator.chars().take(128).collect::<String>()),
        )
        .col_expr(peers::Column::Addresses, Expr::value(addresses.join("\n")))
        .col_expr(peers::Column::Suites, Expr::value(suites.join("\n")))
        .filter(peers::Column::Id.eq(peer.0))
        .exec(db)
        .await
        .store()?;
    Ok(())
}

/// Adds or replaces the offer of a vault.
async fn write_offer(db: &impl ConnectionTrait, offer: &StoredOffer) -> Result<(), StoreError> {
    let row = vault_offers::active(offer)?;
    let (owner_type, owner_id) = owner_parts(offer.vault);
    let exists = vault_offers::Entity::find_by_id((owner_type, owner_id))
        .one(db)
        .await
        .store()?
        .is_some();
    if exists {
        vault_offers::Entity::update_many()
            .set(vault_offers::ActiveModel {
                owner_type: NotSet,
                owner_id: NotSet,
                ..row
            })
            .filter(vault_offers::Column::OwnerType.eq(owner_type))
            .filter(vault_offers::Column::OwnerId.eq(owner_id))
            .exec(db)
            .await
            .store()?;
    } else {
        vault_offers::Entity::insert(row).exec(db).await.store()?;
    }
    Ok(())
}

impl FedAdminRepo for SqlStore {
    async fn no_way_in(&self, user: UserId) -> Result<bool, StoreError> {
        // An account that isn't here at all has no way in either.
        let Some(account) = UserRepo::by_id(self, user).await? else {
            return Ok(true);
        };
        if account.opaque_record.is_some() {
            return Ok(false);
        }
        let linked = identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .all(self.reader())
            .await
            .store()?;
        // A copy's devices sign in by their keys once it is promoted; an account that began here
        // admits only the ones that registered here, and none once single sign-on is linked
        // (`may_sign_in_by_key`).
        let copy = MemberStore::is_replica_account(self, user).await?;
        let device = devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .any(|row| {
                row.dpop_jkt.is_some()
                    && (copy || (linked.is_empty() && row.registered_jkt == row.dpop_jkt))
            });
        if device {
            return Ok(false);
        }
        let passkey = passkeys::Entity::find()
            .filter(passkeys::Column::UserId.eq(user.0))
            .one(self.reader())
            .await
            .store()?;
        if passkey.is_some() {
            return Ok(false);
        }
        // A link lets nobody in unless its provider is the one set up, and the sign-in page
        // offers it for this address.
        let Some(provider) = SsoSettingsRepo::sso_settings(self).await? else {
            return Ok(true);
        };
        if !linked.iter().any(|link| provider.is_issuer(&link.issuer)) {
            return Ok(true);
        }
        let offered = SignInMethods {
            repos: self.clone(),
        }
        .offers_sso(account.email.as_str())
        .await
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(!offered)
    }

    async fn trusted_addresses(&self, peer: ServerId) -> Result<Vec<String>, StoreError> {
        Ok(peer_trusted_addresses::Entity::find()
            .filter(peer_trusted_addresses::Column::Peer.eq(peer.0))
            .order_by_asc(peer_trusted_addresses::Column::Address)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| row.address)
            .collect())
    }

    async fn pin_pairing(
        &self,
        peer: &Peer,
        trusted: Option<&str>,
        acknowledgement: Option<&Acknowledgement>,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            replace_peer_in(&txn, peer).await?;
            // The column is a key, so it has a length; a longer address is never trusted.
            if let Some(address) = trusted
                .map(str::trim)
                .filter(|a| !a.is_empty() && a.len() <= 512)
            {
                let held = peer_trusted_addresses::Entity::find()
                    .filter(peer_trusted_addresses::Column::Peer.eq(peer.id.0))
                    .filter(peer_trusted_addresses::Column::Address.eq(address))
                    .one(&txn)
                    .await
                    .store()?;
                if held.is_none() {
                    peer_trusted_addresses::Entity::insert(peer_trusted_addresses::ActiveModel {
                        peer: Set(peer.id.0),
                        address: Set(address.to_owned()),
                    })
                    .exec(&txn)
                    .await
                    .store()?;
                }
            }
            if let Some(ack) = acknowledgement {
                peer_acknowledgements::Entity::insert(peer_acknowledgements::active(
                    peer.id.0, ack,
                )?)
                .exec(&txn)
                .await
                .store()?;
            }
            Ok::<(), StoreError>(())
        }
        .await;
        match outcome {
            Ok(()) => txn.commit().await.store(),
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed pairing write failed");
                }
                Err(err)
            }
        }
    }

    async fn trust_addresses(
        &self,
        peer: ServerId,
        addresses: &[String],
    ) -> Result<(), StoreError> {
        trust_addresses_in(self.writer(), peer, addresses).await
    }

    async fn promotion_mode(&self) -> Result<PromotionMode, StoreError> {
        // The server's layered value (environment, `kemlock.toml`, saved) when it gave one.
        if let Some(value) = self.overlaid_setting("federation_promotion") {
            return Ok(PromotionMode::parse(&value));
        }
        // The environment, then what the console saved, then `hold`: anything but `auto` holds.
        if let Ok(value) = std::env::var(PROMOTION_ENV)
            && !value.trim().is_empty()
        {
            return Ok(PromotionMode::parse(&value));
        }
        let saved = settings::Entity::find_by_id(PROMOTION_SETTING.to_owned())
            .one(self.reader())
            .await
            .store()?;
        Ok(saved.map_or(PromotionMode::Hold, |row| PromotionMode::parse(&row.value)))
    }

    async fn update_peer_descriptor(
        &self,
        peer: ServerId,
        operator: &str,
        addresses: &[String],
        suites: &[String],
    ) -> Result<(), StoreError> {
        update_descriptor_in(self.writer(), peer, operator, addresses, suites).await
    }

    async fn put_acknowledgement(
        &self,
        peer: ServerId,
        ack: &Acknowledgement,
    ) -> Result<(), StoreError> {
        let conflict = OnConflict::column(peer_acknowledgements::Column::Peer)
            .update_columns([
                peer_acknowledgements::Column::Metadata,
                peer_acknowledgements::Column::Deletion,
                peer_acknowledgements::Column::CrossBorder,
                peer_acknowledgements::Column::AcknowledgedBy,
                peer_acknowledgements::Column::AcknowledgedAt,
            ])
            .to_owned();
        let inserted =
            peer_acknowledgements::Entity::insert(peer_acknowledgements::active(peer.0, ack)?)
                .on_conflict(conflict)
                .exec(self.writer())
                .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn acknowledgement(&self, peer: ServerId) -> Result<Option<Acknowledgement>, StoreError> {
        peer_acknowledgements::Entity::find_by_id(peer.0)
            .one(self.reader())
            .await
            .store()?
            .map(peer_acknowledgements::Model::into_domain)
            .transpose()
    }

    async fn put_offer(&self, offer: &StoredOffer) -> Result<(), StoreError> {
        write_offer(self.writer(), offer).await
    }

    async fn accept_stored_offer(
        &self,
        read: &StoredOffer,
        accepted: &StoredOffer,
        vault: &VaultFederation,
    ) -> Result<OfferWrite, StoreError> {
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        // The row is held until the commit, so another offer can't slip in behind the check.
        let held = vault_offers::Entity::find_by_id(owner_parts(read.vault))
            .lock_exclusive()
            .one(&txn)
            .await
            .store()?
            .map(vault_offers::Model::into_domain)
            .transpose()?;
        if held.as_ref() != Some(read) {
            return Ok(OfferWrite::Changed);
        }
        let now = vault_federation::Entity::find_by_id(owner_parts(read.vault))
            .lock_exclusive()
            .one(&txn)
            .await
            .store()?
            .map(vault_federation::Model::into_domain)
            .transpose()?;
        if now.as_ref().is_some_and(|now| now.supersedes(vault)) {
            return Ok(OfferWrite::Changed);
        }
        // Read under the lock: the account may have been kept since the offer was read. Accepting
        // would hand an account this server speaks for to whoever offered it.
        if let Owner::User(user) = vault.owner
            && let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
                .one(&txn)
                .await
                .store()?
        {
            let speaks = match &now {
                Some(now) if now.policy == Policy::Federated => now.home,
                _ => ServerId(copy.home),
            };
            if speaks == ReplicaStore::server_id(self) {
                return Ok(OfferWrite::SpokenForHere);
            }
        }
        write_vault(&txn, vault).await?;
        write_offer(&txn, accepted).await?;
        // The admin accepting a person's own vault lets a copy they erased come back.
        if let Owner::User(user) = vault.owner {
            erased_accounts::Entity::delete_many()
                .filter(erased_accounts::Column::UserId.eq(user.0))
                .filter(erased_accounts::Column::Returnable.eq(true))
                .exec(&txn)
                .await
                .store()?;
        }
        txn.commit().await.store()?;
        Ok(OfferWrite::Written)
    }

    async fn offer(&self, vault: Owner) -> Result<Option<StoredOffer>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        vault_offers::Entity::find_by_id((owner_type, owner_id))
            .one(self.reader())
            .await
            .store()?
            .map(vault_offers::Model::into_domain)
            .transpose()
    }

    async fn delete_offer(&self, vault: Owner) -> Result<(), StoreError> {
        vault_offers::Entity::delete_by_id(owner_parts(vault))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn list_offers(&self) -> Result<Vec<StoredOffer>, StoreError> {
        vault_offers::Entity::find()
            .order_by_asc(vault_offers::Column::ReceivedAt)
            .order_by_asc(vault_offers::Column::OwnerId)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(vault_offers::Model::into_domain)
            .collect()
    }

    async fn owns_vault(&self, vault: Owner) -> Result<bool, StoreError> {
        match vault {
            Owner::User(user) => {
                if UserRepo::by_id(self, user).await?.is_none() {
                    return Ok(false);
                }
                Ok(!self.is_foreign_copy(user).await?)
            }
            Owner::Space(space) => Ok(SpaceRepo::load(self, space).await?.is_some()),
        }
    }

    async fn siblings_of_owners(&self, owners: &[Owner]) -> Result<Vec<Item>, StoreError> {
        if owners.is_empty() {
            return Ok(Vec::new());
        }
        let mut any = Condition::any();
        for owner in owners {
            let (owner_type, owner_id) = owner_parts(*owner);
            any = any.add(
                Condition::all()
                    .add(item_siblings::Column::OwnerType.eq(owner_type))
                    .add(item_siblings::Column::OwnerId.eq(owner_id)),
            );
        }
        item_siblings::Entity::find()
            .filter(any)
            .order_by_asc(item_siblings::Column::ItemId)
            .order_by_asc(item_siblings::Column::Origin)
            .order_by_asc(item_siblings::Column::Seq)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(item_siblings::Model::into_item)
            .collect()
    }

    async fn items_with_siblings(&self, owner: Owner) -> Result<Vec<ItemId>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        let ids: Vec<Uuid> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .filter(item_siblings::Column::OwnerType.eq(owner_type))
            .filter(item_siblings::Column::OwnerId.eq(owner_id))
            .group_by(item_siblings::Column::ItemId)
            .into_tuple::<Uuid>()
            .all(self.reader())
            .await
            .store()?;
        Ok(ids.into_iter().map(ItemId).collect())
    }

    async fn local_vaults(&self) -> Result<Vec<VaultInfo>, StoreError> {
        self.insight_local_vaults().await
    }

    async fn vault_info(&self, vault: Owner) -> Result<Option<VaultInfo>, StoreError> {
        self.insight_vault_info(vault).await
    }

    async fn newest_change_from(
        &self,
        vault: Owner,
        origin: ServerId,
    ) -> Result<Option<u64>, StoreError> {
        self.insight_newest_change(vault, origin).await
    }

    async fn put_peer_security(&self, record: &PeerSecurityRecord) -> Result<(), StoreError> {
        self.insight_put_security(record).await
    }

    async fn peer_security(
        &self,
        peer: ServerId,
    ) -> Result<Option<PeerSecurityRecord>, StoreError> {
        self.insight_security(peer).await
    }

    async fn put_mismatch(&self, record: &MismatchRecord) -> Result<(), StoreError> {
        self.insight_put_mismatch(record).await
    }

    async fn mismatch(&self, peer: ServerId) -> Result<Option<MismatchRecord>, StoreError> {
        self.insight_mismatch(peer).await
    }
}

/// When each past bundle of a copied account began, with when the current one did: a version began
/// when the one before it ended (the first, when the account was made).
fn past_bundle_starts(account: &MemberAccount) -> Result<Vec<OffsetDateTime>, StoreError> {
    let mut began = account.created_at;
    let mut starts = Vec::with_capacity(account.past_bundles.len() + 1);
    for past in &account.past_bundles {
        starts.push(from_secs(began, "a past bundle's start")?);
        began = past.superseded_at;
    }
    if !account.past_bundles.is_empty() {
        starts.push(from_secs(began, "a bundle's start")?);
    }
    Ok(starts)
}

/// What the account signed under its earlier keys is checked against these, and not after the home
/// says it replaced them: each is kept as of when it began (`starts`, from
/// [`past_bundle_starts`]), and the current one too.
async fn record_past_bundles<C: ConnectionTrait>(
    conn: &C,
    account: &MemberAccount,
    starts: Vec<OffsetDateTime>,
) -> Result<(), StoreError> {
    for (past, start) in account.past_bundles.iter().zip(&starts) {
        crate::tables::account_bundles::record(
            conn,
            account.id.0,
            i64::from(past.key_version),
            &past.public_bundle,
            &past.bundle_signature,
            *start,
        )
        .await?;
    }
    if let Some(start) = starts.get(account.past_bundles.len()) {
        crate::tables::account_bundles::set_recorded_at(
            conn,
            account.id.0,
            i64::from(account.key_version),
            *start,
        )
        .await?;
    }
    Ok(())
}

/// The user an account copy describes, given the account it replaces (if any).
fn user_of(account: &MemberAccount, existing: Option<&User>) -> Result<User, StoreError> {
    Ok(User {
        id: account.id,
        email: Email::parse(&account.email).map_err(|_| corrupt("a copied account's email"))?,
        name: account.name.clone(),
        // A copy is never an admin here: roles are this server's own.
        role: Role::User,
        kdf: account.kdf.clone(),
        // No password secret is shared: the copy signs in with its device keys.
        opaque_record: None,
        wrapped_root_key: account.wrapped_root_key.clone(),
        public_bundle: account.public_bundle.clone(),
        bundle_signature: account.bundle_signature.clone(),
        sealed_private_keys: account.sealed_private_keys.clone(),
        key_version: account.key_version,
        security_stamp: existing.map_or_else(Uuid::new_v4, |u| u.security_stamp),
        created_at: from_secs(account.created_at, "a copied account's creation time")?,
        updated_at: from_secs(account.updated_at, "a copied account's update time")?,
    })
}

async fn account_erased<C: sea_orm::ConnectionTrait>(
    db: &C,
    user: UserId,
) -> Result<Option<erased_accounts::Model>, StoreError> {
    erased_accounts::Entity::find_by_id(user.0)
        .one(db)
        .await
        .store()
}

/// Logs the first record dropped for an erased account, and no other, with nothing that says
/// whose it was.
async fn report_dropped(
    db: &sea_orm::DatabaseConnection,
    mark: &erased_accounts::Model,
) -> Result<(), StoreError> {
    if mark.reported {
        return Ok(());
    }
    let first = erased_accounts::Entity::update_many()
        .col_expr(erased_accounts::Column::Reported, Expr::value(true))
        .filter(erased_accounts::Column::UserId.eq(mark.user_id))
        .filter(erased_accounts::Column::Reported.eq(false))
        .exec(db)
        .await
        .store()?
        .rows_affected
        == 1;
    if first && mark.returnable {
        tracing::warn!(
            "a record of a copied account an admin erased here was dropped: accepting that person's own vault from their server again brings the copy back"
        );
    } else if first {
        tracing::warn!("a record of an account erased here was dropped");
    }
    Ok(())
}

impl MemberStore for SqlStore {
    async fn latest_manifest(&self, vault: Owner) -> Result<Option<SignedManifest>, StoreError> {
        ManifestRepo::manifest(self, vault).await
    }

    async fn signer_bundle(&self, user: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(UserRepo::by_id(self, user)
            .await?
            .map(|account| account.public_bundle)
            .filter(|bundle| !bundle.is_empty()))
    }

    async fn keep_manifest(&self, manifest: &SignedManifest) -> Result<bool, StoreError> {
        ManifestRepo::put_manifest(self, manifest).await
    }

    async fn may_sign_manifest(&self, vault: Owner, user: UserId) -> Result<bool, StoreError> {
        match vault {
            Owner::User(owner) => Ok(owner == user && UserRepo::by_id(self, user).await?.is_some()),
            Owner::Space(space) => {
                let Some(state) = SpaceRepo::load(self, space).await? else {
                    return Ok(false);
                };
                let by_chain = SpaceRepo::chain_confirmed_members(self, space).await?;
                Ok(space_manifest_writer(&state, by_chain.as_ref(), user).is_ok())
            }
        }
    }

    async fn item_revisions(&self, vault: Owner) -> Result<HashMap<ItemId, u64>, StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let heads: Vec<(Uuid, i64)> = items::Entity::find()
            .select_only()
            .column(items::Column::Id)
            .column(items::Column::Revision)
            .filter(items::Column::OwnerType.eq(owner_type))
            .filter(items::Column::OwnerId.eq(owner_id))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let siblings: Vec<(Uuid, i64)> = item_siblings::Entity::find()
            .select_only()
            .column(item_siblings::Column::ItemId)
            .column(item_siblings::Column::Revision)
            .filter(item_siblings::Column::OwnerType.eq(owner_type))
            .filter(item_siblings::Column::OwnerId.eq(owner_id))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        let mut revisions: HashMap<ItemId, u64> = HashMap::new();
        for (id, revision) in heads.into_iter().chain(siblings) {
            let revision = from_i64(revision, "revision")?;
            let held = revisions.entry(ItemId(id)).or_default();
            *held = (*held).max(revision);
        }
        Ok(revisions)
    }

    async fn member_ids(&self, vault: Owner) -> Result<Vec<UserId>, StoreError> {
        match vault {
            Owner::User(user) => Ok(UserRepo::by_id(self, user)
                .await?
                .map(|u| vec![u.id])
                .unwrap_or_default()),
            Owner::Space(space) => Ok(SpaceRepo::load(self, space)
                .await?
                .map(|state| {
                    state
                        .members
                        .iter()
                        .filter(|m| m.state == MemberState::Confirmed)
                        .map(|m| m.user)
                        .collect()
                })
                .unwrap_or_default()),
        }
    }

    async fn writer_may_edit(
        &self,
        vault: Owner,
        user: UserId,
        collection: kemlock_domain::spaces::CollectionId,
        made_secs: u64,
    ) -> Result<Option<bool>, StoreError> {
        let Owner::Space(space) = vault else {
            return Ok(Some(false));
        };
        let Some(state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        if state.collection(collection).is_none() {
            return Ok(None);
        }
        let Some(member) = state.members.iter().find(|m| m.user == user) else {
            return Ok(Some(false));
        };
        Ok(Some(match member.state {
            MemberState::Confirmed => state.access(user, collection).is_some_and(|a| a.edit),
            // Taken out since: what they signed before is theirs, and only where they could edit
            // (their grants stay with the row) and only up to when they were taken out.
            MemberState::Revoked => {
                member.revoked_at.is_some_and(|at| {
                    let until = u64::try_from(at.unix_timestamp())
                        .unwrap_or(0)
                        .saturating_add(kemlock_federation::extra::WRITE_SKEW_SECS);
                    made_secs <= until
                }) && state.access(user, collection).is_some_and(|a| a.edit)
            }
            _ => false,
        }))
    }

    async fn space_has_collection(
        &self,
        vault: Owner,
        collection: kemlock_domain::spaces::CollectionId,
    ) -> Result<Option<bool>, StoreError> {
        let Owner::Space(space) = vault else {
            return Ok(Some(false));
        };
        let Some(state) = SpaceRepo::load(self, space).await? else {
            return Ok(None);
        };
        if state.collection(collection).is_some() {
            return Ok(Some(true));
        }
        // Another space's collection is a refusal; one nobody here holds yet may still arrive.
        let elsewhere = crate::tables::space_tables::collections::Entity::find_by_id(collection.0)
            .one(self.reader())
            .await
            .store()?
            .is_some();
        Ok(if elsewhere { Some(false) } else { None })
    }

    async fn writer_ids(&self, vault: Owner) -> Result<Vec<UserId>, StoreError> {
        match vault {
            Owner::User(_) => MemberStore::member_ids(self, vault).await,
            // A member who was taken out keeps their row, and what they wrote before is theirs.
            Owner::Space(space) => Ok(SpaceRepo::load(self, space)
                .await?
                .map(|state| {
                    state
                        .members
                        .iter()
                        .filter(|m| {
                            matches!(m.state, MemberState::Confirmed | MemberState::Revoked)
                        })
                        .map(|m| m.user)
                        .collect()
                })
                .unwrap_or_default()),
        }
    }

    async fn writer_bundle_retired_at(
        &self,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<i64>, StoreError> {
        UserRepo::bundle_retired_at(self, user, key_version).await
    }

    async fn writer_bundle(
        &self,
        user: UserId,
        key_version: u32,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(UserRepo::bundle_at(self, user, key_version)
            .await?
            .map(|b| b.public_bundle))
    }

    async fn member_account(&self, user: UserId) -> Result<Option<MemberAccount>, StoreError> {
        if self.is_foreign_copy(user).await? {
            return Ok(None);
        }
        self.account_as_published(user).await
    }

    async fn copied_account(
        &self,
        user: UserId,
    ) -> Result<Option<(ServerId, MemberAccount)>, StoreError> {
        let me = ReplicaStore::server_id(self);
        // The marker of a copy whose personal vault is federated here names that vault's home.
        let Some(copy) = self.copy_row(user).await?.filter(|copy| copy.home != me.0) else {
            return Ok(None);
        };
        Ok(self
            .account_as_published(user)
            .await?
            .map(|account| (ServerId(copy.home), account)))
    }

    async fn signed_out_devices(
        &self,
        user: UserId,
        limit: usize,
    ) -> Result<Vec<SignedOutDevice>, StoreError> {
        let held: HashSet<DeviceId> = DeviceRepo::list(self, user)
            .await?
            .into_iter()
            .map(|d| d.id)
            .collect();
        // The rows of devices registered again are left out, so that many more are read.
        let read = u64::try_from(limit.saturating_add(held.len())).unwrap_or(u64::MAX);
        Ok(signed_out_devices::Entity::find()
            .filter(signed_out_devices::Column::UserId.eq(user.0))
            .order_by_desc(signed_out_devices::Column::RemovedAt)
            .order_by_desc(signed_out_devices::Column::DeviceId)
            .limit(read)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| SignedOutDevice {
                id: DeviceId(row.device_id),
                registered_at: row.registered_at,
                jkt: row.jkt,
            })
            .filter(|d| !held.contains(&d.id))
            .take(limit)
            .collect())
    }

    async fn sign_out_copied_devices(
        &self,
        signer: ServerId,
        user: UserId,
        vouched: &[ServerId],
        devices: &[SignedOutDevice],
    ) -> Result<u64, StoreError> {
        let me = ReplicaStore::server_id(self);
        // Only a copy.
        let Some(copy) = self.copy_row(user).await? else {
            return Ok(0);
        };
        // Kept and still waiting for an admin: the server it was kept from may go on signing its
        // devices out, and nothing else. A device signed out there must not go on signing in here.
        if !(copy.home == me.0 && copy.origin == Some(signer.0)) {
            // Not one this server speaks for.
            if copy.home == me.0 {
                return Ok(0);
            }
            // A space's home has no say over an account whose personal vault is federated here.
            // Over any other, only when it speaks for the copy itself, or the space has the word
            // of the server that does.
            let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
            if personal.is_some_and(|v| v.policy == Policy::Federated)
                || (copy.home != signer.0 && !vouched.contains(&ServerId(copy.home)))
            {
                return Ok(0);
            }
        }
        let mut gone = 0;
        for signed_out in devices {
            // Only the registration named: one made since, or with another key, signed in again.
            // A signer that had already cleared the key (its sessions were ended, say) names none,
            // and that stands for whatever key is held here.
            if DeviceRepo::get(self, signed_out.id)
                .await?
                .is_some_and(|d| {
                    d.user == user
                        && d.created_at.unix_timestamp() == signed_out.registered_at
                        && (signed_out.jkt.is_none() || d.dpop_jkt == signed_out.jkt)
                })
            {
                DeviceRepo::remove_signed_out(self, signed_out.id).await?;
                gone += 1;
            }
        }
        Ok(gone)
    }

    async fn sign_out_unlisted_devices(
        &self,
        origin: ServerId,
        user: UserId,
        listed: &[MemberDevice],
    ) -> Result<u64, StoreError> {
        // Asked of the marker now: allowed or given back since, the account loses nothing here.
        if self.kept_from(user).await? != Some(origin) {
            return Ok(0);
        }
        let held = devices::Entity::find()
            .filter(devices::Column::UserId.eq(user.0))
            // A device that registered here is this server's to judge: `origin` never listed it.
            .filter(devices::Column::RegisteredJkt.is_null())
            .all(self.writer())
            .await
            .store()?;
        let mut gone = 0;
        for device in held {
            let still = listed.iter().any(|said| {
                said.id.0 == device.id
                    && said.created_at == device.created_at.unix_timestamp()
                    && (device.dpop_jkt.is_none() || said.dpop_jkt == device.dpop_jkt)
            });
            if !still {
                DeviceRepo::remove_signed_out(self, DeviceId(device.id)).await?;
                gone += 1;
            }
        }
        Ok(gone)
    }

    async fn member_records_replayed(&self) -> Result<bool, StoreError> {
        Ok(self.setting(RECORDS_REPLAYED_SETTING).await?.is_some())
    }

    async fn mark_member_records_replayed(&self) -> Result<(), StoreError> {
        self.put_setting(RECORDS_REPLAYED_SETTING, "1").await
    }

    async fn apply_member_account(
        &self,
        vault: Owner,
        home: ServerId,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        self.apply_account(vault, home, None, account).await
    }

    async fn apply_inherited_account(
        &self,
        vault: Owner,
        home: ServerId,
        origin: ServerId,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        self.apply_account(vault, home, Some(origin), account).await
    }

    async fn account_home(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        self.copy_home(user).await
    }

    async fn kept_from(&self, user: UserId) -> Result<Option<ServerId>, StoreError> {
        let me = ReplicaStore::server_id(self);
        Ok(self
            .copy_row(user)
            .await?
            .filter(|copy| copy.home == me.0)
            .and_then(|copy| copy.origin)
            .map(ServerId))
    }

    async fn is_replica_account(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(replicated_accounts::Entity::find_by_id(user.0)
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    async fn became_home(&self, user: UserId) -> Result<bool, StoreError> {
        if self.is_replica_account(user).await? {
            return Ok(self.account_standing(user).await? == AccountStanding::Local);
        }
        // An account that began here has no marker. While another server was its home, the
        // password it was given there left the record here dropped (`follow_home`), so once
        // this server is the home again it has to give one.
        let me = ReplicaStore::server_id(self);
        let Some(vault) = VaultRepo::get_vault(self, Owner::User(user)).await? else {
            return Ok(false);
        };
        if vault.home != me || vault.home_history.iter().all(|(_, was)| *was == me) {
            return Ok(false);
        }
        Ok(UserRepo::by_id(self, user)
            .await?
            .is_some_and(|account| account.opaque_record.is_none()))
    }

    async fn may_sign_in_by_key(
        &self,
        user: UserId,
        device: DeviceId,
        jkt: &str,
    ) -> Result<bool, StoreError> {
        let registered = devices::Entity::find_by_id(device.0)
            .one(self.writer())
            .await
            .store()?
            .is_some_and(|row| row.user_id == user.0 && row.registered_jkt.as_deref() == Some(jkt));
        Ok(registered
            && identities::Entity::find()
                .filter(identities::Column::UserId.eq(user.0))
                .one(self.writer())
                .await
                .store()?
                .is_none())
    }

    async fn account_standing(&self, user: UserId) -> Result<AccountStanding, StoreError> {
        let me = ReplicaStore::server_id(self);
        if let Some(home) = self.copy_home(user).await?
            && home != me
        {
            return Ok(AccountStanding::Copy(home));
        }
        Ok(if UserRepo::by_id(self, user).await?.is_some() {
            AccountStanding::Local
        } else {
            AccountStanding::Unknown
        })
    }
}

impl SqlStore {
    /// The marker of the copy `user`, `None` for an account that began here.
    async fn copy_row(
        &self,
        user: UserId,
    ) -> Result<Option<replicated_accounts::Model>, StoreError> {
        replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()
    }

    /// Stores the copy a record of `home` describes. `origin` is set for a record published in
    /// another server's place: it says nothing of an account that began here or of a copy that
    /// follows another server, and is no cause to warn where it doesn't apply.
    async fn apply_account(
        &self,
        vault: Owner,
        home: ServerId,
        origin: Option<ServerId>,
        account: &MemberAccount,
    ) -> Result<MemberApply, StoreError> {
        // Decided again whenever the account or its marker changed while it was being decided.
        for _ in 0..3 {
            if let Some(applied) = self
                .apply_account_as_read(vault, home, origin, account)
                .await?
            {
                return Ok(applied);
            }
        }
        Err(StoreError::Backend(
            "a copied account kept changing while its record was applied".to_owned(),
        ))
    }

    /// One try of [`apply_account`](Self::apply_account): `None`, with nothing written, when the
    /// account or its marker is no longer what the decision was made from once the lock is held.
    async fn apply_account_as_read(
        &self,
        vault: Owner,
        home: ServerId,
        origin: Option<ServerId>,
        account: &MemberAccount,
    ) -> Result<Option<MemberApply>, StoreError> {
        let refused = if origin.is_some() {
            MemberApply::Unchanged
        } else {
            MemberApply::Refused
        };
        // An account erased here is not made again, whoever sends it.
        if let Some(mark) = account_erased(self.writer(), account.id).await? {
            report_dropped(self.writer(), &mark).await?;
            return Ok(Some(MemberApply::Unchanged));
        }
        let existing = UserRepo::by_id(self, account.id).await?;
        let copy = replicated_accounts::Entity::find_by_id(account.id.0)
            .one(self.writer())
            .await
            .store()?;
        let replicated = copy.is_some();
        if let Some(current) = &existing
            && !replicated
        {
            // An account that began here: a copy never replaces it. Only the new home of its own
            // vault, once this server's admin handed it over, is followed.
            return match vault {
                Owner::User(owner)
                    if owner == account.id && self.handed_over(owner, home).await? =>
                {
                    self.follow_home(current.clone(), account).await.map(Some)
                }
                _ => Ok(Some(refused)),
            };
        }
        if copy
            .as_ref()
            .is_some_and(|c| c.home == ReplicaStore::server_id(self).0)
        {
            // This server became the account's home, or kept it: it is the one that speaks for it.
            return Ok(Some(refused));
        }
        match vault {
            // The home of the account's own personal vault is its authority, and replaces a copy
            // that came in some other way (through a space).
            Owner::User(_) => {}
            Owner::Space(_) => {
                // A space's home may not speak for an account whose personal vault this server
                // federates: that vault's home does. Where it doesn't, a copy follows the
                // server it came from, and no other: the home of one vault must not take over
                // the copy of an account that belongs to another. The one exception gives the
                // copy back: one published in a server's place takes that server's own record.
                let personal = VaultRepo::get_vault(self, Owner::User(account.id)).await?;
                if personal.is_some_and(|v| v.policy == Policy::Federated)
                    || copy.as_ref().is_some_and(|c| {
                        c.home != home.0 && (origin.is_some() || c.origin != Some(home.0))
                    })
                {
                    return Ok(Some(refused));
                }
            }
        }
        let user = user_of(account, existing.as_ref())?;
        if let Some(other) = UserRepo::by_email(self, &user.email).await?
            && other.id != user.id
        {
            return Ok(Some(MemberApply::Refused));
        }
        // Every time is read before anything is written: a record that can't be stored whole is
        // refused whole.
        let past = past_bundle_starts(account)?;
        for registration in &account.devices {
            from_secs(registration.created_at, "a copied device's creation time")?;
        }
        let said_origin = origin.filter(|o| *o != home).map(|o| o.0);
        let mut changed = false;
        // The account and the marker that says it is a copy are written together: an account left
        // without its marker would be taken for one of this server's own, and never updated again.
        let txn = self.writer().begin().await.store()?;
        // Asked again under the lock an erasure takes, so one can't land between the two.
        lock_meta(&txn).await?;
        if account_erased(&txn, account.id).await?.is_some() {
            txn.rollback().await.store()?;
            return Ok(Some(MemberApply::Unchanged));
        }
        // Read before the lock: a first password, or an account kept when its server was
        // unpaired, may have come in between, and this record must not be written over it.
        let held_user = users::Entity::find_by_id(account.id.0)
            .one(&txn)
            .await
            .store()?
            .map(users::Model::into_domain)
            .transpose()?;
        let held_copy = replicated_accounts::Entity::find_by_id(account.id.0)
            .one(&txn)
            .await
            .store()?;
        if held_user != existing || held_copy != copy {
            // Nothing was written: end it, and decide again from what is there now.
            txn.commit().await.store()?;
            return Ok(None);
        }
        match &existing {
            None => {
                insert_account(&txn, &user).await?;
                changed = true;
            }
            Some(current) if *current != user => {
                update_in(&txn, &user).await?;
                changed = true;
            }
            Some(_) => {}
        }
        record_past_bundles(&txn, account, past).await?;
        if !replicated {
            replicated_accounts::Entity::insert(replicated_accounts::ActiveModel {
                user_id: Set(account.id.0),
                home: Set(home.0),
                synced_at: Set(now_secs()),
                origin: Set(said_origin),
            })
            .exec(&txn)
            .await
            .store()?;
        } else {
            replicated_accounts::Entity::update_many()
                .col_expr(replicated_accounts::Column::Home, Expr::value(home.0))
                .col_expr(
                    replicated_accounts::Column::Origin,
                    Expr::value(said_origin),
                )
                .col_expr(
                    replicated_accounts::Column::SyncedAt,
                    Expr::value(now_secs()),
                )
                .filter(replicated_accounts::Column::UserId.eq(account.id.0))
                .exec(&txn)
                .await
                .store()?;
        }
        txn.commit().await.store()?;

        // The registrations: the home's list is the list.
        let current = DeviceRepo::list(self, account.id).await?;
        let wanted: HashSet<DeviceId> = account.devices.iter().map(|d| d.id).collect();
        for device in &current {
            if !wanted.contains(&device.id) {
                DeviceRepo::remove(self, device.id).await?;
                changed = true;
            }
        }
        for registration in &account.devices {
            let created_at = from_secs(registration.created_at, "a copied device's creation time")?;
            let previous = current.iter().find(|d| d.id == registration.id);
            if previous.is_none()
                && let Some(other) = DeviceRepo::get(self, registration.id).await?
                && other.user != account.id
            {
                // A device id is global, and the upsert would move that device, with the key it
                // registered, to this account: a home can't take another account's device.
                tracing::warn!(user = %account.id, "a copied account listed a device of another account: skipped");
                continue;
            }
            let device = Device {
                id: registration.id,
                user: account.id,
                name: registration.name.clone(),
                kind: registration.kind,
                dpop_jkt: registration.dpop_jkt.clone(),
                created_at,
                last_seen_at: previous.map_or(created_at, |d| d.last_seen_at),
            };
            if previous != Some(&device) {
                DeviceRepo::upsert(self, &device).await?;
                changed = true;
            }
        }
        Ok(Some(if changed {
            MemberApply::Applied
        } else {
            MemberApply::Unchanged
        }))
    }

    /// The account `user` as a member record carries it, whoever speaks for it.
    async fn account_as_published(
        &self,
        user: UserId,
    ) -> Result<Option<MemberAccount>, StoreError> {
        let Some(account) = UserRepo::by_id(self, user).await? else {
            return Ok(None);
        };
        // A copy carries only so many, and a server may allow an account more: the ones used
        // last go.
        let mut registered = DeviceRepo::list(self, user).await?;
        registered.sort_by_key(|d| std::cmp::Reverse((d.last_seen_at, d.id)));
        registered.truncate(members::MAX_DEVICES);
        let devices = registered
            .into_iter()
            .map(|d| MemberDevice {
                id: d.id,
                name: d.name,
                kind: d.kind,
                dpop_jkt: d.dpop_jkt,
                created_at: d.created_at.unix_timestamp(),
            })
            .collect();
        // The bundles before the current one go with the copy, so a replica can check a write the
        // account signed before it replaced its keys.
        let mut past_bundles = Vec::new();
        for b in UserRepo::bundles_of(self, user).await? {
            if b.key_version >= account.key_version {
                continue;
            }
            // When the account replaced it: what is signed under it after that isn't the account's.
            let superseded_at = UserRepo::bundle_retired_at(self, user, b.key_version)
                .await?
                .unwrap_or_else(|| account.updated_at.unix_timestamp());
            past_bundles.push(kemlock_federation::members::PastBundle {
                key_version: b.key_version,
                public_bundle: b.public_bundle,
                bundle_signature: b.bundle_signature,
                superseded_at,
            });
        }
        Ok(Some(MemberAccount {
            id: account.id,
            email: account.email.as_str().to_owned(),
            name: account.name,
            kdf: account.kdf,
            wrapped_root_key: account.wrapped_root_key,
            public_bundle: account.public_bundle,
            bundle_signature: account.bundle_signature,
            sealed_private_keys: account.sealed_private_keys,
            key_version: account.key_version,
            created_at: account.created_at.unix_timestamp(),
            updated_at: account.updated_at.unix_timestamp(),
            devices,
            past_bundles,
        }))
    }
}

impl BlobSync for SqlStore {
    async fn blob_cursor(&self, peer: ServerId, vault: Owner) -> Result<[u8; 16], StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        Ok(
            peer_blob_cursors::Entity::find_by_id((peer.0, owner_type, owner_id))
                .one(self.reader())
                .await
                .store()?
                .map_or([0; 16], |row| *row.after.as_bytes()),
        )
    }

    async fn set_blob_cursor(
        &self,
        peer: ServerId,
        vault: Owner,
        after: [u8; 16],
    ) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let conflict = OnConflict::columns([
            peer_blob_cursors::Column::Peer,
            peer_blob_cursors::Column::OwnerType,
            peer_blob_cursors::Column::OwnerId,
        ])
        .update_column(peer_blob_cursors::Column::After)
        .to_owned();
        let inserted = peer_blob_cursors::Entity::insert(peer_blob_cursors::ActiveModel {
            peer: Set(peer.0),
            owner_type: Set(owner_type),
            owner_id: Set(owner_id),
            after: Set(Uuid::from_bytes(after)),
        })
        .on_conflict(conflict)
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn attachments_after(
        &self,
        owner: Owner,
        after: AttachmentId,
        limit: u32,
    ) -> Result<Vec<Attachment>, StoreError> {
        let (owner_type, owner_id) = owner_parts(owner);
        attachments::Entity::find()
            .filter(attachments::Column::OwnerType.eq(owner_type))
            .filter(attachments::Column::OwnerId.eq(owner_id))
            .filter(attachments::Column::Status.eq(READY))
            .filter(attachments::Column::Id.gt(after.0))
            .order_by_asc(attachments::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }

    async fn attachment_of_blob(&self, blob: BlobId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find()
            .filter(attachments::Column::BlobId.eq(blob.to_uuid()))
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn attachment(&self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn add_replicated_attachment(&self, attachment: &Attachment) -> Result<bool, StoreError> {
        let inserted = attachments::Entity::insert(attachments::active(attachment)?)
            .exec(self.writer())
            .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(err) if is_unique_violation(&err) => Ok(false),
            Err(err) => Err(map_db(err)),
        }
    }
}

impl Leases for SqlStore {
    async fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        ttl_secs: u64,
    ) -> Result<bool, StoreError> {
        let ttl = time::Duration::seconds(i64::try_from(ttl_secs).unwrap_or(i64::MAX / 2));
        self.try_lease(name, holder, ttl).await
    }

    async fn drop_lease(&self, name: &str, holder: &str) -> Result<(), StoreError> {
        self.release_lease(name, holder).await
    }
}

impl ErasureOutbox for SqlStore {
    async fn pending_erasures(&self, peer: ServerId) -> Result<Vec<PendingErasure>, StoreError> {
        federation_erasures::Entity::find()
            .filter(federation_erasures::Column::Peer.eq(peer.0))
            .order_by_asc(federation_erasures::Column::QueuedAt)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(|row| {
                Ok(PendingErasure {
                    peer: ServerId(row.peer),
                    vault: owner_from(row.owner_type, row.owner_id)?,
                    queued_at: u64::try_from(row.queued_at).map_err(|_| corrupt("erasure time"))?,
                })
            })
            .collect()
    }

    async fn drop_erasure(&self, peer: ServerId, vault: Owner) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        federation_erasures::Entity::delete_by_id((peer.0, owner_type, owner_id))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn complete_erasure(&self, peer: ServerId, vault: Owner) -> Result<(), StoreError> {
        let (owner_type, owner_id) = owner_parts(vault);
        let done = federation_erasures::Entity::delete_by_id((peer.0, owner_type, owner_id))
            .exec(self.writer())
            .await
            .store()?;
        if done.rows_affected > 0 {
            // For the operator's record: which peer was told, never whose vault.
            events::Entity::insert(events::active_with_ip(
                Event {
                    actor: None,
                    device: None,
                    action: "federation.erasure_forwarded",
                    target: Some(format!("peer:{peer}")),
                    at: OffsetDateTime::now_utc(),
                },
                None,
            ))
            .exec(self.writer())
            .await
            .store()?;
        }
        Ok(())
    }
}

impl VaultErasure for SqlStore {
    async fn keep_erased(&self, vault: Owner, home: ServerId) -> Result<(), StoreError> {
        let Owner::User(user) = vault else {
            return Ok(());
        };
        // Only the word of the server the copy followed, whose marker outlives the erasure. Any
        // paired server can offer any id, so an offer says nothing.
        if self.copy_home(user).await? == Some(home) {
            erased_accounts::Entity::update_many()
                .col_expr(erased_accounts::Column::Returnable, Expr::value(false))
                .filter(erased_accounts::Column::UserId.eq(user.0))
                .exec(self.writer())
                .await
                .store()?;
        }
        Ok(())
    }

    async fn withdraw_vault(
        &self,
        vault: Owner,
        home: ServerId,
        epoch: u64,
        has: &VersionVector,
    ) -> Result<Withdrawal, StoreError> {
        let txn = self.writer().begin().await.store()?;
        match withdraw_replica_vault(&txn, self.origin(), vault, home, epoch, has).await {
            Ok(done) => {
                txn.commit().await.store()?;
                Ok(done)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed withdrawal failed");
                }
                Err(err)
            }
        }
    }

    async fn erase_vault(&self, vault: Owner) -> Result<VaultErased, StoreError> {
        let txn = self.writer().begin().await.store()?;
        match erase_replica_vault(&txn, self.origin(), vault).await {
            Ok(erased) => {
                txn.commit().await.store()?;
                Ok(erased)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after a failed vault erasure failed");
                }
                Err(err)
            }
        }
    }
}
