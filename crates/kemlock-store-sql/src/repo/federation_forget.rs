//! `Forgetting` on `SqlStore`: what a server deletes when a peer unpairs and asks it to.
//!
//! The vaults the peer is the home of go: a space with everything in it, and for a personal vault
//! its account copy with the account's items, devices and sessions (the same erasure an account
//! deletion runs). Account copies that came from the peer and are still here (the members of its
//! spaces) go too, and so do the offers it made. A vault homed anywhere else (this server or
//! another, after a promotion), an account that lives here and is not a copy, and a copy that is a
//! member of a space homed elsewhere are never touched.

use super::federation::lock_meta;
use super::privacy::{delete_owner_data, delete_space, drop_copied_sends, drop_withdrawals};
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::federation::{peers, vault_federation};
use crate::tables::federation_wiring::{replicated_accounts, vault_offers};
use crate::tables::items::owner_parts;
use crate::tables::space_tables::members;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::privacy::ErasedRows;
use kemlock_domain::{Owner, ServerId, SpaceId, UserId};
use kemlock_federation::forget::{Forgetting, Forgotten};
use kemlock_federation::home::Policy;
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::{ReplicaStore, VaultRepo};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, TransactionTrait,
};
use uuid::Uuid;

/// The home of the account's own federated personal vault, where it is another server than
/// `gone`. A personal vault is federated here only when this server's admin accepted it or made
/// it, so this is the one server an account's marker may move to: never the home of a space,
/// which anyone who homes a space can be by listing the person.
///
/// Read it on the transaction that deletes, after its locks: a promotion committed in between
/// moves the account away from `gone`.
pub(super) async fn own_home(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
) -> Result<Option<ServerId>, StoreError> {
    let (owner_type, owner_id) = owner_parts(Owner::User(user));
    Ok(vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?
        .filter(|row| row.policy == Policy::Federated.as_str() && row.home != gone.0)
        .map(|row| ServerId(row.home)))
}

/// Whether something else than what `gone` shares holds `user` here: a space `gone` doesn't home,
/// or a personal vault of another server that is not federated any more. The spaces `gone` homes
/// are deleted before an unpairing asks this. None of them makes a server speak for the account.
pub(super) async fn shared_elsewhere(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
) -> Result<bool, StoreError> {
    if home_of(txn, Owner::User(user))
        .await?
        .is_some_and(|home| home != gone)
    {
        return Ok(true);
    }
    for space in spaces_of(txn, user).await? {
        if home_of(txn, Owner::Space(space)).await? != Some(gone) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Makes `home` the server that speaks for the account copy `user`, in the caller's transaction.
pub(super) async fn move_copy(
    txn: &DatabaseTransaction,
    user: UserId,
    home: ServerId,
) -> Result<(), StoreError> {
    replicated_accounts::Entity::update_many()
        .col_expr(replicated_accounts::Column::Home, Expr::value(home.0))
        // The server a copy was said to come from has no claim on it where it goes now.
        .col_expr(
            replicated_accounts::Column::Origin,
            Expr::value(Option::<Uuid>::None),
        )
        .filter(replicated_accounts::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Makes this server the one that speaks for the copy `user`, which it keeps though `gone`, the
/// server it came from, no longer shares it. It stays kept: no space takes it over, whoever homes
/// one, and it gets no password, passkey or single sign-on here until an admin allows it. `gone`
/// is noted as the server it was kept from, which is what says it still waits for that admin.
pub(super) async fn keep_copy(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
    me: ServerId,
) -> Result<(), StoreError> {
    replicated_accounts::Entity::update_many()
        .col_expr(replicated_accounts::Column::Home, Expr::value(me.0))
        .col_expr(
            replicated_accounts::Column::Origin,
            Expr::value(Some(gone.0)),
        )
        .filter(replicated_accounts::Column::UserId.eq(user.0))
        .exec(txn)
        .await
        .store()?;
    drop_pending_offers(txn, user).await
}

/// Drops an offer of `user`'s personal vault that still waits for this server's admin: asked while
/// the account was a copy, it must not take the account now that this server speaks for it.
pub(super) async fn drop_pending_offers(
    txn: &DatabaseTransaction,
    user: UserId,
) -> Result<(), StoreError> {
    let (owner_type, owner_id) = owner_parts(Owner::User(user));
    vault_offers::Entity::delete_many()
        .filter(vault_offers::Column::OwnerType.eq(owner_type))
        .filter(vault_offers::Column::OwnerId.eq(owner_id))
        .filter(vault_offers::Column::State.eq(OfferState::Pending.as_str()))
        .exec(txn)
        .await
        .store()?;
    Ok(())
}

/// Gives a copy that stays here after `gone` stopped sharing something a server that speaks for
/// it. It goes on following `gone` while `gone` still shares its personal vault or a space it is a
/// member of. Else it follows the home of its own federated personal vault, and where there is
/// none this server keeps it.
pub(super) async fn rehome_copy(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
    me: ServerId,
) -> Result<(), StoreError> {
    if let Some(home) = own_home(txn, user, gone).await? {
        return move_copy(txn, user, home).await;
    }
    if home_of(txn, Owner::User(user)).await? == Some(gone) {
        return Ok(());
    }
    for space in spaces_of(txn, user).await? {
        if home_of(txn, Owner::Space(space)).await? == Some(gone) {
            return Ok(());
        }
    }
    keep_copy(txn, user, gone, me).await
}

/// The setting that keeps the address of a server that is no longer paired, so that an account
/// kept from it can still be told apart by name.
pub(super) fn former_peer_key(peer: Uuid) -> String {
    format!("federation_former_peer.{}", peer.simple())
}

/// Applies the same rule to a copy whose server is gone for good: the account follows the home of
/// its own federated personal vault, and this server keeps it where there is none. A copy whose
/// own vault is still the gone server's waits for that vault to be promoted or deleted.
pub(super) async fn release_copy(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
    me: ServerId,
) -> Result<(), StoreError> {
    if let Some(home) = own_home(txn, user, gone).await? {
        return move_copy(txn, user, home).await;
    }
    if home_of(txn, Owner::User(user)).await? == Some(gone) {
        return Ok(());
    }
    keep_copy(txn, user, gone, me).await
}

/// Releases every copy that still names `gone`, a server being unpaired ([`release_copy`]).
pub(super) async fn release_copies_of(
    txn: &DatabaseTransaction,
    gone: ServerId,
    me: ServerId,
) -> Result<(), StoreError> {
    let copies = replicated_accounts::Entity::find()
        .filter(replicated_accounts::Column::Home.eq(gone.0))
        .all(txn)
        .await
        .store()?;
    for copy in copies {
        release_copy(txn, UserId(copy.user_id), gone, me).await?;
    }
    Ok(())
}

/// When `space` is promoted to this server: releases the members whose account is still marked
/// as a copy of a server that is no longer paired.
pub(super) async fn release_members_of_the_gone(
    txn: &DatabaseTransaction,
    space: SpaceId,
    me: ServerId,
) -> Result<(), StoreError> {
    let held: Vec<Uuid> = members::Entity::find()
        .select_only()
        .column(members::Column::UserId)
        .filter(members::Column::SpaceId.eq(space.0))
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    for user in held {
        let Some(copy) = replicated_accounts::Entity::find_by_id(user)
            .one(txn)
            .await
            .store()?
            .filter(|copy| copy.home != me.0)
        else {
            continue;
        };
        if peers::Entity::find_by_id(copy.home)
            .one(txn)
            .await
            .store()?
            .is_none()
        {
            release_copy(txn, UserId(user), ServerId(copy.home), me).await?;
        }
    }
    Ok(())
}

/// The spaces `user` has a place in here.
async fn spaces_of(txn: &DatabaseTransaction, user: UserId) -> Result<Vec<SpaceId>, StoreError> {
    let spaces: Vec<Uuid> = members::Entity::find()
        .select_only()
        .column(members::Column::SpaceId)
        .filter(members::Column::UserId.eq(user.0))
        .into_tuple()
        .all(txn)
        .await
        .store()?;
    Ok(spaces.into_iter().map(SpaceId).collect())
}

/// The home of `vault`, where it has a federation row.
async fn home_of(txn: &DatabaseTransaction, vault: Owner) -> Result<Option<ServerId>, StoreError> {
    let (owner_type, owner_id) = owner_parts(vault);
    Ok(vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?
        .map(|row| ServerId(row.home)))
}

impl SqlStore {
    /// Erases the account copy `user`, if it is a copy, and adds what went to `out`. A copy whose
    /// own vault has another home by now follows that server, and one that another server's space
    /// still has is kept by this one: only the personal vault `peer` still homes goes from it.
    /// Says whether anything went.
    async fn forget_account_copy(
        &self,
        user: UserId,
        peer: ServerId,
        out: &mut Forgotten,
    ) -> Result<bool, StoreError> {
        // The marker itself, not `is_replica_account`: an account that began here is never
        // erased, whatever server its vault is homed at.
        if replicated_accounts::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .is_none()
        {
            return Ok(false);
        }
        let me = self.origin();
        // The marker moves and the vault goes together, or neither: moved alone, a later run
        // would not find the copy by the peer it came from. Under the lock item writes take, so
        // none lands in a vault just emptied, and promotions too, so the home read is the home.
        let txn = self.writer().begin().await.store()?;
        lock_meta(&txn).await?;
        let own = own_home(&txn, user, peer).await?;
        if own.is_some() || shared_elsewhere(&txn, user, peer).await? {
            let personal = home_of(&txn, Owner::User(user)).await?;
            match own {
                Some(home) => move_copy(&txn, user, home).await?,
                None => keep_copy(&txn, user, peer, me).await?,
            }
            if personal != Some(peer) {
                txn.commit().await.store()?;
                return Ok(false);
            }
            // The vault `peer` homes goes; the account stays for the other server's sake.
            let (owner_type, owner_id) = owner_parts(Owner::User(user));
            let mut rows = ErasedRows::default();
            delete_owner_data(&txn, owner_type, owner_id, me, &mut rows).await?;
            drop_copied_sends(&txn, user.0, Some(peer), &mut rows).await?;
            drop_withdrawals(&txn, owner_type, owner_id).await?;
            txn.commit().await.store()?;
            out.items += rows.items;
            out.blobs.extend(rows.blobs);
            return Ok(true);
        }
        // The erasure takes the locks in its own order, and asks again under them.
        txn.commit().await.store()?;
        if let Some(account) = UserRepo::by_id(self, user).await? {
            // Not the account's own erasure: the owner check of that one would refuse a copy that
            // owns a space with local members, and the clean-up of an unpaired peer must finish.
            let Some(rows) = self.erase_copy_of(&account, peer).await? else {
                return Ok(false);
            };
            out.items += rows.items;
            out.blobs.extend(rows.blobs);
            out.accounts += 1;
        }
        replicated_accounts::Entity::delete_many()
            .filter(replicated_accounts::Column::UserId.eq(user.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(true)
    }
}

impl Forgetting for SqlStore {
    async fn forget_peer(&self, peer: ServerId) -> Result<Forgotten, StoreError> {
        let mut out = Forgotten::default();
        let me = ReplicaStore::server_id(self);
        if peer == me {
            return Ok(out);
        }
        // The peer's spaces go before its account copies: a copy that was the only owner of a
        // space is erased without the space's local members in the way.
        let vaults: Vec<_> = VaultRepo::list_vaults(self)
            .await?
            .into_iter()
            .filter(|vault| vault.home == peer)
            .collect();
        for vault in vaults
            .iter()
            .filter(|v| matches!(v.owner, Owner::Space(_)))
            .chain(vaults.iter().filter(|v| matches!(v.owner, Owner::User(_))))
        {
            match vault.owner {
                Owner::User(user) => {
                    if !self.forget_account_copy(user, peer, &mut out).await? {
                        continue;
                    }
                }
                Owner::Space(space) => {
                    let txn = self.writer().begin().await.store()?;
                    lock_meta(&txn).await?;
                    // Promoted since the list was read: it is no longer the peer's.
                    if home_of(&txn, vault.owner).await? != Some(peer) {
                        txn.commit().await.store()?;
                        continue;
                    }
                    let mut rows = ErasedRows::default();
                    let (owner_type, owner_id) = owner_parts(vault.owner);
                    drop_withdrawals(&txn, owner_type, owner_id).await?;
                    match delete_space(&txn, space.0, me, &mut rows).await {
                        Ok(()) => txn.commit().await.store()?,
                        Err(err) => {
                            if let Err(rollback) = txn.rollback().await {
                                tracing::warn!(%rollback, "rollback after a failed forgetting failed");
                            }
                            return Err(err);
                        }
                    }
                    out.items += rows.items;
                    out.blobs.extend(rows.blobs);
                }
            }
            out.vaults += 1;
        }
        // The members' accounts that came from the peer and are still here.
        let copies = replicated_accounts::Entity::find()
            .filter(replicated_accounts::Column::Home.eq(peer.0))
            .all(self.reader())
            .await
            .store()?;
        for copy in copies {
            self.forget_account_copy(UserId(copy.user_id), peer, &mut out)
                .await?;
        }
        vault_offers::Entity::delete_many()
            .filter(vault_offers::Column::Home.eq(peer.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(out)
    }
}
