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
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::{replicated_accounts, vault_offers};
use crate::tables::items::owner_parts;
use crate::tables::space_tables::members;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::privacy::ErasedRows;
use kemlock_domain::{Owner, ServerId, SpaceId, UserId};
use kemlock_federation::forget::{Forgetting, Forgotten};
use kemlock_federation::ports::{ReplicaStore, VaultRepo};
use sea_orm::sea_query::Expr;
use sea_orm::{
    ColumnTrait, DatabaseTransaction, EntityTrait, QueryFilter, QuerySelect, TransactionTrait,
};
use uuid::Uuid;

/// The server other than `peer` that now speaks for the account copy `user`, if any: the home of
/// its personal vault (a promotion moved it), or else the home of a space the account is still a
/// member of (`me`, for one that is not federated). The spaces `peer` homes are deleted before this
/// is asked.
///
/// Read it on the transaction that deletes, after its locks: a promotion committed in between
/// moves the account away from `peer`.
pub(super) async fn other_home(
    txn: &DatabaseTransaction,
    user: UserId,
    peer: ServerId,
    me: ServerId,
) -> Result<Option<ServerId>, StoreError> {
    if let Some(home) = home_of(txn, Owner::User(user)).await?
        && home != peer
    {
        return Ok(Some(home));
    }
    for space in spaces_of(txn, user).await? {
        let home = home_of(txn, Owner::Space(space)).await?.unwrap_or(me);
        if home != peer {
            return Ok(Some(home));
        }
    }
    Ok(None)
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
/// server it came from, no longer shares it. Without this the person has no password here, can't
/// set one, and loses what is kept with their last device. `gone` is noted: while nothing was made
/// of the account here, it follows `gone` again if `gone` shares a space with them again.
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
    Ok(())
}

/// Gives a copy that stays here after `gone` stopped sharing something a server that speaks for
/// it. It goes on following `gone` while `gone` still shares its personal vault or a space it is a
/// member of. Else it follows the home of what it has left, and this server where there is none.
pub(super) async fn rehome_copy(
    txn: &DatabaseTransaction,
    user: UserId,
    gone: ServerId,
    me: ServerId,
) -> Result<(), StoreError> {
    if home_of(txn, Owner::User(user)).await? == Some(gone) {
        return Ok(());
    }
    for space in spaces_of(txn, user).await? {
        if home_of(txn, Owner::Space(space)).await? == Some(gone) {
            return Ok(());
        }
    }
    match other_home(txn, user, gone, me).await? {
        Some(home) if home != me => move_copy(txn, user, home).await,
        _ => keep_copy(txn, user, gone, me).await,
    }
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
    /// Erases the account copy `user`, if it is a copy, and adds what went to `out`. A copy that
    /// another server speaks for by now is kept, and follows that server: only the personal vault
    /// `peer` still homes goes from it. Says whether anything went.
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
        if let Some(home) = other_home(&txn, user, peer, me).await? {
            let personal = home_of(&txn, Owner::User(user)).await?;
            if home == me {
                keep_copy(&txn, user, peer, me).await?;
            } else {
                move_copy(&txn, user, home).await?;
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
