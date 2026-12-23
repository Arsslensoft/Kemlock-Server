//! `Forgetting` on `SqlStore`: what a server deletes when a peer unpairs and asks it to.
//!
//! The vaults the peer is the home of go: a space with everything in it, and for a personal vault
//! its account copy with the account's items, devices and sessions (the same erasure an account
//! deletion runs). Account copies that came from the peer and are still here (the members of its
//! spaces) go too, and so do the offers it made. A vault homed anywhere else (this server or
//! another, after a promotion), an account that lives here and is not a copy, and a copy that is a
//! member of a space homed elsewhere are never touched.

use super::federation::lock_meta;
use super::privacy::{delete_owner_data, delete_space};
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::federation_wiring::{replicated_accounts, vault_offers};
use crate::tables::items::owner_parts;
use crate::tables::space_tables::members;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::privacy::ErasedRows;
use kemlock_domain::{Owner, ServerId, SpaceId, UserId};
use kemlock_federation::forget::{Forgetting, Forgotten};
use kemlock_federation::ports::{ReplicaStore, VaultRepo};
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QuerySelect, TransactionTrait};
use uuid::Uuid;

impl SqlStore {
    /// The server other than `peer` that now speaks for the account copy `user`, if any: the
    /// home of its personal vault (a promotion moved it), or else the home of a space the account
    /// is still a member of (this server, for one that is not federated). The spaces `peer` homes
    /// are deleted before this is asked.
    async fn other_home(
        &self,
        user: UserId,
        peer: ServerId,
    ) -> Result<Option<ServerId>, StoreError> {
        if let Some(vault) = VaultRepo::get_vault(self, Owner::User(user)).await?
            && vault.home != peer
        {
            return Ok(Some(vault.home));
        }
        let spaces: Vec<Uuid> = members::Entity::find()
            .select_only()
            .column(members::Column::SpaceId)
            .filter(members::Column::UserId.eq(user.0))
            .into_tuple()
            .all(self.reader())
            .await
            .store()?;
        for space in spaces {
            let home = VaultRepo::get_vault(self, Owner::Space(SpaceId(space)))
                .await?
                .map_or(ReplicaStore::server_id(self), |v| v.home);
            if home != peer {
                return Ok(Some(home));
            }
        }
        Ok(None)
    }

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
        if let Some(home) = self.other_home(user, peer).await? {
            let personal = VaultRepo::get_vault(self, Owner::User(user)).await?;
            // The marker moves and the vault goes together, or neither: moved alone, a later run
            // would not find the copy by the peer it came from. Under the lock item writes take,
            // so none lands in a vault just emptied.
            let txn = self.writer().begin().await.store()?;
            lock_meta(&txn).await?;
            replicated_accounts::Entity::update_many()
                .col_expr(replicated_accounts::Column::Home, Expr::value(home.0))
                .filter(replicated_accounts::Column::UserId.eq(user.0))
                .exec(&txn)
                .await
                .store()?;
            if personal.is_none_or(|v| v.home != peer) {
                txn.commit().await.store()?;
                return Ok(false);
            }
            // The vault `peer` homes goes; the account stays for the other server's sake.
            let (owner_type, owner_id) = owner_parts(Owner::User(user));
            let mut rows = ErasedRows::default();
            delete_owner_data(
                &txn,
                owner_type,
                owner_id,
                ReplicaStore::server_id(self),
                &mut rows,
            )
            .await?;
            txn.commit().await.store()?;
            out.items += rows.items;
            out.blobs.extend(rows.blobs);
            return Ok(true);
        }
        if let Some(account) = UserRepo::by_id(self, user).await? {
            // Not the account's own erasure: the owner check of that one would refuse a copy that
            // owns a space with local members, and the clean-up of an unpaired peer must finish.
            let rows = self.erase_account(&account, false).await?;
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
                    let mut rows = ErasedRows::default();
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
