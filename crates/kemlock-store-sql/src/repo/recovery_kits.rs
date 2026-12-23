//! `RecoveryKitRepo` on `recovery_kits`.

use super::passkeys::{check_vault_stays_open, keep_vault_open};
use crate::error::{StoreResult, map_db};
use crate::owner_lock::{begin_locked, begin_locked_at};
use crate::store::SqlStore;
use crate::tables::{recovery_kits, users};
use kemlock_app::ports::StoreError;
use kemlock_app::recovery_kit::RecoveryKitRepo;
use kemlock_domain::{RecoveryKit, UserId};
use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

impl RecoveryKitRepo for SqlStore {
    async fn check_vault_without_kit(&self, user: UserId) -> Result<(), StoreError> {
        check_vault_stays_open(self, user, None, true).await
    }

    async fn recovery_kit(&self, user: UserId) -> Result<Option<RecoveryKit>, StoreError> {
        recovery_kits::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .map(recovery_kits::Model::into_domain)
            .transpose()
    }

    async fn insert_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        let txn = begin_locked_at(self, user, Some(kit.key_version)).await?;
        let inserted = recovery_kits::Entity::insert(recovery_kits::active(user, kit))
            .on_conflict(
                OnConflict::column(recovery_kits::Column::UserId)
                    .do_nothing()
                    .to_owned(),
            )
            .exec(&txn)
            .await;
        match inserted {
            Ok(_) => {
                txn.commit().await.store()?;
                Ok(true)
            }
            // The account has a kit already: the conflict did nothing.
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(false),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn replace_recovery_kit(
        &self,
        user: UserId,
        kit: &RecoveryKit,
    ) -> Result<bool, StoreError> {
        let txn = begin_locked_at(self, user, Some(kit.key_version)).await?;
        let updated = recovery_kits::Entity::update_many()
            .set(recovery_kits::active(user, kit))
            .filter(recovery_kits::Column::UserId.eq(user.0))
            .exec(&txn)
            .await
            .store()?
            .rows_affected;
        txn.commit().await.store()?;
        Ok(updated > 0)
    }

    async fn remove_recovery_kit(&self, user: UserId) -> Result<bool, StoreError> {
        let txn = begin_locked(self, user).await?;
        if let Some(account) = users::Entity::find_by_id(user.0).one(&txn).await.store()? {
            keep_vault_open(&txn, &account, None, true).await?;
        }
        let removed = recovery_kits::Entity::delete_many()
            .filter(recovery_kits::Column::UserId.eq(user.0))
            .exec(&txn)
            .await
            .store()?
            .rows_affected;
        txn.commit().await.store()?;
        Ok(removed > 0)
    }
}
