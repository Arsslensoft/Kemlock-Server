//! `KeyCopyRepo` on `device_key_copies`.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::owner_lock::begin_locked_at;
use crate::repo::users::write_first_keys;
use crate::store::SqlStore;
use crate::tables::{device_key_copies, devices};
use kemlock_app::devices::KeyCopyRepo;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_domain::unlock::DeviceKeyCopy;
use kemlock_domain::{DeviceId, User, UserId};
use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, TransactionTrait};

/// Inserts or replaces the device's copy, keeping the first `created_at`.
async fn upsert_copy<C: ConnectionTrait>(
    conn: &C,
    copy: &DeviceKeyCopy,
) -> Result<(), StoreError> {
    let conflict = OnConflict::column(device_key_copies::Column::DeviceId)
        .update_columns([
            device_key_copies::Column::WrappedKey,
            device_key_copies::Column::Protection,
            device_key_copies::Column::UpdatedAt,
        ])
        .to_owned();
    let inserted = device_key_copies::Entity::insert(device_key_copies::active(copy))
        .on_conflict(conflict)
        .exec(conn)
        .await;
    match inserted {
        Ok(_) => Ok(()),
        // MySQL counts a replaced row with identical values as zero rows affected.
        Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
        Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
        Err(err) => Err(map_db(err)),
    }
}

impl KeyCopyRepo for SqlStore {
    async fn key_copy(&self, device: DeviceId) -> Result<Option<DeviceKeyCopy>, StoreError> {
        device_key_copies::Entity::find_by_id(device.0)
            .one(self.reader())
            .await
            .store()?
            .map(device_key_copies::Model::into_domain)
            .transpose()
    }

    /// An upsert that keeps the first `created_at`. A device that doesn't exist is `NotFound`
    /// (the foreign key refuses the row).
    async fn put_key_copy(&self, copy: &DeviceKeyCopy) -> Result<(), StoreError> {
        self.put_key_copy_at(copy, None).await
    }

    async fn put_key_copy_at(
        &self,
        copy: &DeviceKeyCopy,
        key_version: Option<u32>,
    ) -> Result<(), StoreError> {
        // The copy is a wrap of the root key: written under the lock of the device's account. A
        // device that doesn't exist has none, and the foreign key refuses the row as before.
        let account = devices::Entity::find_by_id(copy.device.0)
            .one(self.writer())
            .await
            .store()?
            .map(|device| UserId(device.user_id));
        let txn = match account {
            Some(user) => begin_locked_at(self, user, key_version).await?,
            None => self.writer().begin().await.store()?,
        };
        upsert_copy(&txn, copy).await?;
        txn.commit().await.store()
    }

    async fn enrol_first_keys<U: UserRepo>(
        &self,
        _users: &U,
        user: &User,
        copy: &DeviceKeyCopy,
    ) -> Result<(), StoreError> {
        // A failure in either write drops the transaction, which rolls both back.
        let txn = self.writer().begin().await.store()?;
        write_first_keys(&txn, user).await?;
        upsert_copy(&txn, copy).await?;
        txn.commit().await.store()
    }

    async fn remove_key_copy(&self, device: DeviceId) -> Result<(), StoreError> {
        device_key_copies::Entity::delete_many()
            .filter(device_key_copies::Column::DeviceId.eq(device.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}
