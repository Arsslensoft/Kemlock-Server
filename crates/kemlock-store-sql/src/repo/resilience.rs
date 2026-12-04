//! `OpaqueEpochRepo` on `opaque_epochs` and `users`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::store::SqlStore;
use crate::tables::{opaque_epochs, users};
use kemlock_app::ports::{OpaqueEpochRepo, StoreError};
use kemlock_domain::{OpaqueEpoch, OpaqueEpochStatus};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder};
use time::OffsetDateTime;

impl OpaqueEpochRepo for SqlStore {
    async fn list_opaque_epochs(&self) -> Result<Vec<(OpaqueEpoch, Vec<u8>)>, StoreError> {
        let rows = opaque_epochs::Entity::find()
            .order_by_asc(opaque_epochs::Column::Epoch)
            .all(self.reader())
            .await
            .store()?;
        rows.into_iter()
            .map(opaque_epochs::Model::into_domain)
            .collect()
    }

    async fn put_opaque_epoch(
        &self,
        epoch: &OpaqueEpoch,
        sealed_setup: &[u8],
    ) -> Result<(), StoreError> {
        let row = opaque_epochs::active(
            epoch.epoch,
            epoch.status,
            sealed_setup.to_vec(),
            None,
            epoch.created_at,
            epoch.retired_at,
        );
        opaque_epochs::Entity::insert(row)
            .on_conflict(
                OnConflict::column(opaque_epochs::Column::Epoch)
                    .update_columns([
                        opaque_epochs::Column::Status,
                        opaque_epochs::Column::SealedSetup,
                        opaque_epochs::Column::RetiredAt,
                    ])
                    .to_owned(),
            )
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn list_opaque2_epochs(&self) -> Result<Vec<(OpaqueEpoch, Option<Vec<u8>>)>, StoreError> {
        let rows = opaque_epochs::Entity::find()
            .order_by_asc(opaque_epochs::Column::Epoch)
            .all(self.reader())
            .await
            .store()?;
        rows.into_iter()
            .map(|r| r.into_domain_v2().map(|(meta, _, s2)| (meta, s2)))
            .collect()
    }

    async fn put_opaque2_epoch(&self, epoch: u32, sealed_setup: &[u8]) -> Result<(), StoreError> {
        let row = opaque_epochs::ActiveModel {
            sealed_opaque2_setup: Set(Some(sealed_setup.to_vec())),
            ..Default::default()
        };
        opaque_epochs::Entity::update_many()
            .set(row)
            .filter(opaque_epochs::Column::Epoch.eq(i64::from(epoch)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn set_opaque_epoch_status(
        &self,
        epoch: u32,
        status: OpaqueEpochStatus,
        retired_at: Option<OffsetDateTime>,
    ) -> Result<bool, StoreError> {
        let row = opaque_epochs::ActiveModel {
            status: Set(status.as_str().to_owned()),
            retired_at: Set(retired_at.map(utc)),
            ..Default::default()
        };
        let res = opaque_epochs::Entity::update_many()
            .set(row)
            .filter(opaque_epochs::Column::Epoch.eq(i64::from(epoch)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(res.rows_affected > 0)
    }

    async fn delete_opaque_epoch(&self, epoch: u32) -> Result<bool, StoreError> {
        let res = opaque_epochs::Entity::delete_many()
            .filter(opaque_epochs::Column::Epoch.eq(i64::from(epoch)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(res.rows_affected > 0)
    }

    async fn count_users_in_opaque_epoch(&self, epoch: u32) -> Result<u64, StoreError> {
        use sea_orm::Condition;
        users::Entity::find()
            .filter(users::Column::OpaqueEpoch.eq(i64::from(epoch)))
            .filter(
                Condition::any()
                    .add(users::Column::OpaqueRecord.is_not_null())
                    .add(users::Column::Opaque2Record.is_not_null()),
            )
            .count(self.reader())
            .await
            .store()
    }
}
