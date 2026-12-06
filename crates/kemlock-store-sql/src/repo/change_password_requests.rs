//! `ChangePasswordRepo` on `change_password_requests`.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::change_password_requests as rows;
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{ChangePasswordRepo, ChangePasswordRequest};
use kemlock_domain::{ItemId, SpaceId};
use sea_orm::ActiveValue::Set;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder};

impl SqlStore {
    /// The row of an item, read from the writer: a replica's lagging copy could miss a request
    /// that was just made.
    async fn request_row(
        &self,
        space: SpaceId,
        item: ItemId,
    ) -> Result<Option<rows::Model>, StoreError> {
        rows::Entity::find_by_id((space.0, item.0))
            .one(self.writer())
            .await
            .store()
    }
}

impl ChangePasswordRepo for SqlStore {
    /// Keeps the first request of an item: a second one, or one that lost a race for the same
    /// item, reads the one that stands.
    async fn put_request(
        &self,
        request: ChangePasswordRequest,
    ) -> Result<(ChangePasswordRequest, bool), StoreError> {
        if let Some(row) = self.request_row(request.space, request.item).await? {
            return Ok((row.into_domain(), false));
        }
        let inserted = rows::Entity::insert(rows::ActiveModel {
            id: Set(request.id),
            space_id: Set(request.space.0),
            item_id: Set(request.item.0),
            requested_by: Set(request.requested_by.0),
            requested_at: Set(request.requested_at.unix_timestamp()),
        })
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) => Ok((request, true)),
            Err(err) if is_unique_violation(&err) => {
                let row = self
                    .request_row(request.space, request.item)
                    .await?
                    .ok_or(StoreError::NotFound)?;
                Ok((row.into_domain(), false))
            }
            Err(err) => Err(map_db(err)),
        }
    }

    async fn requests_of(&self, space: SpaceId) -> Result<Vec<ChangePasswordRequest>, StoreError> {
        Ok(rows::Entity::find()
            .filter(rows::Column::SpaceId.eq(space.0))
            .order_by_asc(rows::Column::RequestedAt)
            .order_by_asc(rows::Column::ItemId)
            .all(self.writer())
            .await
            .store()?
            .into_iter()
            .map(rows::Model::into_domain)
            .collect())
    }

    async fn delete_request(&self, space: SpaceId, item: ItemId) -> Result<bool, StoreError> {
        let removed = rows::Entity::delete_many()
            .filter(rows::Column::SpaceId.eq(space.0))
            .filter(rows::Column::ItemId.eq(item.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(removed.rows_affected > 0)
    }
}
