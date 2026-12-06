//! `ChangePasswordRepo` on `change_password_requests`.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::change_password_requests as rows;
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{ChangePasswordRepo, ChangePasswordRequest};
use kemlock_domain::{ItemId, SpaceId};
use sea_orm::ActiveValue::Set;
use sea_orm::{ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, QueryOrder};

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

    async fn request_of(
        &self,
        space: SpaceId,
        item: ItemId,
    ) -> Result<Option<ChangePasswordRequest>, StoreError> {
        Ok(self
            .request_row(space, item)
            .await?
            .map(rows::Model::into_domain))
    }

    async fn count_requests(&self, space: SpaceId) -> Result<usize, StoreError> {
        let count = rows::Entity::find()
            .filter(rows::Column::SpaceId.eq(space.0))
            .count(self.writer())
            .await
            .store()?;
        usize::try_from(count).map_err(|_| StoreError::Backend("too many requests".to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_domain::UserId;
    use time::OffsetDateTime;
    use time::macros::datetime;
    use uuid::Uuid;

    const AT: OffsetDateTime = datetime!(2026-12-05 10:00:00 UTC);

    async fn store() -> SqlStore {
        SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory store")
    }

    fn request(
        space: SpaceId,
        item: ItemId,
        by: UserId,
        at: OffsetDateTime,
    ) -> ChangePasswordRequest {
        ChangePasswordRequest {
            id: Uuid::new_v4(),
            space,
            item,
            requested_by: by,
            requested_at: at,
        }
    }

    #[tokio::test]
    async fn the_first_request_of_an_item_stands() {
        let store = store().await;
        let (space, item) = (SpaceId::random(), ItemId::random());
        let first = request(space, item, UserId::random(), AT);
        let (stored, created) = store.put_request(first.clone()).await.expect("a request");
        assert!(created);
        assert_eq!(stored, first);

        let second = request(space, item, UserId::random(), AT + time::Duration::hours(1));
        let (stored, created) = store.put_request(second).await.expect("a second ask");
        assert!(!created);
        assert_eq!(stored, first, "the first one is kept");
        assert_eq!(store.requests_of(space).await.expect("a list").len(), 1);
    }

    #[tokio::test]
    async fn requests_are_listed_by_space_oldest_first_and_deleted_one_at_a_time() {
        let store = store().await;
        let space = SpaceId::random();
        let (old, new, elsewhere) = (ItemId::random(), ItemId::random(), ItemId::random());
        let by = UserId::random();
        for (item, at) in [(new, AT + time::Duration::hours(1)), (old, AT)] {
            store
                .put_request(request(space, item, by, at))
                .await
                .expect("a request");
        }
        store
            .put_request(request(SpaceId::random(), elsewhere, by, AT))
            .await
            .expect("a request in another space");
        let items: Vec<ItemId> = store
            .requests_of(space)
            .await
            .expect("a list")
            .into_iter()
            .map(|r| r.item)
            .collect();
        assert_eq!(items, vec![old, new]);

        assert!(store.delete_request(space, old).await.expect("a delete"));
        assert!(!store.delete_request(space, old).await.expect("a repeat"));
        assert_eq!(store.requests_of(space).await.expect("a list").len(), 1);
        // The same item in another space is another request.
        assert!(
            !store
                .delete_request(SpaceId::random(), new)
                .await
                .expect("a delete")
        );
        assert_eq!(store.requests_of(space).await.expect("a list").len(), 1);
    }

    #[tokio::test]
    async fn one_request_is_read_and_a_space_counts_its_own() {
        let store = store().await;
        let (space, item) = (SpaceId::random(), ItemId::random());
        let by = UserId::random();
        assert_eq!(store.request_of(space, item).await.expect("a read"), None);
        let made = request(space, item, by, AT);
        store.put_request(made.clone()).await.expect("a request");
        store
            .put_request(request(space, ItemId::random(), by, AT))
            .await
            .expect("a request");
        store
            .put_request(request(SpaceId::random(), item, by, AT))
            .await
            .expect("a request in another space");
        assert_eq!(
            store.request_of(space, item).await.expect("a read"),
            Some(made)
        );
        assert_eq!(store.count_requests(space).await.expect("a count"), 2);
    }

    #[tokio::test]
    async fn a_request_keeps_its_time_to_the_second() {
        let store = store().await;
        let (space, item) = (SpaceId::random(), ItemId::random());
        store
            .put_request(request(space, item, UserId::random(), AT))
            .await
            .expect("a request");
        let found = store.requests_of(space).await.expect("a list");
        assert_eq!(found[0].requested_at, AT);
    }
}
