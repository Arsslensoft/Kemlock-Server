//! `SendRepo` on `sends`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::{begin_locked, begin_locked_at};
use crate::store::SqlStore;
use crate::tables::sends::{self, untouched};
use kemlock_app::ports::StoreError;
use kemlock_app::quota::{QuotaRefusal, check};
use kemlock_app::sends::{SendRepo, file_send_bytes};
use kemlock_domain::UserId;
use kemlock_domain::sends::{SendId, SendRecord};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder, QuerySelect};
use time::OffsetDateTime;

impl SendRepo for SqlStore {
    async fn add_send(&self, send: &SendRecord) -> Result<(), StoreError> {
        // A Send's sealed key is a wrap of the owner's root key: written under the owner's lock.
        let txn = begin_locked(self, send.owner).await?;
        sends::Entity::insert(sends::active(send)?)
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(())
    }

    async fn add_send_within_quota(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        self.add_send_within_quota_at(send, quota, None).await
    }

    /// The sum and the insert in one transaction, under the store's quota gate, and the check of
    /// the key version the Send's sealed key is for, under the owner's lock.
    async fn add_send_within_quota_at(
        &self,
        send: &SendRecord,
        quota: Option<u64>,
        key_version: Option<u32>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        let _gate = self.quota_gate().await;
        let txn = begin_locked_at(self, send.owner, key_version).await?;
        let outcome = async {
            if let (Some(_), Some(file)) = (quota, send.file) {
                let owned = sends::Entity::find()
                    .filter(sends::Column::OwnerId.eq(send.owner.0))
                    .all(&txn)
                    .await
                    .store()?
                    .into_iter()
                    .map(sends::Model::into_domain)
                    .collect::<Result<Vec<_>, _>>()?;
                if let Err(refusal) = check(quota, file_send_bytes(&owned), file.size) {
                    return Ok(Err(refusal));
                }
            }
            sends::Entity::insert(sends::active(send)?)
                .exec(&txn)
                .await
                .store()?;
            Ok::<_, StoreError>(Ok(()))
        }
        .await;
        match outcome {
            Ok(done) => {
                txn.commit().await.store()?;
                Ok(done)
            }
            Err(err) => {
                if let Err(rollback) = txn.rollback().await {
                    tracing::warn!(%rollback, "rollback after adding a Send failed");
                }
                Err(err)
            }
        }
    }

    async fn send_by_id(&self, id: SendId) -> Result<Option<SendRecord>, StoreError> {
        // The writer, not the reader: a Send was just made or its count just moved, and a recipient
        // must see the same count the next opener will be held to.
        sends::Entity::find_by_id(id.0)
            .one(self.writer())
            .await
            .store()?
            .map(sends::Model::into_domain)
            .transpose()
    }

    async fn sends_of(&self, owner: UserId) -> Result<Vec<SendRecord>, StoreError> {
        sends::Entity::find()
            .filter(sends::Column::OwnerId.eq(owner.0))
            .order_by_desc(sends::Column::CreatedAt)
            .order_by_asc(sends::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sends::Model::into_domain)
            .collect()
    }

    async fn update_send(&self, send: &SendRecord) -> Result<(), StoreError> {
        self.update_send_at(send, None).await
    }

    async fn update_send_at(
        &self,
        send: &SendRecord,
        key_version: Option<u32>,
    ) -> Result<(), StoreError> {
        // An edit writes the Send's `meta`, which is sealed under the key a rotation's install
        // replaces. Under the owner's lock like `add_send`, it either commits before the install
        // reads (and is re-sealed by it) or waits for the install and then writes the new meta.
        let txn = begin_locked_at(self, send.owner, key_version).await?;
        let row = sends::ActiveModel {
            meta: Set(send.meta.clone()),
            payload: Set(send.payload.clone()),
            password_salt: Set(send.password.as_ref().map(|p| p.salt.clone())),
            password_hash: Set(send.password.as_ref().map(|p| p.hash.clone())),
            max_access: Set(send.max_access.map(i64::from)),
            hide_email: Set(send.hide_email),
            disabled: Set(send.disabled),
            expires_at: Set(send.expires_at.map(utc)),
            deletion_at: Set(utc(send.deletion_at)),
            revised_at: Set(utc(send.revised_at)),
            ..untouched()
        };
        let result = sends::Entity::update_many()
            .set(row)
            .filter(sends::Column::Id.eq(send.id.0))
            .exec(&txn)
            .await
            .store()?;
        if result.rows_affected == 0 {
            // The transaction is dropped, which rolls it back.
            return Err(StoreError::NotFound);
        }
        txn.commit().await.store()?;
        Ok(())
    }

    /// One conditional update: of two uploads of one file finishing together, exactly one sees a
    /// row change.
    async fn mark_send_file_ready(&self, id: SendId) -> Result<bool, StoreError> {
        let row = sends::ActiveModel {
            file_ready: Set(true),
            ..untouched()
        };
        let result = sends::Entity::update_many()
            .set(row)
            .filter(sends::Column::Id.eq(id.0))
            .filter(sends::Column::FileBlobId.is_not_null())
            .filter(sends::Column::FileReady.eq(false))
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected > 0)
    }

    /// One statement that counts only below the limit: two openers racing for the last view
    /// can't both win, and any number of openers of an unlimited Send all do.
    async fn count_send_view(&self, id: SendId, at: OffsetDateTime) -> Result<bool, StoreError> {
        let (one_more, below_limit) = view_expressions();
        let result = sends::Entity::update_many()
            .col_expr(sends::Column::AccessCount, one_more)
            .col_expr(sends::Column::RevisedAt, Expr::value(utc(at)))
            .filter(sends::Column::Id.eq(id.0))
            .filter(below_limit)
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected == 1)
    }

    async fn remove_send(&self, id: SendId) -> Result<(), StoreError> {
        sends::Entity::delete_by_id(id.0)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn sends_to_delete(
        &self,
        now: OffsetDateTime,
        abandoned_before: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<SendRecord>, StoreError> {
        let abandoned = Condition::all()
            .add(sends::Column::FileBlobId.is_not_null())
            .add(sends::Column::FileReady.eq(false))
            .add(sends::Column::CreatedAt.lt(utc(abandoned_before)));
        let due = Condition::any()
            .add(sends::Column::DeletionAt.lte(utc(now)))
            .add(abandoned);
        sends::Entity::find()
            .filter(due)
            .order_by_asc(sends::Column::CreatedAt)
            .order_by_asc(sends::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(sends::Model::into_domain)
            .collect()
    }
}

/// `access_count + 1`, and the condition that the count is still below the limit, when there is
/// one.
fn view_expressions() -> (Expr, Condition) {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    let below_limit = Condition::any()
        .add(Expr::col(sends::Column::MaxAccess).is_null())
        .add(Expr::col(sends::Column::AccessCount).lt(Expr::col(sends::Column::MaxAccess)));
    (Expr::col(sends::Column::AccessCount).add(1), below_limit)
}
