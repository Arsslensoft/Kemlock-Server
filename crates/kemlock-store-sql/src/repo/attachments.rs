//! `AttachmentRepo` on `attachments`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::lock_owner;
use crate::repo::items::lock_meta;
use crate::repo::spaces::finish;
use crate::store::SqlStore;
use crate::tables::attachments::{self, PENDING, READY};
use crate::tables::space_tables::spaces;
use crate::tables::{erased_owners, items, users};
use kemlock_app::files::AttachmentRepo;
use kemlock_app::ports::StoreError;
use kemlock_app::quota::{QuotaRefusal, check};
use kemlock_domain::{Attachment, AttachmentId, Owner};
use sea_orm::sea_query::{Expr, Query, SelectStatement};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, TransactionTrait,
};
use time::OffsetDateTime;

/// Refuses (`NotFound`) a file for an account or a space that was erased while the announcement
/// waited, as item writes are refused: the row would stay behind, where no erasure looks again. An
/// owner whose row is there again takes files. The caller holds the `server_meta` lock.
async fn refuse_erased_owner(txn: &DatabaseTransaction, owner: Owner) -> Result<(), StoreError> {
    let erased = erased_owners::Entity::find_by_id(items::owner_parts(owner))
        .one(txn)
        .await
        .store()?;
    if erased.is_none() {
        return Ok(());
    }
    let there = match owner {
        Owner::User(user) => users::Entity::find_by_id(user.0)
            .one(txn)
            .await
            .store()?
            .is_some(),
        Owner::Space(space) => spaces::Entity::find_by_id(space.0)
            .one(txn)
            .await
            .store()?
            .is_some(),
    };
    if there {
        Ok(())
    } else {
        Err(StoreError::NotFound)
    }
}

/// `SELECT 1 FROM items WHERE items.id = attachments.item_id`, for an `EXISTS` over the item of
/// the attachment row at hand.
fn item_row() -> SelectStatement {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    use sea_orm::sea_query::ExprTrait;
    Query::select()
        .expr(Expr::val(1))
        .from(items::Entity)
        .and_where(
            Expr::col((items::Entity, items::Column::Id))
                .equals((attachments::Entity, attachments::Column::ItemId)),
        )
        .take()
}

/// What the owner's attachments announced, pending ones included, on `db`. Adds the sizes up here,
/// not in SQL: `SUM` comes back as a different type on each backend.
async fn bytes_of<C: ConnectionTrait>(db: &C, owner: Owner) -> Result<u64, StoreError> {
    let (kind, id) = match owner {
        Owner::User(user) => (Owner::TYPE_USER, user.0),
        Owner::Space(space) => (Owner::TYPE_SPACE, space.0),
    };
    let sizes = attachments::Entity::find()
        .select_only()
        .column(attachments::Column::Size)
        .filter(attachments::Column::OwnerType.eq(i16::from(kind)))
        .filter(attachments::Column::OwnerId.eq(id))
        .into_tuple::<i64>()
        .all(db)
        .await
        .store()?;
    Ok(sizes.into_iter().fold(0u64, |total, size| {
        total.saturating_add(u64::try_from(size).unwrap_or(0))
    }))
}

impl AttachmentRepo for SqlStore {
    async fn add(&self, attachment: &Attachment) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            lock_meta(&txn).await?;
            refuse_erased_owner(&txn, attachment.owner).await?;
            attachments::Entity::insert(attachments::active(attachment)?)
                .exec(&txn)
                .await
                .store()?;
            Ok::<(), StoreError>(())
        }
        .await;
        finish(txn, outcome, "a failed attachment add").await
    }

    /// The sum and the insert in one transaction, under the store's quota gate.
    async fn add_within_quota(
        &self,
        attachment: &Attachment,
        limit: Option<u64>,
    ) -> Result<Result<(), QuotaRefusal>, StoreError> {
        let _gate = self.quota_gate().await;
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            // Erasures take this lock first too: none lands between the check and the row.
            lock_meta(&txn).await?;
            refuse_erased_owner(&txn, attachment.owner).await?;
            if limit.is_some() {
                // The owner's row is the lock across replicas on PostgreSQL and MySQL (see
                // `owner_lock`); the gate above covers this process.
                lock_owner(&txn, attachment.owner).await?;
                let used = bytes_of(&txn, attachment.owner).await?;
                if let Err(refusal) = check(limit, used, attachment.size) {
                    return Ok(Err(refusal));
                }
            }
            attachments::Entity::insert(attachments::active(attachment)?)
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
                    tracing::warn!(%rollback, "rollback after adding an attachment failed");
                }
                Err(err)
            }
        }
    }

    async fn by_id(&self, id: AttachmentId) -> Result<Option<Attachment>, StoreError> {
        attachments::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(attachments::Model::into_domain)
            .transpose()
    }

    async fn attachment_bytes(&self, owner: Owner) -> Result<u64, StoreError> {
        bytes_of(self.writer(), owner).await
    }

    /// One conditional update: of two uploads of one file finishing together, exactly one sees
    /// a row change.
    async fn mark_ready(&self, id: AttachmentId) -> Result<bool, StoreError> {
        let updated = attachments::Entity::update_many()
            .col_expr(attachments::Column::Status, Expr::val(READY))
            .filter(attachments::Column::Id.eq(id.0))
            .filter(attachments::Column::Status.eq(PENDING))
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected > 0)
    }

    async fn remove(&self, id: AttachmentId) -> Result<(), StoreError> {
        attachments::Entity::delete_by_id(id.0)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn of_owner(&self, owner: Owner) -> Result<Vec<Attachment>, StoreError> {
        let (kind, id) = match owner {
            Owner::User(user) => (Owner::TYPE_USER, user.0),
            Owner::Space(space) => (Owner::TYPE_SPACE, space.0),
        };
        attachments::Entity::find()
            .filter(attachments::Column::OwnerType.eq(i16::from(kind)))
            .filter(attachments::Column::OwnerId.eq(id))
            .order_by_asc(attachments::Column::CreatedAt)
            .order_by_asc(attachments::Column::Id)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }

    /// Old rows that are still pending (an upload nobody finished) or whose item has no row: it
    /// never came, or the tombstone purge deleted it.
    async fn orphans(
        &self,
        before: OffsetDateTime,
        limit: u32,
    ) -> Result<Vec<Attachment>, StoreError> {
        let orphaned = Condition::any()
            .add(attachments::Column::Status.eq(PENDING))
            .add(Expr::not_exists(item_row()));
        attachments::Entity::find()
            .filter(attachments::Column::CreatedAt.lt(utc(before)))
            .filter(orphaned)
            .order_by_asc(attachments::Column::CreatedAt)
            .order_by_asc(attachments::Column::Id)
            .limit(u64::from(limit))
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(attachments::Model::into_domain)
            .collect()
    }
}
