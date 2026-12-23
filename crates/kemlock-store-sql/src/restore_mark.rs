//! What a restore leaves behind, so that devices read everything again.
//!
//! A restore puts back the server's id and its next sequence number with the rows. A device that
//! synced after the backup was made then holds a cursor ahead of the server: what it has seen was
//! taken back, and the next writes would reuse sequence numbers it counts as seen. So a restore
//! does two things. It moves the next sequence number far ahead, so no number is given twice. And
//! it stores a new random mark, which every sync cursor given from then on carries: a cursor
//! without it was made before the restore and is refused (`full-sync-required`).

use crate::error::{StoreResult, map_db};
use crate::store::SqlStore;
use crate::tables::{job_leases, server_meta, settings};
use kemlock_app::ports::StoreError;
use kemlock_domain::ServerId;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
    TransactionTrait,
};
use uuid::Uuid;

/// The `settings` key of the mark.
const MARK_KEY: &str = "sync.restore_mark";
/// The `settings` key that says a restore has put the rows back and not yet all its files. Every
/// server on the database sees it, whatever data folder it has.
const UNFINISHED_KEY: &str = "restore.unfinished";
/// How far a restore moves the next sequence number: more than a server takes between two backups.
const SEQUENCE_GAP: i64 = 1 << 32;

async fn mark(db: &DatabaseConnection) -> Result<(), StoreError> {
    let txn = db.begin().await.store()?;
    mark_in(&txn).await?;
    txn.commit().await.store()
}

/// The two changes of a restore mark, inside the caller's transaction.
pub(crate) async fn mark_in(txn: &DatabaseTransaction) -> Result<(), StoreError> {
    // Only here: with `ExprTrait` in scope, `Column::eq` would be ambiguous.
    let ahead = {
        use sea_orm::sea_query::ExprTrait;
        Expr::col(server_meta::Column::NextSeq).add(SEQUENCE_GAP)
    };
    server_meta::Entity::update_many()
        .col_expr(server_meta::Column::NextSeq, ahead)
        .filter(server_meta::Column::Id.eq(server_meta::ROW_ID))
        .exec(txn)
        .await
        .store()?;
    put(txn, MARK_KEY, Uuid::new_v4().to_string()).await
}

/// Says, inside the caller's transaction, that the files of a restore are still to come.
pub(crate) async fn unfinished_in(txn: &DatabaseTransaction) -> Result<(), StoreError> {
    put(txn, UNFINISHED_KEY, "1".to_owned()).await
}

async fn put(txn: &DatabaseTransaction, key: &str, value: String) -> Result<(), StoreError> {
    let stored = settings::Entity::insert(settings::ActiveModel {
        key: Set(key.to_owned()),
        value: Set(value),
    })
    .on_conflict(
        OnConflict::column(settings::Column::Key)
            .update_column(settings::Column::Value)
            .to_owned(),
    )
    .exec(txn)
    .await;
    match stored {
        Ok(_) | Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
        Err(err) => Err(map_db(err)),
    }
}

/// The mark of the last restore of this database, or `None` when it never was restored.
pub(crate) async fn read(db: &DatabaseConnection) -> Result<Option<ServerId>, StoreError> {
    let Some(row) = settings::Entity::find_by_id(MARK_KEY.to_owned())
        .one(db)
        .await
        .store()?
    else {
        return Ok(None);
    };
    Uuid::parse_str(&row.value)
        .map(|id| Some(ServerId(id)))
        .map_err(|_| StoreError::Backend("the restore mark is damaged".to_owned()))
}

impl SqlStore {
    /// Call after the rows were restored from a backup: see the module comment.
    pub async fn mark_restored(&self) -> Result<(), StoreError> {
        mark(self.writer()).await
    }

    /// Whether a restore put rows here ([`restore_and_mark`](Self::restore_and_mark)) and has not
    /// said its files are in place: no server may start on them.
    pub async fn restore_unfinished(&self) -> Result<bool, StoreError> {
        Ok(settings::Entity::find_by_id(UNFINISHED_KEY.to_owned())
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    /// The files of the restore are in their places.
    pub async fn finish_restore(&self) -> Result<(), StoreError> {
        settings::Entity::delete_by_id(UNFINISHED_KEY.to_owned())
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}

/// [`SqlStore::mark_restored`] on the database at `url` as it is, without migrating it: for a copy
/// put back for an older release. The server must be stopped: the leases the copy holds (the
/// migration lock it was taken under) are dropped.
pub async fn mark_restored_at(url: &str) -> Result<(), StoreError> {
    let db = crate::connect::raw(url).await?;
    let marked = match job_leases::Entity::delete_many().exec(&db).await {
        Ok(_) => mark(&db).await,
        Err(e) => Err(map_db(e)),
    };
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the database");
    }
    marked
}
