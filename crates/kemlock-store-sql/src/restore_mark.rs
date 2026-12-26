//! What a restore leaves behind, so that devices read everything again.
//!
//! A restore puts back the server's id and its next sequence number with the rows. A device that
//! synced after the backup was made then holds a cursor ahead of the server: what it has seen was
//! taken back, and the next writes would reuse sequence numbers it counts as seen. So a restore
//! does two things. It moves the next sequence number far ahead, so no number is given twice. And
//! it stores a new random mark, which every sync cursor given from then on carries: a cursor
//! without it was made before the restore and is refused (`full-sync-required`).
//!
//! It also drops the withdrawals the backup had queued for other servers. They say what an admin
//! stopped then, which may have been taken up again since; the admin can stop it again. The
//! erasures of vaults that are gone stay.

use crate::error::{StoreResult, map_db};
use crate::store::SqlStore;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::federation_erasures;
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
    drop_restored_withdrawals(txn).await?;
    put(txn, MARK_KEY, Uuid::new_v4().to_string()).await
}

/// A queued entry whose vault is still held here asks a server to remove its copy of a vault that
/// lives on: dropped. One whose vault is gone is an erasure, and stays.
async fn drop_restored_withdrawals(txn: &DatabaseTransaction) -> Result<(), StoreError> {
    let mut dropped = 0u64;
    for entry in federation_erasures::Entity::find().all(txn).await.store()? {
        let held = vault_federation::Entity::find_by_id((entry.owner_type, entry.owner_id))
            .one(txn)
            .await
            .store()?
            .is_some();
        if !held {
            continue;
        }
        dropped += federation_erasures::Entity::delete_by_id((
            entry.peer,
            entry.owner_type,
            entry.owner_id,
        ))
        .exec(txn)
        .await
        .store()?
        .rows_affected;
    }
    if dropped > 0 {
        tracing::warn!(
            dropped,
            "the restored data still had copies to be removed from other servers: dropped. \
             Stop copying those vaults again if that is still wanted."
        );
    }
    Ok(())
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
