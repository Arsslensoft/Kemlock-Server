//! The data folder's key files, kept in the database too, sealed as they are on disk: `settings`
//! rows `server.file.<name>` with the bytes in base64url. The server keeps a file and its row the
//! same (`kemlock-server`'s `shared_keys`), so every replica has the same keys and a replaced pod
//! takes them up again.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::settings;
use kemlock_app::b64url;
use kemlock_app::ports::StoreError;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

const PREFIX: &str = "server.file.";

impl SqlStore {
    /// The stored copy of the file `name`, or `None`.
    pub async fn shared_file(&self, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(row) = settings::Entity::find_by_id(format!("{PREFIX}{name}"))
            .one(self.reader())
            .await
            .store()?
        else {
            return Ok(None);
        };
        b64url::decode(&row.value)
            .map(Some)
            .ok_or_else(|| StoreError::Backend(format!("the stored copy of {name} is damaged")))
    }

    /// Stores `bytes` as the copy of `name` unless there is one, and returns the one there is:
    /// of two replicas that start together, both take the first one's.
    pub async fn add_shared_file(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
        let inserted = settings::Entity::insert(settings::ActiveModel {
            key: Set(format!("{PREFIX}{name}")),
            value: Set(b64url::encode(bytes)),
        })
        .exec(self.writer())
        .await;
        match inserted {
            Ok(_) => Ok(bytes.to_vec()),
            Err(err) if is_unique_violation(&err) => self
                .shared_file(name)
                .await?
                .ok_or_else(|| StoreError::Backend(format!("the stored copy of {name} went away"))),
            Err(err) => Err(map_db(err)),
        }
    }

    /// Replaces the copy of `name` that holds `old` with `new`; `false` when it holds something
    /// else by now.
    pub async fn replace_shared_file(
        &self,
        name: &str,
        old: &[u8],
        new: &[u8],
    ) -> Result<bool, StoreError> {
        let updated = settings::Entity::update_many()
            .col_expr(settings::Column::Value, Expr::value(b64url::encode(new)))
            .filter(settings::Column::Key.eq(format!("{PREFIX}{name}")))
            .filter(settings::Column::Value.eq(b64url::encode(old)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected == 1)
    }

    /// Stores `bytes` as the copy of `name`, over the one there is.
    pub async fn put_shared_file(&self, name: &str, bytes: &[u8]) -> Result<(), StoreError> {
        settings::Entity::insert(settings::ActiveModel {
            key: Set(format!("{PREFIX}{name}")),
            value: Set(b64url::encode(bytes)),
        })
        .on_conflict(
            OnConflict::column(settings::Column::Key)
                .update_column(settings::Column::Value)
                .to_owned(),
        )
        .exec(self.writer())
        .await
        .map(drop)
        .store()
    }

    /// Removes the copy of `name`, so the file a server finds at its next start is stored
    /// instead; `false` when there was none.
    pub async fn forget_shared_file(&self, name: &str) -> Result<bool, StoreError> {
        let gone = settings::Entity::delete_many()
            .filter(settings::Column::Key.eq(format!("{PREFIX}{name}")))
            .exec(self.writer())
            .await
            .store()?;
        Ok(gone.rows_affected > 0)
    }
}

/// Removes every shared copy from the database at `url` as it is: a database from before an
/// upgrade is put back beside key files that may be newer than its copies.
pub async fn forget_shared_files(url: &str) -> Result<(), StoreError> {
    let db = crate::connect::raw(url).await?;
    let gone = settings::Entity::delete_many()
        .filter(settings::Column::Key.starts_with(PREFIX))
        .exec(&db)
        .await
        .map(drop)
        .store();
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the database");
    }
    gone
}
