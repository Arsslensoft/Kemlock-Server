//! `ReportMetaRepo` on `space_report_meta`.
//!
//! A write replaces the row only if it still holds the revision the writer saw: an insert for a
//! first write (a lost race is a unique violation), a conditional update for the next ones.

use crate::convert::to_i64;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::space_report_meta as rows;
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::{ReportMeta, ReportMetaRepo};
use kemlock_domain::SpaceId;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

impl ReportMetaRepo for SqlStore {
    async fn report_meta(&self, space: SpaceId) -> Result<Option<ReportMeta>, StoreError> {
        rows::Entity::find_by_id(space.0)
            .one(self.writer())
            .await
            .store()?
            .map(rows::Model::into_domain)
            .transpose()
    }

    async fn put_report_meta(&self, meta: ReportMeta, expected: u64) -> Result<bool, StoreError> {
        let revision = to_i64(meta.revision, "report meta revision")?;
        let key_version = i64::from(meta.key_version);
        let updated_at = meta.updated_at.unix_timestamp();
        if expected == 0 {
            let inserted = rows::Entity::insert(rows::ActiveModel {
                space_id: Set(meta.space.0),
                sealed: Set(meta.sealed),
                key_version: Set(key_version),
                revision: Set(revision),
                updated_at: Set(updated_at),
            })
            .exec(self.writer())
            .await;
            return match inserted {
                Ok(_) => Ok(true),
                Err(err) if is_unique_violation(&err) => Ok(false),
                Err(err) => Err(map_db(err)),
            };
        }
        let moved = rows::Entity::update_many()
            .col_expr(rows::Column::Sealed, Expr::value(meta.sealed))
            .col_expr(rows::Column::KeyVersion, Expr::value(key_version))
            .col_expr(rows::Column::Revision, Expr::value(revision))
            .col_expr(rows::Column::UpdatedAt, Expr::value(updated_at))
            .filter(rows::Column::SpaceId.eq(meta.space.0))
            .filter(rows::Column::Revision.eq(to_i64(expected, "report meta revision")?))
            .exec(self.writer())
            .await
            .store()?;
        Ok(moved.rows_affected == 1)
    }
}
