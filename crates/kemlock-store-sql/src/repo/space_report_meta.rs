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

#[cfg(test)]
mod tests {
    use super::*;
    use time::OffsetDateTime;
    use time::macros::datetime;

    const AT: OffsetDateTime = datetime!(2026-12-05 10:00:00 UTC);

    async fn store() -> SqlStore {
        SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory store")
    }

    fn meta(space: SpaceId, fill: u8, revision: u64) -> ReportMeta {
        ReportMeta {
            space,
            sealed: vec![fill; 40],
            key_version: 3,
            revision,
            updated_at: AT,
        }
    }

    #[tokio::test]
    async fn a_space_has_none_until_it_is_written() {
        let store = store().await;
        assert_eq!(store.report_meta(SpaceId::random()).await, Ok(None));
    }

    #[tokio::test]
    async fn a_write_replaces_the_row_only_over_the_revision_it_names() {
        let store = store().await;
        let space = SpaceId::random();
        assert!(
            store
                .put_report_meta(meta(space, 1, 1), 0)
                .await
                .expect("a first write")
        );
        assert_eq!(
            store.report_meta(space).await.expect("a read"),
            Some(meta(space, 1, 1))
        );
        // A second first-write loses.
        assert!(
            !store
                .put_report_meta(meta(space, 2, 1), 0)
                .await
                .expect("a lost race")
        );
        // A write over a revision that isn't the stored one loses.
        assert!(
            !store
                .put_report_meta(meta(space, 2, 4), 3)
                .await
                .expect("a stale write")
        );
        // The right one wins.
        assert!(
            store
                .put_report_meta(meta(space, 2, 2), 1)
                .await
                .expect("a replacement")
        );
        assert_eq!(
            store.report_meta(space).await.expect("a read"),
            Some(meta(space, 2, 2))
        );
        // Another space is another row.
        assert_eq!(store.report_meta(SpaceId::random()).await, Ok(None));
    }

    #[tokio::test]
    async fn a_blob_of_64_kib_is_kept_whole() {
        let store = store().await;
        let space = SpaceId::random();
        let mut big = meta(space, 7, 1);
        big.sealed = vec![7; 64 * 1024];
        assert!(
            store
                .put_report_meta(big.clone(), 0)
                .await
                .expect("a write")
        );
        assert_eq!(store.report_meta(space).await.expect("a read"), Some(big));
    }
}
