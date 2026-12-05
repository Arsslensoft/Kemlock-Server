//! Gives the managers moved from Vaultwarden before the Bitwarden API read "every collection"
//! from the space row the permission that says so.
//!
//! A Vaultwarden manager with `access_all` is a space member with role `custom` and a member
//! document `{"accessAll":true,...}` (kind `member` in `bw_docs`). The Bitwarden API now keeps
//! `accessAll` of a custom member only while the row has the create-collections permission (bit
//! 4), and an earlier move wrote none, so such a manager would lose every collection at its next
//! load. The bit is set on each such row; a row that has it, or isn't custom, is left alone, so the
//! migration can run again.
//!
//! Rows are found and changed one at a time with the query builder, so ids are written the way
//! the rest of the store writes them on every backend.

use sea_orm_migration::prelude::*;
use sea_orm_migration::sea_orm::ConnectionTrait;
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

/// `CustomPermissions::CREATE_COLLECTIONS`.
const CREATE_COLLECTIONS: i64 = 1 << 2;

fn custom(error: impl std::fmt::Debug) -> DbErr {
    DbErr::Custom(format!("{error:?}"))
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        if !manager.has_table("bw_docs").await? || !manager.has_table("members").await? {
            return Ok(());
        }
        let db = manager.get_connection();
        let docs = db
            .query_all(
                &Query::select()
                    .columns([Alias::new("scope"), Alias::new("doc_key")])
                    .from(Alias::new("bw_docs"))
                    .and_where(Expr::col(Alias::new("kind")).eq("member"))
                    .and_where(Expr::col(Alias::new("body")).like("%\"accessAll\":true%"))
                    .to_owned(),
            )
            .await?;
        for doc in docs {
            let space: Uuid = doc.try_get("", "scope").map_err(custom)?;
            let key: String = doc.try_get("", "doc_key").map_err(custom)?;
            let Ok(user) = Uuid::parse_str(&key) else {
                continue;
            };
            let rows = db
                .query_all(
                    &Query::select()
                        .column(Alias::new("custom_permissions"))
                        .from(Alias::new("members"))
                        .and_where(Expr::col(Alias::new("space_id")).eq(space))
                        .and_where(Expr::col(Alias::new("user_id")).eq(user))
                        .and_where(Expr::col(Alias::new("role")).eq("custom"))
                        .to_owned(),
                )
                .await?;
            for row in rows {
                let held: i64 = row.try_get("", "custom_permissions").map_err(custom)?;
                if held & CREATE_COLLECTIONS != 0 {
                    continue;
                }
                manager
                    .exec_stmt(
                        Query::update()
                            .table(Alias::new("members"))
                            .value(Alias::new("custom_permissions"), held | CREATE_COLLECTIONS)
                            .and_where(Expr::col(Alias::new("space_id")).eq(space))
                            .and_where(Expr::col(Alias::new("user_id")).eq(user))
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
