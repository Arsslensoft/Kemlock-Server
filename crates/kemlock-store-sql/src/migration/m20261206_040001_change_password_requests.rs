//! `change_password_requests`: a space manager's ask that the editors of one item change its
//! password. At most one row per space and item; the row says that a request exists and who made
//! it, never why, and nothing about the item but its id.
//!
//! The table holds no foreign keys, as the other space tables don't: the space's deletion and the
//! requester's erasure remove their rows themselves.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("change_password_requests")
                    .if_not_exists()
                    .col(c::uuid("id"))
                    .col(c::uuid("space_id"))
                    .col(c::uuid("item_id"))
                    .col(c::uuid("requested_by"))
                    .col(c::big_integer("requested_at"))
                    .primary_key(Index::create().col("space_id").col("item_id"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_change_password_requests_id")
                    .table("change_password_requests")
                    .col("id")
                    .unique()
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .create_index(
                Index::create()
                    .name("idx_change_password_requests_requested_by")
                    .table("change_password_requests")
                    .col("requested_by")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}
