//! An index on `attachments (owner_type, owner_id, id)`, for what an owner's files add up to and
//! for listing them.
//!
//! Every upload sums the owner's sizes, once under the store-wide quota lock, and federation lists a
//! vault's files by id. Without this index each of those reads the whole table.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_index(
                Index::create()
                    .name("idx_attachments_owner")
                    .table("attachments")
                    .col("owner_type")
                    .col("owner_id")
                    .col("id")
                    .if_not_exists()
                    .to_owned(),
            )
            .await
    }
}
