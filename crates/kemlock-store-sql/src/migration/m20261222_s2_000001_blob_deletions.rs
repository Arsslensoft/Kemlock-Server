//! `blob_deletions`: files an erasure took the rows of, until they are deleted. The erasure writes
//! them in its own transaction, and the file job works through them, so a timeout, a restart or a
//! storage error can't leave a file that nothing names.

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
                    .table("blob_deletions")
                    .if_not_exists()
                    .col(c::uuid("blob_id").primary_key().take())
                    .col(c::big_integer("queued_at"))
                    .to_owned(),
            )
            .await
    }
}
