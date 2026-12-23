//! `push_tokens.p256dh` and `push_tokens.auth`: the Web Push keys of a UnifiedPush endpoint
//! (RFC 8291), with which the server seals what a push says so the distributor can't read it.
//!
//! Nullable: an app that registered before this migration, and an iPhone, has none.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for column in ["p256dh", "auth"] {
            // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
            if !manager.has_column("push_tokens", column).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table("push_tokens")
                            .add_column(c::blob_null(column))
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
