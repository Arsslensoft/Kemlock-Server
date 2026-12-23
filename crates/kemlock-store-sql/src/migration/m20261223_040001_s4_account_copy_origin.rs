//! `replicated_accounts.origin`: for a copy a space's new home published because a former home
//! spoke for it (a `member-heir` record), the server it was said to come from. That server's own
//! record of the account replaces the copy, as it would have had it arrived first.
//!
//! Nullable: every copy made before this migration came from the server `home` names.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager.has_column("replicated_accounts", "origin").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("replicated_accounts")
                        .add_column(c::uuid_null("origin"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
