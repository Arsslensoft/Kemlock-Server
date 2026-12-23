//! `emergency_access.request_told_at`: when the owner was last mailed about the running request,
//! so a mail that didn't go out is tried again and one reminder is sent before the wait ends.
//!
//! Nullable: rows written before this migration stay `NULL`, and a running one is told again.

use super::cols::time_col;
use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager
            .has_column("emergency_access", "request_told_at")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("emergency_access")
                        .add_column(time_col(backend, "request_told_at", true))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
