//! `emergency_access.request_first_told_at`: when a warning about the running request first
//! reached the owner. The timer doesn't approve before that is some time ago.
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
            .has_column("emergency_access", "request_first_told_at")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("emergency_access")
                        .add_column(time_col(backend, "request_first_told_at", true))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
