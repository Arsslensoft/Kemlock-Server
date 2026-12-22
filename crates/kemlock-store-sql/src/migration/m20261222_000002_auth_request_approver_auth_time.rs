//! `auth_requests.approver_auth_time`: when the session that approved the request originally
//! signed in. An approved device inherits that sign-in time instead of minting a fresh
//! `auth_time`, so a stale session cannot approve a device to bypass freshness checks.
//!
//! Nullable: pending and denied requests have none, and rows written before this migration stay
//! `NULL` (which sign-in treats as epoch 0, never fresh).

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
            .has_column("auth_requests", "approver_auth_time")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("auth_requests")
                        .add_column(time_col(backend, "approver_auth_time", true))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
