//! `refresh_tokens.successor_salt`: stored as a token is used. The successor is a digest of the
//! token and this salt, so the same one can be answered again after a lost answer and the store can
//! tell whether it was used (`kemlock_app::refresh`).
//!
//! Nullable: an unused token has none. So has a token used before this migration, and using that
//! one again stays reuse.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager
            .has_column("refresh_tokens", "successor_salt")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("refresh_tokens")
                        .add_column(
                            ColumnDef::new("successor_salt")
                                .var_binary(32)
                                .null()
                                .take(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
