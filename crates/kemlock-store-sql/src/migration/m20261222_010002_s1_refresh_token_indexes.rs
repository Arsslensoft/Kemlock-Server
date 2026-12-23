//! Indexes on `refresh_tokens`: the daily purge looks by `expires_at`, and erasing an account by
//! `user_id`. MySQL already indexes `user_id` for its foreign key; the others don't.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for (name, column) in [
            ("idx_refresh_tokens_expires_at", "expires_at"),
            ("idx_refresh_tokens_user_id", "user_id"),
        ] {
            // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
            if !manager.has_index("refresh_tokens", name).await? {
                manager
                    .create_index(
                        Index::create()
                            .name(name)
                            .table("refresh_tokens")
                            .col(column)
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
