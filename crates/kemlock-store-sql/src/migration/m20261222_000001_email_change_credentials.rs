//! `email_changes.opaque_epoch`, `email_changes.auth_protocol_version` and
//! `email_changes.secret_key_version`: the credential versions the pending change's OPAQUE record
//! and root-key wrap were made under.
//!
//! Existing rows get `NULL` in all three columns: they were requested before those versions were
//! recorded, so confirming them would leave `users` with mismatched epoch/protocol/Secret Key
//! versions. Confirmation refuses rows with null versions as stale, and the person asks again.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager.has_column("email_changes", "opaque_epoch").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("email_changes")
                        .add_column(c::big_integer_null("opaque_epoch"))
                        .to_owned(),
                )
                .await?;
        }
        if !manager
            .has_column("email_changes", "auth_protocol_version")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("email_changes")
                        .add_column(c::big_integer_null("auth_protocol_version"))
                        .to_owned(),
                )
                .await?;
        }
        if !manager
            .has_column("email_changes", "secret_key_version")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("email_changes")
                        .add_column(c::big_integer_null("secret_key_version"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
