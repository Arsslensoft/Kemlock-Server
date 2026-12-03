//! Post-breach resilience (`docs/resilience-spec.md`):
//! - `users.secret_key_version`: `0` (`v1` password-only) or `1` (`v2` 2SKD client Secret Key)
//! - `users.opaque_epoch`: which server OPRF epoch the account's `opaque_record` is bound to
//! - `users.allow_web_vault`: whether browser web-vault sessions (`KemlockWeb`) are permitted
//! - `opaque_epochs`: versioned keyring of `ServerSetup` records sealed under `ServerSeal`

use super::cols::{big_blob, time_col};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();

        if !manager.has_column("users", "secret_key_version").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::big_integer("secret_key_version").default(0).take())
                        .to_owned(),
                )
                .await?;
        }
        if !manager.has_column("users", "opaque_epoch").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::big_integer("opaque_epoch").default(1).take())
                        .to_owned(),
                )
                .await?;
        }
        if !manager.has_column("users", "allow_web_vault").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::boolean("allow_web_vault").default(true).take())
                        .to_owned(),
                )
                .await?;
        }

        manager
            .create_table(
                Table::create()
                    .table("opaque_epochs")
                    .if_not_exists()
                    .col(c::big_integer("epoch").primary_key())
                    .col(c::string_len("status", 16))
                    .col(big_blob(backend, "sealed_setup", false))
                    .col(time_col(backend, "created_at", false))
                    .col(time_col(backend, "retired_at", true))
                    .to_owned(),
            )
            .await?;

        Ok(())
    }
}
