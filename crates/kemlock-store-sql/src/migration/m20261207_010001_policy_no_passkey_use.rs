//! `space_policy_settings.no_passkey_use`: the policy that closes a space's passkeys to sign-in.
//! Off for every space that exists now, which keeps the passkeys of a space usable by its members,
//! as "Members can use shared passkeys" is on by default.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager
            .has_column("space_policy_settings", "no_passkey_use")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("space_policy_settings")
                        .add_column(c::boolean("no_passkey_use").default(false).take())
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
