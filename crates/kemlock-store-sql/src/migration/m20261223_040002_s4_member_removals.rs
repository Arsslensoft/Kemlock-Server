//! `signed_out_devices`: the devices of an account that were really removed here, by a sign-out or
//! by another home's record of one. A space's new home publishes them (a `member-signed-out`
//! record); a device that is merely missing from an account's list is never named.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        manager
            .create_table(
                Table::create()
                    .table("signed_out_devices")
                    .if_not_exists()
                    .col(c::uuid("user_id"))
                    .col(c::uuid("device_id"))
                    .col(c::big_integer("removed_at"))
                    .primary_key(Index::create().col("user_id").col("device_id"))
                    .to_owned(),
            )
            .await
    }
}
