//! `signed_out_devices`: the registrations of an account that were really removed here, by a
//! sign-out or by another home's record of one. A space's new home publishes them (a
//! `member-signed-out` record); a device that is merely missing from an account's list is never
//! named. The registration's time and key tell it from a later one of the same device.
//!
//! `erased_accounts`: the accounts erased here, so no record of another server makes one again.
//! `erased_owners` can't say that: the copies of an unpaired server are marked there too, and those
//! may come back. `was_copy` says the account was another server's, `returnable` that an admin
//! here erased that copy (accepting the person's own vault again clears the mark), and `reported`
//! that a dropped record of it was logged.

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
                    .col(c::big_integer("registered_at"))
                    .col(c::string_len_null("jkt", 128))
                    .primary_key(Index::create().col("user_id").col("device_id"))
                    .to_owned(),
            )
            .await?;
        manager
            .create_table(
                Table::create()
                    .table("erased_accounts")
                    .if_not_exists()
                    .col(c::uuid("user_id").primary_key().take())
                    .col(c::big_integer("erased_at"))
                    .col(c::boolean("was_copy"))
                    .col(c::boolean("returnable"))
                    .col(c::boolean("reported"))
                    .to_owned(),
            )
            .await
    }
}
