//! `devices.registered_jkt`: the thumbprint of the DPoP key a device presented when it registered
//! at this server itself. A device another server listed for an account has none, so it can't
//! sign in here by its key once the account is back (`MemberStore::may_sign_in_by_key`).
//!
//! The rows already here are marked only for accounts that are not copies and whose vault never
//! had another home: every one of those registered here. Of the others nothing says where a row
//! came from, so they stay unmarked. `home_history` only remembers what moved since it was added,
//! so a vault at a later epoch, or homed elsewhere now, counts as moved too.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
        if !manager.has_column("devices", "registered_jkt").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("devices")
                        .add_column(
                            ColumnDef::new("registered_jkt")
                                .string_len(128)
                                .null()
                                .take(),
                        )
                        .to_owned(),
                )
                .await?;
        }
        // `owner_type = 1` is a user's personal vault (`Owner::TYPE_USER`); `server_meta` holds
        // this server's id. Running it again writes the same values.
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE devices SET registered_jkt = dpop_jkt \
                 WHERE user_id NOT IN (SELECT user_id FROM replicated_accounts) \
                 AND user_id NOT IN \
                 (SELECT owner_id FROM vault_federation \
                  WHERE owner_type = 1 AND (home_history IS NOT NULL OR epoch > 1 \
                  OR home NOT IN (SELECT server_id FROM server_meta)))",
            )
            .await?;
        Ok(())
    }
}
