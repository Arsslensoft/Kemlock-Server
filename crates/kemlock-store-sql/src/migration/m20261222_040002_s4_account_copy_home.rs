//! Points each account copy's marker (`replicated_accounts.home`) at the home of its personal
//! vault. A vault promoted before the marker followed the home still names the old one, and once
//! that server is unpaired the account would be taken for its copy again.
//!
//! A vault that is federated names its home, and one homed here is this server's account. No
//! other row says anything.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // `owner_type = 1` is a user's personal vault (`Owner::TYPE_USER`). Running it again
        // writes the same values.
        manager
            .get_connection()
            .execute_unprepared(
                "UPDATE replicated_accounts SET home = \
                 (SELECT v.home FROM vault_federation v \
                  WHERE v.owner_type = 1 AND v.owner_id = replicated_accounts.user_id) \
                 WHERE EXISTS \
                 (SELECT 1 FROM vault_federation v \
                  WHERE v.owner_type = 1 AND v.owner_id = replicated_accounts.user_id \
                  AND (v.policy = 'federated' \
                       OR v.home IN (SELECT server_id FROM server_meta)))",
            )
            .await?;
        Ok(())
    }
}
