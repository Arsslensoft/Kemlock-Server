//! `auth_requests.approver_device` and `approver_stamp`: the device and security stamp of the
//! session that approved a request. An approval is worth no more than that session: the new device
//! is refused once the account's stamp has moved on or the approving device is signed out.
//!
//! Nullable: pending and denied requests have none. An approval stored before this migration has
//! neither and is refused; it would have lasted 15 minutes at most.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        for name in ["approver_device", "approver_stamp"] {
            // Idempotent: a half-applied migration (MySQL commits DDL) must be able to run again.
            if !manager.has_column("auth_requests", name).await? {
                manager
                    .alter_table(
                        Table::alter()
                            .table("auth_requests")
                            .add_column(ColumnDef::new(name).uuid().null().take())
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}
