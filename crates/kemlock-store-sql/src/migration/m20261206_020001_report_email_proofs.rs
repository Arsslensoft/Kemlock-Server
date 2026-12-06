//! `report_email_proofs`: that an account proved it reads its own mailbox, for the security reports'
//! breached-account lookup. One row per account.
//!
//! The row holds a keyed hash (HMAC-SHA-256, under a key derived from `server.key`) of the address
//! that was proven, never the address, and when. The account's email is compared with it at each
//! lookup, so changing the email voids the proof without anything having to find it.

use super::cols::time_col;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        manager
            .create_table(
                Table::create()
                    .table("report_email_proofs")
                    .if_not_exists()
                    .col(c::uuid("user_id").primary_key().take())
                    .col(c::blob("email_mac"))
                    .col(time_col(backend, "proven_at", false))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_report_email_proofs_user_id")
                            .from("report_email_proofs", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }
}
