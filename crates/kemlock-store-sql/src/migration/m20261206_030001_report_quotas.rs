//! `report_quotas`: per account and kind, the use of a daily allowance of the security reports
//! (breached-account lookups, mails that prove the email).
//!
//! They were counted in the memory of one process, so each replica gave an account its own day and
//! a restart gave it a new one. A row per account and kind keeps the count where every replica
//! sees it. No row means nothing used, and the rows go with the account.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table("report_quotas")
                    .if_not_exists()
                    .col(c::uuid("user_id"))
                    .col(c::small_integer("kind"))
                    .col(c::big_integer("window_start"))
                    .col(c::big_integer("count"))
                    .primary_key(Index::create().col("user_id").col("kind"))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_report_quotas_user_id")
                            .from("report_quotas", "user_id")
                            .to("users", "id")
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await
    }
}
