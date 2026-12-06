//! `space_report_meta`: one sealed blob per space, for the settings of the space reports (the list
//! of critical sites). The server never opens it; a client seals it under the space key.
//!
//! The row holds no foreign key, as the other space tables don't: the space's deletion removes it.

use super::cols::big_blob;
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
                    .table("space_report_meta")
                    .if_not_exists()
                    .col(c::uuid("space_id").primary_key().take())
                    .col(big_blob(backend, "sealed", false))
                    .col(c::big_integer("key_version"))
                    .col(c::big_integer("revision"))
                    .col(c::big_integer("updated_at"))
                    .to_owned(),
            )
            .await
    }
}
