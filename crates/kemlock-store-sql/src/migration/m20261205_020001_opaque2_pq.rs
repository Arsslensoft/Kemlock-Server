//! Post-Quantum authentication (`docs/opaque2-pq-spec.md`):
//! - `users.auth_protocol_version`: `1` (`opaque1` Ristretto255) or `2` (`opaque2` PQ-KEM AKE)
//! - `users.opaque2_record`: 1,854-byte `opaque2` registration record
//! - `opaque_epochs.sealed_opaque2_setup`: per-epoch `Opaque2ServerSetup` sealed under `ServerSeal`

use super::cols::big_blob;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();

        if !manager.has_column("users", "auth_protocol_version").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(c::big_integer("auth_protocol_version").default(1).take())
                        .to_owned(),
                )
                .await?;
        }
        if !manager.has_column("users", "opaque2_record").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .add_column(big_blob(backend, "opaque2_record", true))
                        .to_owned(),
                )
                .await?;
        }
        if !manager
            .has_column("opaque_epochs", "sealed_opaque2_setup")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("opaque_epochs")
                        .add_column(big_blob(backend, "sealed_opaque2_setup", true))
                        .to_owned(),
                )
                .await?;
        }

        Ok(())
    }
}
