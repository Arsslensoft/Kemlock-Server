//! `signed_manifests` without its foreign key to `users`: erasing an account deleted the signed list
//! of every space it had signed last, though others are still in the space. They need the list to
//! replace the space's keys, and the signer's id stays in the space's chain anyway. The list of the
//! account's own vault, and of a space that goes with it, is deleted by the erasure itself.
//!
//! SQLite can't drop a foreign key, so the table is made again on every database. A migration that
//! stopped half way (MySQL commits each statement) can run again: the new table is filled from the
//! old one while that is there, and takes its name once it is gone.

use super::cols::{big_blob, time_col};
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;
use sea_orm_migration::sea_orm::ConnectionTrait;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

const TABLE: &str = "signed_manifests";
const MADE_AGAIN: &str = "signed_manifests_made_again";
const COLUMNS: [&str; 6] = [
    "owner",
    "counter",
    "manifest",
    "signature",
    "signer_id",
    "stored_at",
];

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let backend = manager.get_database_backend();
        let db = manager.get_connection();
        if manager.has_table(TABLE).await? {
            manager
                .drop_table(Table::drop().table(MADE_AGAIN).if_exists().to_owned())
                .await?;
            manager
                .create_table(
                    Table::create()
                        .table(MADE_AGAIN)
                        .col(c::string_len("owner", 48).primary_key().take())
                        .col(c::big_integer("counter"))
                        .col(big_blob(backend, "manifest", false))
                        .col(c::blob("signature"))
                        .col(c::uuid("signer_id"))
                        .col(time_col(backend, "stored_at", false))
                        .to_owned(),
                )
                .await?;
            let columns = COLUMNS.map(Alias::new);
            let copy = Query::insert()
                .into_table(MADE_AGAIN)
                .columns(columns.clone())
                .select_from(Query::select().columns(columns).from(TABLE).to_owned())
                .map_err(|e| DbErr::Custom(e.to_string()))?
                .to_owned();
            db.execute(&copy).await?;
            manager
                .drop_table(Table::drop().table(TABLE).to_owned())
                .await?;
        }
        manager
            .rename_table(Table::rename().table(MADE_AGAIN, TABLE).to_owned())
            .await
    }
}
