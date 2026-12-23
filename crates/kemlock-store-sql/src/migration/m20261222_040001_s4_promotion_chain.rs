//! `vault_federation.promotion_chain`: the signed promotions before the current one, so a replica
//! that missed one can be given them in order (`kemlock_federation::home::keep_earlier`), packed
//! as `held_demotion` is.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // `has_column` guards it: an `ADD COLUMN` that stopped half way on MySQL (no transactional
        // DDL) must be able to run again.
        if !manager
            .has_column("vault_federation", "promotion_chain")
            .await?
        {
            manager
                .alter_table(
                    Table::alter()
                        .table("vault_federation")
                        .add_column(c::blob_null("promotion_chain"))
                        .to_owned(),
                )
                .await?;
        }
        Ok(())
    }
}
