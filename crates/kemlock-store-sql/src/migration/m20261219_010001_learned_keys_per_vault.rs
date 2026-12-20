//! `learned_keys` per vault: a key a peer vouched for is kept for the vault it was vouched for in,
//! and checks that vault's changes only. Before, one row per server served every vault, so a peer
//! in one vault could set the key used for the same server in another.
//!
//! The old rows don't say which vault they came from. Each is copied into every vault whose set
//! (its home and replicas) holds both the peer that vouched for it and the server it names, which
//! are the only vaults the peer could have vouched for it in. A server asks the peers of each vault
//! for the keys it lacks at every visit (`learn_origin_keys`), so the rows this leaves out, and any
//! that were wrong, are settled vault by vault from there.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;
use sea_orm_migration::sea_orm::ConnectionTrait;
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

fn custom(error: impl std::fmt::Debug) -> DbErr {
    DbErr::Custom(format!("{error:?}"))
}

/// A key as the old table held it.
struct Old {
    server: Uuid,
    key: Vec<u8>,
    via: Uuid,
    learned_at: i64,
}

/// A vault and the servers of its set.
struct Vault {
    owner_type: i16,
    owner_id: Uuid,
    set: Vec<Uuid>,
}

async fn old_keys(manager: &SchemaManager<'_>) -> Result<Vec<Old>, DbErr> {
    // A table that is not the old shape has nothing to carry over.
    if !manager.has_table("learned_keys").await?
        || manager.has_column("learned_keys", "owner_type").await?
    {
        return Ok(Vec::new());
    }
    let rows = manager
        .get_connection()
        .query_all(
            &Query::select()
                .columns([
                    Alias::new("server"),
                    Alias::new("identity_key"),
                    Alias::new("via"),
                    Alias::new("learned_at"),
                ])
                .from(Alias::new("learned_keys"))
                .to_owned(),
        )
        .await?;
    let mut out = Vec::new();
    for row in rows {
        out.push(Old {
            server: row.try_get("", "server").map_err(custom)?,
            key: row.try_get("", "identity_key").map_err(custom)?,
            via: row.try_get("", "via").map_err(custom)?,
            learned_at: row.try_get("", "learned_at").map_err(custom)?,
        });
    }
    Ok(out)
}

async fn vaults(manager: &SchemaManager<'_>) -> Result<Vec<Vault>, DbErr> {
    if !manager.has_table("vault_federation").await? {
        return Ok(Vec::new());
    }
    let rows = manager
        .get_connection()
        .query_all(
            &Query::select()
                .columns([
                    Alias::new("owner_type"),
                    Alias::new("owner_id"),
                    Alias::new("home"),
                    Alias::new("replicas"),
                ])
                .from(Alias::new("vault_federation"))
                .to_owned(),
        )
        .await?;
    let mut out = Vec::new();
    for row in rows {
        let home: Uuid = row.try_get("", "home").map_err(custom)?;
        let replicas: Vec<u8> = row.try_get("", "replicas").map_err(custom)?;
        let mut set = vec![home];
        // The replicas' 16-byte ids, in failover order.
        set.extend(
            replicas
                .as_chunks::<16>()
                .0
                .iter()
                .map(|id| Uuid::from_bytes(*id)),
        );
        out.push(Vault {
            owner_type: row.try_get("", "owner_type").map_err(custom)?,
            owner_id: row.try_get("", "owner_id").map_err(custom)?,
            set,
        });
    }
    Ok(out)
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        let old = old_keys(manager).await?;
        let vaults = vaults(manager).await?;
        manager
            .drop_table(Table::drop().table("learned_keys").if_exists().to_owned())
            .await?;
        manager
            .create_table(
                Table::create()
                    .table("learned_keys")
                    .if_not_exists()
                    .col(c::small_integer("owner_type"))
                    .col(c::uuid("owner_id"))
                    .col(c::uuid("server"))
                    // A `sig1` public key.
                    .col(c::blob("identity_key"))
                    // The peer that vouched for it.
                    .col(c::uuid("via"))
                    .col(c::big_integer("learned_at"))
                    .primary_key(
                        Index::create()
                            .col("owner_type")
                            .col("owner_id")
                            .col("server"),
                    )
                    .to_owned(),
            )
            .await?;
        for key in &old {
            for vault in vaults
                .iter()
                .filter(|v| v.set.contains(&key.server) && v.set.contains(&key.via))
            {
                manager
                    .exec_stmt(
                        Query::insert()
                            .into_table(Alias::new("learned_keys"))
                            .columns([
                                Alias::new("owner_type"),
                                Alias::new("owner_id"),
                                Alias::new("server"),
                                Alias::new("identity_key"),
                                Alias::new("via"),
                                Alias::new("learned_at"),
                            ])
                            .values_panic([
                                vault.owner_type.into(),
                                vault.owner_id.into(),
                                key.server.into(),
                                key.key.clone().into(),
                                key.via.into(),
                                key.learned_at.into(),
                            ])
                            .to_owned(),
                    )
                    .await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migration::Migrator;
    use sea_orm_migration::sea_orm::Database;

    /// The id `n` as a server id, and as the 16 bytes a vault row lists a replica by.
    fn id(n: u8) -> Uuid {
        Uuid::from_bytes([n; 16])
    }

    #[tokio::test]
    async fn an_old_key_goes_to_the_vaults_whose_set_holds_its_server_and_its_voucher() {
        let mut options = sea_orm_migration::sea_orm::ConnectOptions::new("sqlite::memory:");
        options
            .max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(options).await.expect("a database");
        let me = MigrationName::name(&Migration);
        // Everything before this migration, so the table is the old one.
        loop {
            let pending = Migrator::get_pending_migrations(&db)
                .await
                .expect("pending");
            let next = pending.first().expect("this migration is pending");
            if next.name() == me {
                break;
            }
            Migrator::up(&db, Some(1))
                .await
                .expect("an earlier migration");
        }
        // The vault A has the servers 2 (home), 1 and 3; the vault B has 3 (home) and 4.
        let manager = SchemaManager::new(&db);
        let vault = |owner: u8, home: u8, replicas: &[u8]| {
            Query::insert()
                .into_table(Alias::new("vault_federation"))
                .columns([
                    Alias::new("owner_type"),
                    Alias::new("owner_id"),
                    Alias::new("policy"),
                    Alias::new("home"),
                    Alias::new("epoch"),
                    Alias::new("replicas"),
                ])
                .values_panic([
                    1i16.into(),
                    id(owner).into(),
                    "federated".into(),
                    id(home).into(),
                    1i64.into(),
                    replicas
                        .iter()
                        .flat_map(|n| [*n; 16])
                        .collect::<Vec<u8>>()
                        .into(),
                ])
                .to_owned()
        };
        let key = |server: u8, via: u8| {
            Query::insert()
                .into_table(Alias::new("learned_keys"))
                .columns([
                    Alias::new("server"),
                    Alias::new("identity_key"),
                    Alias::new("via"),
                    Alias::new("learned_at"),
                ])
                .values_panic([
                    id(server).into(),
                    vec![server; 8].into(),
                    id(via).into(),
                    7i64.into(),
                ])
                .to_owned()
        };
        for stmt in [vault(0xA, 2, &[1, 3]), vault(0xB, 3, &[4])] {
            manager.exec_stmt(stmt).await.expect("a vault");
        }
        // The key of server 1 was vouched for by 3, who sits with it in A only; the key of server 4
        // by 3, in B only; the key of server 5 by 3, in no vault that holds server 5.
        for stmt in [key(1, 3), key(4, 3), key(5, 3)] {
            manager.exec_stmt(stmt).await.expect("a key");
        }
        Migrator::up(&db, Some(1)).await.expect("this migration");

        let rows = db
            .query_all(
                &Query::select()
                    .columns([
                        Alias::new("owner_id"),
                        Alias::new("server"),
                        Alias::new("via"),
                    ])
                    .from(Alias::new("learned_keys"))
                    .to_owned(),
            )
            .await
            .expect("the keys");
        let held: Vec<(Uuid, Uuid, Uuid)> = rows
            .iter()
            .map(|row| {
                (
                    row.try_get("", "owner_id").expect("vault"),
                    row.try_get("", "server").expect("server"),
                    row.try_get("", "via").expect("via"),
                )
            })
            .collect();
        let mut held = held;
        held.sort();
        assert_eq!(held, vec![(id(0xA), id(1), id(3)), (id(0xB), id(4), id(3))]);
    }
}
