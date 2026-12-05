//! One kind of account, and the tables, columns and rows that only the Bitwarden and Vaultwarden
//! protocols used (hard cut: no upgrade window).
//!
//! - Accounts whose `users.mode` is `compatible` are deleted, with their data: personal items and
//!   what hangs on them, memberships. Rows that cascade from `users` (devices, tokens, second
//!   steps, passkeys, sends, ...) go with the user. Files in the blob store that these rows named
//!   are not touched; they are orphans a clean-up of the data folder can remove.
//! - A space that had one of those accounts as its only owner who accepted keeps going: its
//!   longest-standing confirmed admin (or else its longest-standing confirmed member, or any
//!   other confirmed one) becomes the owner. A space with no confirmed member left is deleted, with everything in it.
//! - Devices of the Bitwarden apps, their refresh tokens, the pending device approvals of those
//!   devices, items of the Bitwarden cipher format (and the versions of them held beside an item)
//!   are deleted for everyone. The queued outside changes that came from the Bitwarden routes are
//!   kept, as changes a server admin asked for.
//! - File Sends in the `opaque` layout (written by Bitwarden apps) are deleted.
//! - `users.mode` and `refresh_tokens.api` are dropped. The tables `bw_accounts`,
//!   `bw_account_extras`, `bw_attachments`, `bw_devices`, `bw_docs`, `bw_user_key_ids`, `bw_tries`,
//!   `vw_rows`, `vw_import_ids`, `device_api_use` and `two_step_versions` are dropped. The index on
//!   `events (action, at)` stays: the admin console's event filter uses it.
//! - Settings that no longer exist are deleted, and a saved `unchained` choice for outside changes
//!   to chained spaces (it hid spaces from the Bitwarden apps) becomes `queue`.
//!
//! Everything is guarded by whether the table, column or index is still there, so a migration that
//! stopped half way (MySQL commits DDL) can run again. Rows are found and removed with the query
//! builder, so ids go the way the rest of the store writes them on every backend.

use sea_orm_migration::prelude::*;
use sea_orm_migration::schema as c;
use sea_orm_migration::sea_orm::ConnectionTrait;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(DeriveMigrationName)]
pub(crate) struct Migration;

/// How many ids go into one `IN (...)` list.
const CHUNK: usize = 500;

/// `Owner::TYPE_USER` and `Owner::TYPE_SPACE`, as stored in `owner_type` columns.
const OWNER_USER: i16 = 1;
const OWNER_SPACE: i16 = 2;

/// Tables whose rows belong to an owner (a person's vault or a space), by `owner_type` and
/// `owner_id`. `items` and `changes` come last: the rest may be read by what they name.
const OWNER_TABLES: [&str; 16] = [
    "attachments",
    "signed_writes",
    "item_siblings",
    "home_records",
    "peer_cursors",
    "vault_federation",
    "live_nudges",
    "item_tags",
    "duplicate_dismissals",
    "dedup_owners",
    "vault_offers",
    "peer_events",
    "vault_rank_pins",
    "federation_withheld",
    "peer_blob_cursors",
    "sync_horizon",
];

/// Tables of a person that hold no foreign key to `users`: `(table, column)`.
const USER_TABLES: [(&str, &str); 10] = [
    ("group_members", "user_id"),
    ("collection_keys", "user_id"),
    ("space_recovery_boxes", "user_id"),
    ("collection_grants", "grantee_id"),
    ("space_pending_changes", "account"),
    ("members", "user_id"),
    ("sign_in_log", "user_id"),
    ("pending_erasures", "user_id"),
    ("compliance_requests", "user_id"),
    ("replicated_accounts", "user_id"),
];

/// Tables of a space, by `space_id`.
const SPACE_TABLES: [&str; 8] = [
    "item_collections",
    "space_recovery_boxes",
    "space_chain_records",
    "space_chain_seals",
    "space_chain_names",
    "space_held_items",
    "space_pending_changes",
    "space_policy_settings",
];

/// Tables dropped. Each refers only to `users` or `devices`, which stay, so the order doesn't
/// matter.
const DROPPED_TABLES: [&str; 11] = [
    "bw_accounts",
    "bw_account_extras",
    "bw_attachments",
    "bw_devices",
    "bw_docs",
    "bw_user_key_ids",
    "bw_tries",
    "vw_rows",
    "vw_import_ids",
    "device_api_use",
    "two_step_versions",
];

/// Saved settings (`setting.<name>`) of features that are gone.
const DROPPED_SETTINGS: [&str; 10] = [
    "setting.allow_compatible_signups",
    "setting.allow_bitwarden_password_grant",
    "setting.bw_invites_auto_accept",
    "setting.push_enabled",
    "setting.push_installation_id",
    "setting.push_installation_key",
    "setting.push_relay_uri",
    "setting.push_identity_uri",
    "setting.trash_days",
    // Whether the old token key was replaced once; the key is gone, so is the note.
    "bw_token_key_rotated",
];

fn custom(error: impl std::fmt::Debug) -> DbErr {
    DbErr::Custom(format!("{error:?}"))
}

fn col(name: &str) -> Alias {
    Alias::new(name)
}

/// `DELETE FROM table WHERE column = value`, when the table exists.
async fn delete_where(
    manager: &SchemaManager<'_>,
    table: &str,
    column: &str,
    value: impl Into<sea_orm::Value>,
) -> Result<(), DbErr> {
    if !manager.has_table(table).await? {
        return Ok(());
    }
    manager
        .exec_stmt(
            Query::delete()
                .from_table(col(table))
                .and_where(Expr::col(col(column)).eq(value))
                .to_owned(),
        )
        .await
}

/// The rows of one owner: first the lineage of its changes, then the tables that hang on it, then
/// the items and the log.
async fn delete_owner_rows(
    manager: &SchemaManager<'_>,
    owner_type: i16,
    owner: Uuid,
) -> Result<(), DbErr> {
    let db = manager.get_connection();
    if manager.has_table("changes").await? && manager.has_table("change_meta").await? {
        let log = db
            .query_all(
                &Query::select()
                    .columns([col("origin"), col("seq")])
                    .from(col("changes"))
                    .and_where(Expr::col(col("owner_type")).eq(owner_type))
                    .and_where(Expr::col(col("owner_id")).eq(owner))
                    .to_owned(),
            )
            .await?;
        let mut by_origin: BTreeMap<Uuid, Vec<i64>> = BTreeMap::new();
        for row in log {
            let origin: Uuid = row.try_get("", "origin").map_err(custom)?;
            let seq: i64 = row.try_get("", "seq").map_err(custom)?;
            by_origin.entry(origin).or_default().push(seq);
        }
        delete_lineage(manager, by_origin).await?;
    }
    for table in OWNER_TABLES.iter().copied().chain(["items", "changes"]) {
        if !manager.has_table(table).await? {
            continue;
        }
        manager
            .exec_stmt(
                Query::delete()
                    .from_table(col(table))
                    .and_where(Expr::col(col("owner_type")).eq(owner_type))
                    .and_where(Expr::col(col("owner_id")).eq(owner))
                    .to_owned(),
            )
            .await?;
    }
    Ok(())
}

async fn delete_lineage(
    manager: &SchemaManager<'_>,
    by_origin: BTreeMap<Uuid, Vec<i64>>,
) -> Result<(), DbErr> {
    for (origin, seqs) in by_origin {
        for chunk in seqs.chunks(CHUNK) {
            manager
                .exec_stmt(
                    Query::delete()
                        .from_table(col("change_meta"))
                        .and_where(Expr::col(col("origin")).eq(origin))
                        .and_where(Expr::col(col("seq")).is_in(chunk.to_vec()))
                        .to_owned(),
                )
                .await?;
        }
    }
    Ok(())
}

/// Deletes a space and everything in it, as erasing the last member does.
async fn delete_space(manager: &SchemaManager<'_>, space: Uuid) -> Result<(), DbErr> {
    let db = manager.get_connection();
    if manager.has_table("groups").await? && manager.has_table("group_members").await? {
        let groups = db
            .query_all(
                &Query::select()
                    .column(col("id"))
                    .from(col("groups"))
                    .and_where(Expr::col(col("space_id")).eq(space))
                    .to_owned(),
            )
            .await?;
        let ids = groups
            .iter()
            .map(|row| row.try_get::<Uuid>("", "id").map_err(custom))
            .collect::<Result<Vec<_>, _>>()?;
        for chunk in ids.chunks(CHUNK) {
            manager
                .exec_stmt(
                    Query::delete()
                        .from_table(col("group_members"))
                        .and_where(Expr::col(col("group_id")).is_in(chunk.to_vec()))
                        .to_owned(),
                )
                .await?;
        }
    }
    delete_where(manager, "groups", "space_id", space).await?;

    if manager.has_table("collections").await? {
        let collections = db
            .query_all(
                &Query::select()
                    .column(col("id"))
                    .from(col("collections"))
                    .and_where(Expr::col(col("space_id")).eq(space))
                    .to_owned(),
            )
            .await?;
        let ids = collections
            .iter()
            .map(|row| row.try_get::<Uuid>("", "id").map_err(custom))
            .collect::<Result<Vec<_>, _>>()?;
        for chunk in ids.chunks(CHUNK) {
            for table in ["collection_grants", "collection_keys"] {
                if !manager.has_table(table).await? {
                    continue;
                }
                manager
                    .exec_stmt(
                        Query::delete()
                            .from_table(col(table))
                            .and_where(Expr::col(col("collection_id")).is_in(chunk.to_vec()))
                            .to_owned(),
                    )
                    .await?;
            }
        }
    }
    delete_where(manager, "collections", "space_id", space).await?;
    for table in SPACE_TABLES {
        delete_where(manager, table, "space_id", space).await?;
    }
    delete_where(manager, "members", "space_id", space).await?;
    delete_owner_rows(manager, OWNER_SPACE, space).await?;
    delete_where(manager, "spaces", "id", space).await
}

/// The ids in one column of the rows `select` finds.
async fn uuids(manager: &SchemaManager<'_>, select: SelectStatement) -> Result<Vec<Uuid>, DbErr> {
    manager
        .get_connection()
        .query_all(&select)
        .await?
        .iter()
        .map(|row| row.try_get_by_index::<Uuid>(0).map_err(custom))
        .collect()
}

/// Deletes the accounts made for the Bitwarden apps, and what they own.
async fn delete_compatible_accounts(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !manager.has_column("users", "mode").await? {
        return Ok(());
    }
    let users = uuids(
        manager,
        Query::select()
            .column(col("id"))
            .from(col("users"))
            .and_where(Expr::col(col("mode")).eq("compatible"))
            .to_owned(),
    )
    .await?;
    if users.is_empty() {
        return Ok(());
    }

    // The spaces they were in, to see which are left without an owner.
    let mut spaces: Vec<Uuid> = Vec::new();
    if manager.has_table("members").await? {
        for user in &users {
            spaces.extend(
                uuids(
                    manager,
                    Query::select()
                        .column(col("space_id"))
                        .from(col("members"))
                        .and_where(Expr::col(col("user_id")).eq(*user))
                        .to_owned(),
                )
                .await?,
            );
        }
        spaces.sort();
        spaces.dedup();
    }

    for user in &users {
        for (table, column) in USER_TABLES {
            delete_where(manager, table, column, *user).await?;
        }
        delete_owner_rows(manager, OWNER_USER, *user).await?;
        // The rest of the account's rows cascade from this one.
        delete_where(manager, "users", "id", *user).await?;
    }

    for space in spaces {
        if has_owner(manager, space).await? {
            continue;
        }
        if promote_owner(manager, space).await? {
            continue;
        }
        delete_space(manager, space).await?;
    }
    Ok(())
}

/// Makes the space's longest-standing confirmed admin, or else its longest-standing confirmed
/// member, its owner. False when no member is confirmed.
async fn promote_owner(manager: &SchemaManager<'_>, space: Uuid) -> Result<bool, DbErr> {
    let rows = manager
        .get_connection()
        .query_all(
            &Query::select()
                .columns([col("user_id"), col("role")])
                .from(col("members"))
                .and_where(Expr::col(col("space_id")).eq(space))
                .and_where(Expr::col(col("state")).eq("confirmed"))
                .order_by(col("confirmed_at"), Order::Asc)
                .order_by(col("invited_at"), Order::Asc)
                .order_by(col("user_id"), Order::Asc)
                .to_owned(),
        )
        .await?;
    let mut admin: Option<Uuid> = None;
    let mut member: Option<Uuid> = None;
    let mut other: Option<Uuid> = None;
    for row in rows {
        let user: Uuid = row.try_get("", "user_id").map_err(custom)?;
        let role: String = row.try_get("", "role").map_err(custom)?;
        if role == "admin" {
            admin.get_or_insert(user);
        } else if role == "member" {
            member.get_or_insert(user);
        } else if role != "owner" {
            other.get_or_insert(user);
        }
    }
    let Some(user) = admin.or(member).or(other) else {
        return Ok(false);
    };
    manager
        .exec_stmt(
            Query::update()
                .table(col("members"))
                .value(col("role"), "owner")
                .value(col("custom_permissions"), 0_i64)
                .and_where(Expr::col(col("space_id")).eq(space))
                .and_where(Expr::col(col("user_id")).eq(user))
                .to_owned(),
        )
        .await?;
    Ok(true)
}

/// Whether the space still has an owner who accepted (or was confirmed).
async fn has_owner(manager: &SchemaManager<'_>, space: Uuid) -> Result<bool, DbErr> {
    if !manager.has_table("spaces").await? || !manager.has_table("members").await? {
        return Ok(true);
    }
    if uuids(
        manager,
        Query::select()
            .column(col("id"))
            .from(col("spaces"))
            .and_where(Expr::col(col("id")).eq(space))
            .to_owned(),
    )
    .await?
    .is_empty()
    {
        // Nothing left to delete.
        return Ok(true);
    }
    Ok(!uuids(
        manager,
        Query::select()
            .column(col("user_id"))
            .from(col("members"))
            .and_where(Expr::col(col("space_id")).eq(space))
            .and_where(Expr::col(col("role")).eq("owner"))
            .and_where(Expr::col(col("state")).is_in(["accepted", "confirmed"]))
            .to_owned(),
    )
    .await?
    .is_empty())
}

/// Deletes the items of the Bitwarden cipher format that are left, for whoever owns them, with
/// their files' rows, tags, collection links and log.
async fn delete_cipher_items(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !manager.has_table("items").await? {
        return Ok(());
    }
    let db = manager.get_connection();
    let items = uuids(
        manager,
        Query::select()
            .column(col("id"))
            .from(col("items"))
            .and_where(Expr::col(col("format")).eq("bw"))
            .to_owned(),
    )
    .await?;
    for chunk in items.chunks(CHUNK) {
        if manager.has_table("changes").await? && manager.has_table("change_meta").await? {
            let log = db
                .query_all(
                    &Query::select()
                        .columns([col("origin"), col("seq")])
                        .from(col("changes"))
                        .and_where(Expr::col(col("item_id")).is_in(chunk.to_vec()))
                        .to_owned(),
                )
                .await?;
            let mut by_origin: BTreeMap<Uuid, Vec<i64>> = BTreeMap::new();
            for row in log {
                let origin: Uuid = row.try_get("", "origin").map_err(custom)?;
                let seq: i64 = row.try_get("", "seq").map_err(custom)?;
                by_origin.entry(origin).or_default().push(seq);
            }
            delete_lineage(manager, by_origin).await?;
        }
        for table in [
            "attachments",
            "item_tags",
            "item_collections",
            "item_siblings",
            "space_held_items",
            "changes",
        ] {
            if !manager.has_table(table).await? {
                continue;
            }
            manager
                .exec_stmt(
                    Query::delete()
                        .from_table(col(table))
                        .and_where(Expr::col(col("item_id")).is_in(chunk.to_vec()))
                        .to_owned(),
                )
                .await?;
        }
        manager
            .exec_stmt(
                Query::delete()
                    .from_table(col("items"))
                    .and_where(Expr::col(col("id")).is_in(chunk.to_vec()))
                    .to_owned(),
            )
            .await?;
    }
    Ok(())
}

/// Queued changes from the Bitwarden routes become changes of a server admin (`admin`).
async fn retag_pending_changes(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !manager.has_table("space_pending_changes").await? {
        return Ok(());
    }
    manager
        .exec_stmt(
            Query::update()
                .table(col("space_pending_changes"))
                .value(col("source"), "admin")
                .value(col("via"), "server admin")
                .and_where(Expr::col(col("source")).eq("bitwarden"))
                .to_owned(),
        )
        .await
}

async fn clean_settings(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if !manager.has_table("settings").await? {
        return Ok(());
    }
    for key in DROPPED_SETTINGS {
        delete_where(manager, "settings", "key", key).await?;
    }
    manager
        .exec_stmt(
            Query::update()
                .table(col("settings"))
                .value(col("value"), "queue")
                .and_where(Expr::col(col("key")).eq("setting.space_chain_external_changes"))
                .and_where(Expr::col(col("value")).eq("unchained"))
                .to_owned(),
        )
        .await
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        delete_compatible_accounts(manager).await?;
        delete_cipher_items(manager).await?;
        delete_where(manager, "item_siblings", "format", "bw").await?;

        // Devices of the Bitwarden apps, and the tokens they hold.
        if manager.has_table("devices").await? {
            delete_where(manager, "devices", "kind", "bitwarden").await?;
        }
        if manager.has_column("refresh_tokens", "api").await? {
            delete_where(manager, "refresh_tokens", "api", 2_i16).await?;
        }
        // Pending device approvals of those devices.
        delete_where(manager, "auth_requests", "device_kind", "bitwarden").await?;
        // Changes that came from the Bitwarden routes stay queued for an Admin's app to sign, as
        // changes a server admin asked for.
        retag_pending_changes(manager).await?;
        // File Sends whose bytes Kemlock does not check (the `opaque` layout only Bitwarden apps
        // wrote). The files they named are orphans, like the others above.
        delete_where(manager, "sends", "file_format", "opaque").await?;
        clean_settings(manager).await?;

        if manager.has_column("users", "mode").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("users")
                        .drop_column(col("mode"))
                        .to_owned(),
                )
                .await?;
        }
        if manager.has_column("refresh_tokens", "api").await? {
            manager
                .alter_table(
                    Table::alter()
                        .table("refresh_tokens")
                        .drop_column(col("api"))
                        .to_owned(),
                )
                .await?;
        }
        for table in DROPPED_TABLES {
            manager
                .drop_table(Table::drop().table(col(table)).if_exists().to_owned())
                .await?;
        }
        Ok(())
    }
}
