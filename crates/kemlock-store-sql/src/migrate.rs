//! Running the migrations under a lock, and loading or making this server's identity.

use crate::convert::{unix_millis, utc};
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::lease;
use crate::migration::{Migrator, job_leases_table};
use crate::tables::{job_leases, server_meta, settings};
use kemlock_app::ports::StoreError;
use kemlock_domain::{Hlc, ServerId};
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, QueryFilter,
    Statement,
};
use sea_orm_migration::{MigratorTrait, SchemaManager};
use std::path::Path;
use std::time::{Duration as StdDuration, Instant};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// The lease name two replicas starting together compete for.
const LOCK_NAME: &str = "migrations";
/// A crashed migrator's lock frees itself after this long.
const LOCK_TTL: Duration = Duration::minutes(5);
/// How long a starting replica waits for another's migration before giving up.
const LOCK_WAIT: StdDuration = StdDuration::from_secs(300);
const LOCK_POLL: StdDuration = StdDuration::from_millis(250);

/// Applies pending migrations, forward only, holding the `migrations` lease so only one replica
/// migrates at a time; a replica that loses the race waits, then finds nothing left to do.
///
/// The lock is a row in `job_leases`, so that table is created first, outside the migrations
/// (an idempotent `CREATE TABLE IF NOT EXISTS`, which is also safe if two replicas race on it).
pub(crate) async fn run(db: &DatabaseConnection) -> Result<(), StoreError> {
    let backend = db.get_database_backend();
    SchemaManager::new(db)
        .create_table(job_leases_table(backend))
        .await
        .store()?;

    let holder = Uuid::new_v4().to_string();
    let started = Instant::now();
    while !lease::try_acquire(db, LOCK_NAME, &holder, LOCK_TTL).await? {
        if started.elapsed() > LOCK_WAIT {
            return Err(StoreError::Backend(
                "timed out waiting for another process to finish migrating the database".to_owned(),
            ));
        }
        tokio::time::sleep(LOCK_POLL).await;
    }

    let mut migrated = match pre_migration_copy(db).await {
        Ok(()) => Migrator::up(db, None).await.store(),
        Err(e) => Err(e),
    };
    if migrated.is_ok() {
        // The upgrade is over: the next one makes its own copy.
        migrated = clear_copy_mark(db).await;
    }
    if migrated.is_ok() {
        prune_after_migration(db).await;
    }
    if let Err(err) = lease::release(db, LOCK_NAME, &holder).await {
        tracing::warn!(%err, "could not release the migration lock; it expires on its own");
    }
    migrated
}

/// How many migrations are waiting on the existing database at `url`, without applying any: 0 for
/// a database that is new (or empty) or up to date. The server asks before it connects, so it can
/// write a backup archive first on PostgreSQL and MySQL, where there is no file to copy.
pub async fn pending_migrations(url: &str) -> Result<usize, StoreError> {
    let mut options = sea_orm::ConnectOptions::new(url.to_owned());
    options.max_connections(1).sqlx_logging(false);
    let db = sea_orm::Database::connect(options)
        .await
        .map_err(|e| crate::connect::connect_error(url, e))?;
    let pending = Migrator::get_pending_migrations_read_only(&db)
        .await
        .store();
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the migration check's connection");
    }
    let pending = pending?.len();
    Ok(if pending == Migrator::migrations().len() {
        0
    } else {
        pending
    })
}

/// The `(key, value)` rows of `settings` whose key starts with `prefix`, read from the database at
/// `url` as it is: before a migration, what the console saved decides whether a backup is written.
pub async fn settings_without_migrating(
    url: &str,
    prefix: &str,
) -> Result<Vec<(String, String)>, StoreError> {
    let db = crate::connect::raw(url).await?;
    let rows = match SchemaManager::new(&db).has_table("settings").await {
        Ok(false) => Ok(Vec::new()),
        Ok(true) => settings::Entity::find().all(&db).await.store(),
        Err(e) => Err(map_db(e)),
    };
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the settings check's connection");
    }
    Ok(rows?
        .into_iter()
        .filter(|row| row.key.starts_with(prefix))
        .map(|row| (row.key, row.value))
        .collect())
}

/// Saves a `settings` value in the database at `url` as it is, before its migrations.
pub async fn put_setting_without_migrating(
    url: &str,
    key: &str,
    value: &str,
) -> Result<(), StoreError> {
    let db = crate::connect::raw(url).await?;
    let row = settings::ActiveModel {
        key: Set(key.to_owned()),
        value: Set(value.to_owned()),
    };
    let saved = settings::Entity::insert(row)
        .on_conflict(
            OnConflict::column(settings::Column::Key)
                .update_column(settings::Column::Value)
                .to_owned(),
        )
        .exec(&db)
        .await
        .map(drop)
        .store();
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the settings connection");
    }
    saved
}

/// This server's id: read from `server_meta`, or made (UUID v4) on the first start and stored.
/// Two replicas starting on a fresh database agree on the id of whichever inserted first.
pub(crate) async fn load_or_create_server_id(
    db: &DatabaseConnection,
) -> Result<ServerId, StoreError> {
    if let Some(row) = server_meta::Entity::find_by_id(server_meta::ROW_ID)
        .one(db)
        .await
        .store()?
    {
        return Ok(ServerId(row.server_id));
    }

    let fresh = server_meta::ActiveModel {
        id: Set(server_meta::ROW_ID),
        server_id: Set(Uuid::new_v4()),
        created_at: Set(utc(OffsetDateTime::now_utc())),
        next_seq: Set(1),
        last_hlc: Set(0),
    };
    match server_meta::Entity::insert(fresh).exec(db).await {
        Ok(_) => {}
        // Another replica made the row first; read theirs.
        Err(err) if is_unique_violation(&err) => {}
        Err(err) => return Err(map_db(err)),
    }
    server_meta::Entity::find_by_id(server_meta::ROW_ID)
        .one(db)
        .await
        .store()?
        .map(|row| ServerId(row.server_id))
        .ok_or_else(|| StoreError::Backend("server_meta has no row after creating it".to_owned()))
}

/// How far ahead of the wall clock a stored HLC time may be before start-up treats it as damage:
/// a day, far more than clock skew between servers or a client's wrong clock explains.
const CLOCK_REPAIR_AHEAD_MS: u64 = 24 * 60 * 60 * 1000;

/// Puts `server_meta.last_hlc` back to the wall clock when it is far in the future (or out of
/// range), which is what a peer's change record with a huge HLC time used to leave behind: every
/// later write took a time above what the column holds and failed. Returns whether it changed.
/// Items that already carry the large time keep it; only what this server writes next is affected.
pub(crate) async fn repair_future_clock(
    db: &DatabaseConnection,
    now: OffsetDateTime,
) -> Result<bool, StoreError> {
    let Some(meta) = server_meta::Entity::find_by_id(server_meta::ROW_ID)
        .one(db)
        .await
        .store()?
    else {
        return Ok(false);
    };
    let now_ms = unix_millis(now);
    let limit = Hlc::from_parts(now_ms.saturating_add(CLOCK_REPAIR_AHEAD_MS), 0);
    let damaged = !u64::try_from(meta.last_hlc).is_ok_and(|stored| stored <= limit.0);
    if !damaged {
        return Ok(false);
    }
    let repaired = Hlc::from_parts(now_ms, 0);
    server_meta::Entity::update_many()
        .col_expr(
            server_meta::Column::LastHlc,
            Expr::value(i64::try_from(repaired.0).unwrap_or(i64::MAX)),
        )
        .filter(server_meta::Column::Id.eq(server_meta::ROW_ID))
        .exec(db)
        .await
        .store()?;
    tracing::warn!(
        was = meta.last_hlc,
        now = repaired.0,
        "the stored change clock was far in the future (a peer's record, most likely): set back to the wall clock"
    );
    Ok(true)
}

/// The file a SQLite database is copied to before migrations change it, inside the database's own
/// folder: `<data>/backups/pre-<version>.sqlite3`, where `kemlock-cli restore --pre-migration`
/// looks for it.
pub fn pre_migration_path(database_file: &Path) -> std::path::PathBuf {
    database_file
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("backups")
        .join(format!("pre-{}.sqlite3", env!("CARGO_PKG_VERSION")))
}

/// How many pre-migration copies are always kept, newest first, whatever their age: the one just
/// made and the ones of the upgrades before it, so a rollback of the last three upgrades is
/// possible.
pub(crate) const KEEP_PRE_MIGRATION_COPIES: usize = 3;
/// How long a copy beyond those, or a database a rollback moved aside, is kept.
const OLD_COPY_MAX_AGE: StdDuration = StdDuration::from_secs(30 * 24 * 60 * 60);

/// Removes the pre-migration copies nothing needs any more from `folder` (`<data>/backups`): each
/// is the whole database in plain, so they are not kept for ever. The newest
/// [`KEEP_PRE_MIGRATION_COPIES`] stay; of the others, and of the `replaced-*` databases a
/// `restore --pre-migration` moved aside, those last written more than [`OLD_COPY_MAX_AGE`] before
/// `now` go, with their `-wal` and `-shm` files. Returns how many files went. A file that can't
/// be read or removed is left and logged.
pub(crate) fn prune_old_copies(folder: &Path, now: std::time::SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    let mut pre: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    let mut replaced: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(modified) = entry.metadata().and_then(|meta| meta.modified()) else {
            continue;
        };
        if name.starts_with("pre-") && name.ends_with(".sqlite3") {
            pre.push((modified, entry.path()));
        } else if name.starts_with("replaced-") && name.ends_with(".sqlite3") {
            replaced.push((modified, entry.path()));
        }
    }
    pre.sort_by_key(|b| std::cmp::Reverse(b.0));
    let doomed = pre
        .into_iter()
        .skip(KEEP_PRE_MIGRATION_COPIES)
        .chain(replaced)
        .filter(|(modified, _)| {
            now.duration_since(*modified)
                .is_ok_and(|age| age > OLD_COPY_MAX_AGE)
        });
    let mut removed = 0;
    for (_, path) in doomed {
        for suffix in ["", "-wal", "-shm"] {
            let mut name = path.clone().into_os_string();
            name.push(suffix);
            let file = std::path::PathBuf::from(name);
            if !file.exists() {
                continue;
            }
            match std::fs::remove_file(&file) {
                Ok(()) => removed += 1,
                Err(e) => {
                    tracing::warn!(copy = %file.display(), error = %e, "couldn't remove an old database copy");
                }
            }
        }
    }
    removed
}

/// After a migration that worked, prunes the old copies beside a SQLite database.
async fn prune_after_migration(db: &DatabaseConnection) {
    if db.get_database_backend() != DbBackend::Sqlite {
        return;
    }
    let Ok(Some(row)) = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT file FROM pragma_database_list WHERE name = 'main'",
        ))
        .await
    else {
        return;
    };
    let Ok(file) = row.try_get_by_index::<String>(0) else {
        return;
    };
    if file.is_empty() {
        return;
    }
    let target = pre_migration_path(Path::new(&file));
    if let Some(folder) = target.parent() {
        let removed = prune_old_copies(folder, std::time::SystemTime::now());
        if removed > 0 {
            tracing::info!(removed, "removed old copies of the database");
        }
    }
}

/// The `job_leases` row that says the copy for an upgrade is complete: its `holder` is the version
/// upgraded to and how many migrations had run. It is there from the copy until the migrations have run. `job_leases` is made
/// before any migration and is in no backup, so a restored database never claims a copy.
const COPY_MARK: &str = "pre-migration-copy";

async fn copy_mark(db: &DatabaseConnection) -> Result<Option<String>, StoreError> {
    Ok(job_leases::Entity::find_by_id(COPY_MARK.to_owned())
        .one(db)
        .await
        .store()?
        .map(|row| row.holder))
}

async fn set_copy_mark(db: &DatabaseConnection, mark: &str) -> Result<(), StoreError> {
    clear_copy_mark(db).await?;
    job_leases::Entity::insert(job_leases::ActiveModel {
        name: Set(COPY_MARK.to_owned()),
        holder: Set(mark.to_owned()),
        expires_at: Set(utc(OffsetDateTime::now_utc())),
    })
    .exec(db)
    .await
    .store()?;
    Ok(())
}

async fn clear_copy_mark(db: &DatabaseConnection) -> Result<(), StoreError> {
    job_leases::Entity::delete_many()
        .filter(job_leases::Column::Name.eq(COPY_MARK))
        .exec(db)
        .await
        .store()?;
    Ok(())
}

/// Refuses the database at `url` when SQLite finds it damaged or it is no database. Nothing is
/// changed.
pub async fn check_database(url: &str) -> Result<(), StoreError> {
    let db = crate::connect::raw(url).await?;
    let checked = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "PRAGMA quick_check(1)",
        ))
        .await
        .store()
        .and_then(|row| match row {
            Some(row) => row.try_get_by_index::<String>(0).store(),
            None => Ok(String::new()),
        });
    // An empty file is a sound database to SQLite, so it must also be this server's.
    let ours = SchemaManager::new(&db)
        .has_table("server_meta")
        .await
        .store();
    if let Err(e) = db.close().await {
        tracing::warn!(error = %e, "couldn't close the checked database");
    }
    let answer = checked?;
    if answer != "ok" {
        return Err(StoreError::Backend(format!(
            "the database is damaged: {answer}"
        )));
    }
    if !ours? {
        return Err(StoreError::Backend(
            "it is no database of this server".to_owned(),
        ));
    }
    Ok(())
}

/// On SQLite, before pending migrations change an existing database, copies it to
/// `pre-<version>.sqlite3` (design, "Upgrades"). The copy is `VACUUM INTO`: one consistent
/// snapshot taken in a read transaction, which writers (in WAL mode) do not wait for. It is
/// written beside its place and renamed into it, so a copy that a crash or a full disk cut short
/// is never taken for one. A new database, an in-memory one, and a database with nothing pending
/// are left alone. The copy an unfinished upgrade to this version made is kept once that upgrade
/// got a migration further: it is from before the first. With none applied since, the database is
/// copied again, as the release before may have run and written to it in between; the older copy
/// is kept beside it, once. Any other file of that name (an upgrade that finished, was rolled back
/// and is run again) is renamed, not trusted. PostgreSQL and MySQL have no file to copy; the
/// server writes a backup archive first when backups are set up.
async fn pre_migration_copy(db: &DatabaseConnection) -> Result<(), StoreError> {
    if db.get_database_backend() != DbBackend::Sqlite {
        return Ok(());
    }
    let pending = Migrator::get_pending_migrations_read_only(db)
        .await
        .store()?;
    if pending.is_empty() || pending.len() == Migrator::migrations().len() {
        return Ok(());
    }
    let row = db
        .query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT file FROM pragma_database_list WHERE name = 'main'",
        ))
        .await
        .store()?;
    let Some(row) = row else {
        return Ok(());
    };
    let file: String = row.try_get_by_index(0).store()?;
    if file.is_empty() {
        return Ok(());
    }
    let version = env!("CARGO_PKG_VERSION");
    let target = pre_migration_path(Path::new(&file));
    let applied = Migrator::migrations().len() - pending.len();
    // How many migrations the database had when this version's unfinished upgrade copied it.
    let copied_at = copy_mark(db).await?.and_then(|mark| {
        let (by, count) = mark.split_once(' ')?;
        (by == version).then(|| count.parse::<usize>().ok())?
    });
    if target.exists() && copied_at.is_some_and(|then| applied > then) {
        tracing::info!(copy = %target.display(), "keeping the earlier pre-migration copy");
        return Ok(());
    }
    let folder = target.parent().unwrap_or_else(|| Path::new("."));
    let failed = |what: &str, e: std::io::Error| {
        StoreError::Backend(format!(
            "the copy before the upgrade: can't {what} in {}: {e}",
            folder.display()
        ))
    };
    std::fs::create_dir_all(folder).map_err(|e| failed("make the folder", e))?;
    remove_partial_copies(folder);
    let partial = folder.join(format!("pre-{version}.sqlite3.partial"));
    let literal = partial.to_string_lossy().replace('\'', "''");
    db.execute_unprepared(&format!("VACUUM INTO '{literal}'"))
        .await
        .store()?;
    // The leases in it are this process's and its replicas', the one for this migration among them:
    // whoever opens the copy (a rollback) would wait for them to lapse.
    db.execute_unprepared(&format!(
        "ATTACH DATABASE '{literal}' AS copied; DELETE FROM copied.job_leases; DETACH DATABASE copied;"
    ))
    .await
    .store()?;
    // A copy of the whole database: private like the database itself.
    if let Err(e) = crate::connect::restrict_to_owner(&partial) {
        tracing::warn!(copy = %partial.display(), error = %e, "couldn't make the copy readable by its owner only");
    }
    std::fs::File::options()
        .write(true)
        .open(&partial)
        .and_then(|copy| copy.sync_all())
        .map_err(|e| failed("write the copy", e))?;
    let previous = folder.join(format!("pre-{version}-previous.sqlite3"));
    let aside = match copied_at {
        None => Some(free_name(folder, version)),
        // Tried again with nothing applied: the first try's copy is kept, the later ones are
        // replaced, so a restart loop doesn't fill the disk.
        Some(_) => (!previous.exists()).then_some(previous),
    };
    if target.exists()
        && let Some(aside) = aside
    {
        std::fs::rename(&target, &aside).map_err(|e| failed("rename the older copy", e))?;
        tracing::warn!(copy = %aside.display(), "an older copy under this version's name was renamed");
    }
    std::fs::rename(&partial, &target).map_err(|e| failed("name the copy", e))?;
    #[cfg(unix)]
    std::fs::File::open(folder)
        .and_then(|folder| folder.sync_all())
        .map_err(|e| failed("write the folder", e))?;
    set_copy_mark(db, &format!("{version} {applied}")).await?;
    tracing::info!(copy = %target.display(), pending = pending.len(), "copied the database before migrating");
    Ok(())
}

/// Removes copies that were never finished (each is as large as the database).
fn remove_partial_copies(folder: &Path) {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("pre-")
            && name.ends_with(".sqlite3.partial")
            && let Err(e) = std::fs::remove_file(entry.path())
        {
            tracing::warn!(copy = %entry.path().display(), error = %e, "couldn't remove an unfinished database copy");
        }
    }
}

/// A name of this version's copies that no file has: `pre-<version>-<time>.sqlite3`.
fn free_name(folder: &Path, version: &str) -> std::path::PathBuf {
    let mut time = OffsetDateTime::now_utc().unix_timestamp();
    loop {
        let path = folder.join(format!("pre-{version}-{time}.sqlite3"));
        if !path.exists() {
            return path;
        }
        time += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_copy_sits_in_a_backups_folder_beside_the_database() {
        let path = pre_migration_path(Path::new("data/db.sqlite3"));
        let expected = Path::new("data")
            .join("backups")
            .join(format!("pre-{}.sqlite3", env!("CARGO_PKG_VERSION")));
        assert_eq!(path, expected);
    }

    /// A file database that says `missing` migrations are still to run, their records kept in
    /// `forgotten`.
    async fn behind(path: &Path, missing: usize) -> DatabaseConnection {
        let url = format!(
            "sqlite://{}?mode=rwc",
            path.to_string_lossy().replace('\\', "/")
        );
        let db = crate::connect::raw(&url).await.expect("opens");
        run(&db).await.expect("migrates");
        // The last records go; `get_pending` sees them as still to run.
        let last =
            format!("SELECT version FROM seaql_migrations ORDER BY version DESC LIMIT {missing}");
        for sql in [
            format!(
                "CREATE TABLE forgotten AS SELECT * FROM seaql_migrations \
                 WHERE version IN ({last})"
            ),
            format!("DELETE FROM seaql_migrations WHERE version IN ({last})"),
        ] {
            db.execute_unprepared(&sql).await.expect("forgets");
        }
        db
    }

    #[tokio::test]
    async fn a_copy_is_kept_once_its_upgrade_got_further_and_made_again_when_it_did_not() {
        let folder = tempfile::tempdir().expect("a folder");
        let database = folder.path().join("db.sqlite3");
        let db = behind(&database, 2).await;
        let copy = pre_migration_path(&database);
        let backups = copy.parent().expect("a folder").to_path_buf();
        std::fs::create_dir_all(&backups).expect("made");
        let previous = backups.join(format!(
            "pre-{}-previous.sqlite3",
            env!("CARGO_PKG_VERSION")
        ));
        let files = || std::fs::read_dir(&backups).expect("the folder").count();
        // What a crash in the middle of a copy left.
        std::fs::write(&copy, b"half a copy").expect("written");

        pre_migration_copy(&db).await.expect("copies");
        let first = std::fs::read(&copy).expect("the copy");
        assert!(first.starts_with(b"SQLite format 3"));
        assert_eq!(files(), 2);

        // Nothing was applied since, and the release before may have written: a new copy, with
        // the first one kept, however often it is tried.
        db.execute_unprepared("CREATE TABLE written_since (id INTEGER)")
            .await
            .expect("a write");
        pre_migration_copy(&db).await.expect("copies again");
        assert_ne!(std::fs::read(&copy).expect("the copy"), first);
        assert_eq!(std::fs::read(&previous).expect("the first"), first);
        pre_migration_copy(&db).await.expect("and again");
        assert_eq!(std::fs::read(&previous).expect("the first"), first);
        assert_eq!(files(), 3);

        // It got one migration further and failed: the copy from before it stays as it is.
        let made = std::fs::read(&copy).expect("the copy");
        db.execute_unprepared(
            "INSERT INTO seaql_migrations SELECT * FROM forgotten ORDER BY version LIMIT 1",
        )
        .await
        .expect("one applied");
        pre_migration_copy(&db).await.expect("keeps");
        assert_eq!(std::fs::read(&copy).expect("the copy"), made);

        // It finished, was rolled back, and runs again: a new copy, and the old one stays too.
        clear_copy_mark(&db).await.expect("finished");
        pre_migration_copy(&db).await.expect("copies again");
        assert_ne!(std::fs::read(&copy).expect("the copy"), made);
        assert_eq!(files(), 4);
    }

    fn touch_old(path: &Path, days: u64) {
        std::fs::write(path, b"x").expect("a file");
        let when = std::time::SystemTime::now() - std::time::Duration::from_secs(days * 86_400);
        std::fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(when)
            .expect("set the time");
    }

    #[test]
    fn old_copies_go_and_the_newest_three_and_the_recent_stay() {
        let folder = tempfile::tempdir().expect("a folder");
        let at = |name: &str| folder.path().join(name);
        touch_old(&at("pre-1.0.sqlite3"), 200);
        touch_old(&at("pre-1.1.sqlite3"), 120);
        touch_old(&at("pre-1.2.sqlite3"), 90);
        touch_old(&at("pre-1.3.sqlite3"), 60);
        touch_old(&at("pre-1.4.sqlite3"), 50);
        // A rollback moved a database aside long ago, with its journal; another only last week.
        touch_old(&at("replaced-1.sqlite3"), 45);
        touch_old(&at("replaced-1.sqlite3-wal"), 45);
        touch_old(&at("replaced-2.sqlite3"), 7);
        touch_old(&at("keep-me.txt"), 400);

        let removed = prune_old_copies(folder.path(), std::time::SystemTime::now());

        // The three newest copies stay even though they are old; the two before them are over 30
        // days old and go. The old replaced database goes with its journal; the recent one stays.
        assert_eq!(removed, 4);
        for gone in [
            "pre-1.0.sqlite3",
            "pre-1.1.sqlite3",
            "replaced-1.sqlite3",
            "replaced-1.sqlite3-wal",
        ] {
            assert!(!at(gone).exists(), "{gone}");
        }
        for kept in [
            "pre-1.2.sqlite3",
            "pre-1.3.sqlite3",
            "pre-1.4.sqlite3",
            "replaced-2.sqlite3",
            "keep-me.txt",
        ] {
            assert!(at(kept).exists(), "{kept}");
        }
    }

    #[test]
    fn a_missing_folder_prunes_nothing() {
        assert_eq!(
            prune_old_copies(
                Path::new("no-such-folder-for-prune"),
                std::time::SystemTime::now()
            ),
            0
        );
    }

    #[test]
    fn only_the_newest_three_old_copies_are_kept_and_nothing_else_is_touched() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let now = std::time::SystemTime::now();
        // All older than the 30 days a copy beyond the newest three is kept for.
        for (age_days, name) in [
            (45, "pre-0.1.1.sqlite3"),
            (44, "pre-0.1.2.sqlite3"),
            (43, "pre-0.1.3.sqlite3"),
            (42, "pre-0.1.4.sqlite3"),
            (41, "pre-0.1.5.sqlite3"),
        ] {
            let path = dir.path().join(name);
            let file = std::fs::File::create(&path).expect("a copy");
            file.set_modified(now - std::time::Duration::from_secs(age_days * 86_400))
                .expect("an age");
        }
        std::fs::write(
            dir.path().join("kemlock-premigration-0.1.4.tar.zst.age"),
            b"x",
        )
        .expect("an archive");
        std::fs::write(dir.path().join("notes.txt"), b"x").expect("a file");

        assert_eq!(prune_old_copies(dir.path(), now), 2);

        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .expect("a folder")
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [
                "kemlock-premigration-0.1.4.tar.zst.age",
                "notes.txt",
                "pre-0.1.3.sqlite3",
                "pre-0.1.4.sqlite3",
                "pre-0.1.5.sqlite3",
            ]
        );
        // Nothing more to remove now: the three that are left are the ones always kept.
        assert_eq!(prune_old_copies(dir.path(), now), 0);
    }
}
