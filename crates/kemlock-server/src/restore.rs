//! Restoring from a backup, the restore drill, and putting a pre-migration copy back
//! (`kemlock-cli restore`).
//!
//! - [`restore`] replaces this server's database and files with an archive's. It needs the age
//!   identity (the secret half of the recipient the archive was encrypted to) and, when the data
//!   folder has none, the `server.key` that was stored apart: the archive holds the sealed OPAQUE
//!   and token-signing secrets but never the key that opens them.
//! - [`restore_check`] is the drill (`restore --check`): it restores the archive into a scratch
//!   folder, starts a read-only server there and compares row counts and file hashes with the
//!   archive's manifest. It touches nothing else.
//! - [`restore_pre_migration`] puts back the copy of the SQLite database the server made before it
//!   migrated, and says what it did with the database it replaced.

use crate::app::build;
use crate::backups::{existing_server_key, manifest_mac_key, sqlite_file, with_suffix};
use crate::config::{Config, LogFormat};
use axum::http::{Method, StatusCode};
use axum::response::IntoResponse;
use axum::response::Response;
use kemlock_backup::{
    AgeIdentity, Attachments, BACKUP_PREFIX, DRILL_WORK, INSPECT_WORK, MacKey, Manifest,
    RESTORE_WORK, UNFINISHED_RESTORE_FILE, archive_time, check_manifest_mac, create_private_file,
    is_never_restored, is_restorable_config_name, is_restorable_data_file, parse_identity,
    read_archive, verify_unpacked, work_folder,
};
use kemlock_store_sql::{SnapshotTable, SqlStore};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// What `restore` was given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreOptions {
    pub archive: PathBuf,
    /// The age identity file (`AGE-SECRET-KEY-1...`).
    pub identity: PathBuf,
    /// A copy of the `server.key` of the server that made the archive.
    pub server_key: Option<PathBuf>,
    /// Restore an archive whose authentication code is missing, wrong or can't be checked for want
    /// of the key (`--allow-unauthenticated`): for archives made before they were authenticated.
    pub allow_unauthenticated: bool,
}

/// What a restore did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreReport {
    /// When the archive was made.
    pub created_at: String,
    pub tables: usize,
    pub rows: u64,
    pub files: usize,
    pub server_key_installed: bool,
    /// Things the operator should know: what was skipped and why.
    pub notes: Vec<String>,
}

/// What the drill found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillReport {
    pub created_at: String,
    pub tables: usize,
    pub rows: u64,
    pub files: usize,
    /// A read-only server started over the restored data and answered `/alive` and `/health`.
    pub server_started: bool,
    /// It refused a write.
    pub writes_refused: bool,
    /// The archive's authentication code was checked against the server key and was right. False
    /// only when the drill was told to take an archive unauthenticated.
    pub authenticated: bool,
}

fn read_identity(path: &Path) -> Result<AgeIdentity, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("can't read the identity file {}: {e}", path.display()))?;
    parse_identity(&text).map_err(|e| e.to_string())
}

/// What a restore does about an archive's authentication code.
///
/// An archive is encrypted to a public recipient, so anyone who can write the backup destination
/// can make one. The code in `manifest.mac` is made under a key derived from the `server.key` of
/// the server that wrote the archive, so with that key at hand the code shows the archive is that
/// server's. Without the key, or with a missing or wrong code, the archive is restored only when
/// the operator says so (`--allow-unauthenticated`), which is for archives made before they were
/// authenticated. `Ok(Some(note))` means the archive was let through unchecked, and why.
fn authenticate(
    dir: &Path,
    key: Option<&MacKey>,
    allow_unauthenticated: bool,
) -> Result<Option<String>, String> {
    match (key, allow_unauthenticated) {
        (Some(key), allow) => match check_manifest_mac(dir, key) {
            Ok(()) => Ok(None),
            Err(e) if allow => Ok(Some(format!(
                "the archive was NOT authenticated ({e}); it was restored because \
                 --allow-unauthenticated was given"
            ))),
            Err(e) => Err(format!(
                "{e}. A restore trusts an archive only when it carries the code of this \
                 server.key. If you made this archive yourself, before archives were \
                 authenticated, check it with the drill and restore it with \
                 --allow-unauthenticated. Nothing was changed"
            )),
        },
        (None, true) => Ok(Some(
            "the archive was NOT authenticated: no server.key was given to check it against; it \
             was restored because --allow-unauthenticated was given"
                .to_owned(),
        )),
        (None, false) => Err(
            "the archive can't be checked: give the server.key of the server that made it \
             (--server-key <file>) so its authentication code can be verified, or restore it \
             unchecked with --allow-unauthenticated if you made it and trust it. Nothing was \
             changed"
                .to_owned(),
        ),
    }
}

/// Decrypts and unpacks the archive into `dest`, checks its authentication code (see
/// [`authenticate`]) and checks it against its manifest. The note says the archive went through
/// unauthenticated.
async fn unpack(
    archive: &Path,
    identity: &Path,
    dest: &Path,
    key: Option<MacKey>,
    allow_unauthenticated: bool,
) -> Result<(Manifest, Option<String>), String> {
    let identity = read_identity(identity)?;
    let archive = archive.to_owned();
    let dest = dest.to_owned();
    tokio::task::spawn_blocking(move || {
        read_archive(&archive, &identity, &dest).map_err(|e| e.to_string())?;
        // Before the manifest is trusted for anything: its code first.
        let note = authenticate(&dest, key.as_ref(), allow_unauthenticated)?;
        let manifest = verify_unpacked(&dest).map_err(|e| e.to_string())?;
        Ok((manifest, note))
    })
    .await
    .map_err(|e| format!("the unpacking task stopped: {e}"))?
}

/// Copies `from` to `to`, which only its owner can read afterwards: what is restored may be
/// a sealed secret or an attachment, and `std::fs::copy` would give the target the
/// mode the unpacked file happened to have.
fn copy_file(from: &Path, to: &Path) -> Result<(), String> {
    if let Some(parent) = to.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("can't make {}: {e}", parent.display()))?;
    }
    let failed =
        |e: std::io::Error| format!("can't copy {} to {}: {e}", from.display(), to.display());
    let mut source = std::fs::File::open(from).map_err(failed)?;
    let mut target = kemlock_backup::create_private_file(to).map_err(failed)?;
    std::io::copy(&mut source, &mut target)
        .and_then(|_| target.sync_all())
        .map_err(failed)
}

/// Writes `server.key` at `path` as the server does when it makes one: a new file that only its
/// owner can read.
fn write_server_key(path: &Path, key: &[u8]) -> Result<(), String> {
    let mut file = crate::keys::create_private(path)
        .map_err(|e| format!("can't write {}: {e}", path.display()))?;
    std::io::Write::write_all(&mut file, key)
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("can't write {}: {e}", path.display()))
}

fn snapshot_tables(manifest: &Manifest) -> Vec<SnapshotTable> {
    manifest
        .tables
        .iter()
        .map(|t| SnapshotTable {
            name: t.name.clone(),
            columns: t.columns.clone(),
            rows: t.rows,
        })
        .collect()
}

/// A key file's 32 bytes.
fn read_server_key(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("can't read the server key {}: {e}", path.display()))?;
    if bytes.len() != 32 {
        return Err(format!(
            "{} must be exactly 32 bytes: is it the server.key file?",
            path.display()
        ));
    }
    Ok(bytes)
}

/// A file of the archive that is written beside its place (`<place>.restoring`) before the rows
/// are touched, and renamed into it once they are back: what can fail (a full disk, a folder that
/// can't be written) fails while nothing has changed.
struct Staged {
    beside: PathBuf,
    place: PathBuf,
}

/// Moves `from`, a file of the unpacked archive, beside `place`; copies it where it can't be moved
/// (another file system).
fn stage(from: &Path, place: &Path) -> Result<Staged, String> {
    if place.is_dir() {
        return Err(format!(
            "{} is a folder, where the archive has a file",
            place.display()
        ));
    }
    let beside = with_suffix(place, ".restoring");
    if let Some(parent) = place.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("can't make {}: {e}", parent.display()))?;
    }
    if std::fs::rename(from, &beside).is_ok() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&beside, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("can't make {} private: {e}", beside.display()))?;
            std::fs::File::open(&beside)
                .and_then(|file| file.sync_all())
                .map_err(|e| format!("can't write {}: {e}", beside.display()))?;
        }
    } else if let Err(e) = copy_file(from, &beside) {
        let _ = std::fs::remove_file(&beside);
        return Err(e);
    }
    Ok(Staged {
        beside,
        place: place.to_owned(),
    })
}

fn discard(staged: &[Staged]) {
    for file in staged {
        if let Err(e) = std::fs::remove_file(&file.beside) {
            tracing::warn!(file = %file.beside.display(), error = %e, "couldn't remove a staged file");
        }
    }
}

/// Why no server may start on `data_folder`, and no new key file may be made in it: a restore
/// into it was cut off, or failed after it had changed the database. `None` when there is no note
/// of the kind, which [`restore`] keeps from before it changes the rows until every file is there.
pub fn unfinished_restore(data_folder: &Path) -> Option<String> {
    let note = data_folder.join(UNFINISHED_RESTORE_FILE);
    note.try_exists().unwrap_or(true).then(|| {
        format!(
            "a restore did not finish ({} is there): run the same `kemlock-cli restore` again \
             before starting the server",
            note.display()
        )
    })
}

/// What the note of a restore of an archive says.
const ARCHIVE_NOTE: &str = "archive";
/// What the note of a `--pre-migration` restore says, before the name it moves the database aside
/// under.
const PRE_MIGRATION_NOTE: &str = "pre-migration ";

/// What the note says now; `None` when there is none.
fn read_unfinished_note(data_folder: &Path) -> Result<Option<String>, String> {
    let note = data_folder.join(UNFINISHED_RESTORE_FILE);
    match std::fs::read_to_string(&note) {
        Ok(said) => Ok(Some(said)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("can't read {}: {e}", note.display())),
    }
}

/// Writes the note, durably.
fn write_unfinished_note(data_folder: &Path, says: &str) -> Result<(), String> {
    let note = data_folder.join(UNFINISHED_RESTORE_FILE);
    create_private_file(&note)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, says.as_bytes())?;
            file.sync_all()
        })
        .map_err(|e| format!("can't write {}: {e}", note.display()))?;
    sync_folder(data_folder);
    Ok(())
}

fn remove_unfinished_note(data_folder: &Path) -> Result<(), String> {
    let note = data_folder.join(UNFINISHED_RESTORE_FILE);
    std::fs::remove_file(&note).map_err(|e| {
        format!(
            "couldn't remove {}: delete it before starting the server ({e})",
            note.display()
        )
    })
}

/// Has a folder's new and renamed entries on the disk. Not everywhere possible, so best effort.
fn sync_folder(folder: &Path) {
    #[cfg(unix)]
    let _ = std::fs::File::open(folder).and_then(|f| f.sync_all());
    #[cfg(not(unix))]
    let _ = folder;
}

/// Renames the staged files into their places and, once every one is there, removes the note of
/// the unfinished restore. Every file is tried, so that as few as possible are missing.
fn put_in_place(staged: &[Staged], data_folder: &Path) -> Result<usize, String> {
    let mut failed = Vec::new();
    let mut folders = std::collections::BTreeSet::new();
    for file in staged {
        match std::fs::rename(&file.beside, &file.place) {
            Ok(()) => folders.extend(file.place.parent()),
            Err(e) => failed.push(format!("{}: {e}", file.place.display())),
        }
    }
    folders.into_iter().for_each(sync_folder);
    if !failed.is_empty() {
        return Err(format!(
            "the database is restored, but these files couldn't be put in place: {}. Correct \
             that and run the restore again before starting the server",
            failed.join("; ")
        ));
    }
    remove_unfinished_note(data_folder)?;
    Ok(staged.len())
}

fn data_name(path: &str) -> Option<&str> {
    path.strip_prefix("data/").filter(|n| !n.contains('/'))
}

/// What a restore says about a file of the archive's `data/` that it doesn't install. A key or a
/// database file is one a backup of this server never writes now, but older ones (and a data
/// folder beside a PostgreSQL server with a stray `*.db`) may hold; it is skipped, never copied.
fn skipped_data_file_note(name: &str) -> String {
    if is_never_restored(name) {
        format!("data/{name} is a key or a database file, which a restore never installs: skipped")
    } else {
        format!("data/{name} isn't a file a restore installs, so it was skipped")
    }
}

/// What to tell the operator about an archive's age and name before it replaces everything: the
/// archive's own `created_at` is what counts, and the names in its folder show whether a newer
/// backup exists and whether the file was renamed. An older archive put under a newer one's name
/// is a way to roll a server back to a state an attacker (or a mistake) prefers.
pub fn archive_warnings(archive: &Path, created_at: &str) -> Vec<String> {
    let mut warnings = Vec::new();
    let Ok(made) =
        OffsetDateTime::parse(created_at, &time::format_description::well_known::Rfc3339)
    else {
        return warnings;
    };
    let Some(name) = archive
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
    else {
        return warnings;
    };
    if let Some(named) = archive_time(&name)
        && (named - made).whole_seconds().abs() > 1
    {
        warnings.push(format!(
            "the file name says {name} was made at {named}, but the archive says {created_at}: \
             was it renamed?"
        ));
    }
    if name.starts_with(BACKUP_PREFIX) {
        let folder = archive
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let newest = std::fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with(BACKUP_PREFIX))
            .filter_map(|n| archive_time(&n).map(|at| (at, n)))
            .max();
        if let Some((at, newer)) = newest
            && at > made
            && (at - made).whole_seconds() > 1
        {
            warnings.push(format!(
                "this is not the newest archive: {newer} in the same folder is from {at}, and \
                 restoring this one goes back to {created_at}"
            ));
        }
    }
    warnings
}

/// What `inspect_archive` found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInfo {
    /// When the archive says it was made.
    pub created_at: String,
    pub tables: usize,
    pub rows: u64,
    pub files: usize,
    /// Why the operator might not want this archive (see [`archive_warnings`]).
    pub warnings: Vec<String>,
}

/// Opens the archive far enough to say what it is, changing nothing: decrypts and unpacks it into a
/// scratch folder under the data folder, checks its authentication code (as `restore` does, with
/// the key given or the data folder's own) and its manifest, and reports. `kemlock-cli restore`
/// shows this before it asks for `--yes`.
pub async fn inspect_archive(
    config: &Config,
    options: &RestoreOptions,
) -> Result<ArchiveInfo, String> {
    let mac_key = match &options.server_key {
        Some(path) => <[u8; 32]>::try_from(read_server_key(path)?.as_slice())
            .ok()
            .map(|key| manifest_mac_key(&key)),
        None => existing_server_key(config).map(|key| manifest_mac_key(&key)),
    };
    crate::keys::create_data_folder(&config.data_folder)
        .map_err(|e| format!("can't make {}: {e}", config.data_folder.display()))?;
    let scratch = work_folder(&config.data_folder, INSPECT_WORK)
        .map_err(|e| format!("can't make a working folder: {e}"))?;
    let (manifest, unauthenticated) = unpack(
        &options.archive,
        &options.identity,
        &scratch.path().join("unpacked"),
        mac_key,
        options.allow_unauthenticated,
    )
    .await?;
    let mut warnings = archive_warnings(&options.archive, &manifest.created_at);
    warnings.extend(unauthenticated);
    Ok(ArchiveInfo {
        created_at: manifest.created_at.clone(),
        tables: manifest.tables.len(),
        rows: manifest.total_rows(),
        files: manifest.files.len(),
        warnings,
    })
}

/// Replaces this server's database and files with the archive's. Stop the server first. The files
/// are written beside their places; then the database is migrated to this version and every table
/// is emptied and refilled in one transaction, which also marks the database as restored; then the
/// files take their places. A restore that fails before that transaction ends leaves the rows and
/// the files as they were.
pub async fn restore(config: &Config, options: &RestoreOptions) -> Result<RestoreReport, String> {
    crate::keys::create_data_folder(&config.data_folder)
        .map_err(|e| format!("can't make {}: {e}", config.data_folder.display()))?;
    let mut notes = Vec::new();

    // The key first: a restore that can't unseal its secrets afterwards is better refused now. It
    // is also what the archive's authentication code is checked with. It is put in place only
    // once the archive has been accepted.
    let key_path = config.data_folder.join(kemlock_backup::SERVER_KEY_FILE);
    let mut server_key_installed = false;
    let mut key_to_install = None;
    let mac_key;
    if let Some(source) = &options.server_key {
        let wanted = read_server_key(source)?;
        mac_key = <[u8; 32]>::try_from(wanted.as_slice())
            .ok()
            .map(|key| manifest_mac_key(&key));
        match std::fs::read(&key_path) {
            Ok(existing) if existing != wanted => {
                return Err(format!(
                    "{} is a different server.key from the one given: it would not open the \
                     archive's sealed secrets. Move it away or give that key",
                    key_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => key_to_install = Some(wanted),
            Err(e) => return Err(format!("can't read {}: {e}", key_path.display())),
        }
    } else {
        mac_key = existing_server_key(config).map(|key| manifest_mac_key(&key));
        if !key_path.exists() && config.server_key.is_none() {
            notes.push(
                "no server.key was given and the data folder has none: put the one stored apart \
                 in place before starting the server, or its sealed secrets won't open"
                    .to_owned(),
            );
        }
    }

    let scratch = work_folder(&config.data_folder, RESTORE_WORK)
        .map_err(|e| format!("can't make a working folder: {e}"))?;
    let unpacked = scratch.path().join("unpacked");
    let (manifest, unauthenticated) = unpack(
        &options.archive,
        &options.identity,
        &unpacked,
        mac_key,
        options.allow_unauthenticated,
    )
    .await?;
    notes.extend(unauthenticated);
    notes.extend(archive_warnings(&options.archive, &manifest.created_at));
    let blobs =
        kemlock_blob::BlobConfig::from_env(&config.data_folder).map_err(|e| e.to_string())?;
    let attachments_folder = match blobs.backend {
        kemlock_blob::Backend::Local { folder } => Some(folder),
        kemlock_blob::Backend::S3(_) => None,
    };

    let mut staged = Vec::new();
    let prepared = stage_files(
        config,
        &manifest,
        &unpacked,
        attachments_folder.as_deref(),
        &mut staged,
        &mut notes,
    );
    if let Err(e) = prepared {
        discard(&staged);
        return Err(format!("{e}. Nothing was changed"));
    }
    if let Some(wanted) = key_to_install {
        if let Err(e) = write_server_key(&key_path, &wanted) {
            discard(&staged);
            return Err(format!("{e}. Nothing was changed"));
        }
        server_key_installed = true;
    }

    // From here until every file is in its place, a server started on this folder would have rows
    // and files that don't belong together: the note tells it so.
    let undo = |staged: &[Staged]| {
        discard(staged);
        if server_key_installed {
            let _ = std::fs::remove_file(&key_path);
        }
    };
    let noted = read_unfinished_note(&config.data_folder).and_then(|earlier| {
        write_unfinished_note(&config.data_folder, ARCHIVE_NOTE).map(|()| earlier)
    });
    let earlier = match noted {
        Ok(earlier) => earlier,
        Err(e) => {
            undo(&staged);
            return Err(format!("{e}. Nothing was changed"));
        }
    };

    // The database.
    if let Err(e) = restore_database(config, &unpacked, &manifest).await {
        undo(&staged);
        // A note left by an earlier run stays as it was: that one did not finish.
        match earlier {
            Some(said) => write_unfinished_note(&config.data_folder, &said)?,
            None => remove_unfinished_note(&config.data_folder)?,
        }
        return Err(format!("{e}. The rows and files are as they were"));
    }

    // The files take their places.
    let mut files = put_in_place(&staged, &config.data_folder)?;
    finish_database(config).await?;
    files += restore_config(config, &manifest, &unpacked, &mut notes);
    if manifest.attachments == Attachments::External {
        notes.push("the archive's attachments were in a bucket and are not part of it".to_owned());
    }
    Ok(RestoreReport {
        created_at: manifest.created_at.clone(),
        tables: manifest.tables.len(),
        rows: manifest.total_rows(),
        files,
        server_key_installed,
        notes,
    })
}

/// Stages the archive's data files and attachments; see [`Staged`].
fn stage_files(
    config: &Config,
    manifest: &Manifest,
    unpacked: &Path,
    attachments_folder: Option<&Path>,
    staged: &mut Vec<Staged>,
    notes: &mut Vec<String>,
) -> Result<(), String> {
    for entry in &manifest.files {
        let from = unpacked.join(&entry.path);
        if let Some(name) = data_name(&entry.path) {
            if is_restorable_data_file(name) {
                staged.push(stage(&from, &config.data_folder.join(name))?);
            } else {
                notes.push(skipped_data_file_note(name));
            }
        } else if let Some(relative) = entry.path.strip_prefix("attachments/") {
            match attachments_folder {
                Some(folder) => staged.push(stage(&from, &folder.join(relative))?),
                None => {
                    if !notes.iter().any(|n| n.contains("bucket")) {
                        notes.push(
                            "the archive holds attachments but this server keeps them in a \
                             bucket: they were not copied"
                                .to_owned(),
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

/// Puts the archive's rows into the server's database and marks it restored, or changes no row.
async fn restore_database(
    config: &Config,
    unpacked: &Path,
    manifest: &Manifest,
) -> Result<(), String> {
    let store = SqlStore::connect(&config.database_url)
        .await
        .map_err(|e| format!("can't open the database: {e}"))?;
    let restored = store
        .restore_and_mark(&unpacked.join("db"), &snapshot_tables(manifest))
        .await
        .map_err(|e| format!("restoring the rows: {e}"));
    if let Err(e) = store.close().await {
        tracing::warn!(error = %e, "couldn't close the database cleanly");
    }
    restored
}

/// Lets servers start on the database again: every file is in its place.
async fn finish_database(config: &Config) -> Result<(), String> {
    let failed = |e: String| {
        format!(
            "everything is restored, but the database couldn't be told ({e}): run the restore \
             again before starting the server"
        )
    };
    let store = SqlStore::connect(&config.database_url)
        .await
        .map_err(|e| failed(e.to_string()))?;
    let finished = store
        .finish_restore()
        .await
        .map_err(|e| failed(e.to_string()));
    if let Err(e) = store.close().await {
        tracing::warn!(error = %e, "couldn't close the database cleanly");
    }
    finished
}

/// Puts the archive's configuration file where the server reads one, or beside the one that is
/// there. The server runs without it, so what goes wrong is a note, not a failed restore.
fn restore_config(
    config: &Config,
    manifest: &Manifest,
    unpacked: &Path,
    notes: &mut Vec<String>,
) -> usize {
    let mut files = 0;
    for entry in &manifest.files {
        let Some(name) = entry.path.strip_prefix("config/") else {
            continue;
        };
        if !is_restorable_config_name(name) {
            notes.push(format!(
                "config/{name} isn't a TOML configuration file name, so it was skipped"
            ));
            continue;
        }
        let from = unpacked.join(&entry.path);
        let target = config
            .config_file
            .clone()
            .unwrap_or_else(|| config.data_folder.join(name));
        let exists = target.exists();
        let to = if exists {
            with_suffix(&target, ".from-backup")
        } else {
            target.clone()
        };
        match copy_file(&from, &to) {
            Ok(()) => {
                files += 1;
                if exists {
                    notes.push(format!(
                        "{} exists: the archive's copy is at {}",
                        target.display(),
                        to.display()
                    ));
                }
            }
            Err(e) => notes.push(format!("config/{name} was not restored: {e}")),
        }
    }
    files
}

/// The first line's status code of an HTTP/1.x response.
fn parse_status(head: &[u8]) -> Option<u16> {
    let line = head.split(|b| *b == b'\r' || *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?;
    let mut parts = line.split(' ');
    if !parts.next()?.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// One request to the drill's server, over a plain TCP connection.
async fn http_status(address: SocketAddr, method: &str, path: &str) -> Result<u16, String> {
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .map_err(|e| format!("can't reach the drill server: {e}"))?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("can't ask the drill server: {e}"))?;
    let mut head = [0u8; 512];
    let read = stream
        .read(&mut head)
        .await
        .map_err(|e| format!("the drill server didn't answer: {e}"))?;
    parse_status(&head[..read]).ok_or_else(|| "the drill server's answer isn't HTTP".to_owned())
}

/// The drill's server answers reads and refuses everything else.
async fn read_only(request: axum::extract::Request, next: axum::middleware::Next) -> Response {
    if matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        next.run(request).await
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "this server is a restore drill and is read-only",
        )
            .into_response()
    }
}

/// The restore drill: restores `archive` into a scratch folder under `work_in`, starts a
/// read-only server there, and compares row counts and file hashes with the manifest. The scratch
/// folder is removed afterwards. `server_key` is the separately stored `server.key`: the server
/// can start only if it unseals the archive's secrets, and the archive's authentication code is
/// checked with it unless `allow_unauthenticated` says to take an older archive as it is.
pub async fn restore_check(
    archive: &Path,
    identity: &Path,
    server_key: &Path,
    work_in: &Path,
    allow_unauthenticated: bool,
) -> Result<DrillReport, String> {
    crate::keys::create_data_folder(work_in)
        .map_err(|e| format!("can't make {}: {e}", work_in.display()))?;
    let key = read_server_key(server_key)?;
    let scratch = work_folder(work_in, DRILL_WORK)
        .map_err(|e| format!("can't make a scratch folder: {e}"))?;

    // 1. Open the archive and check every file and every table's rows against the manifest.
    let unpacked = scratch.path().join("unpacked");
    let mac_key = <[u8; 32]>::try_from(key.as_slice())
        .ok()
        .map(|key| manifest_mac_key(&key));
    let (manifest, unauthenticated) =
        unpack(archive, identity, &unpacked, mac_key, allow_unauthenticated).await?;

    // 2. Lay the files out as a data folder, with the key that was stored apart.
    let data = scratch.path().join("data");
    std::fs::create_dir_all(&data).map_err(|e| format!("can't make {}: {e}", data.display()))?;
    let mut files = 0usize;
    for entry in &manifest.files {
        let from = unpacked.join(&entry.path);
        if let Some(name) = data_name(&entry.path) {
            if is_restorable_data_file(name) {
                copy_file(&from, &data.join(name))?;
                files += 1;
            }
        } else if let Some(relative) = entry.path.strip_prefix("attachments/") {
            copy_file(&from, &data.join("attachments").join(relative))?;
            files += 1;
        }
    }
    write_server_key(&data.join(kemlock_backup::SERVER_KEY_FILE), &key)?;

    // 3. Restore the rows into a SQLite database there and count them.
    let url = format!(
        "sqlite://{}?mode=rwc",
        data.join("db.sqlite3").to_string_lossy().replace('\\', "/")
    );
    let store = SqlStore::connect(&url)
        .await
        .map_err(|e| format!("can't make the scratch database: {e}"))?;
    // It holds every table to the manifest's count before it commits.
    let counted = store
        .restore_from(&unpacked.join("db"), &snapshot_tables(&manifest))
        .await
        .map_err(|e| format!("restoring the rows: {e}"));
    if let Err(e) = store.close().await {
        tracing::warn!(error = %e, "couldn't close the scratch database cleanly");
    }
    counted?;

    // 4. Start the server over it, read-only: it unseals the archive's secrets with the key.
    let config = Config {
        domain: "http://127.0.0.1".to_owned(),
        database_url: url,
        data_folder: data,
        address: "127.0.0.1".to_owned(),
        port: 0,
        signups_allowed: false,
        log_level: "warn".to_owned(),
        log_format: LogFormat::Text,
        server_key: None,
        trusted_proxies: Vec::new(),
        ip_header: None,
        ip_header_ignored: None,
        browser_extension_ids: Vec::new(),
        source_url: None,
        federation_probe_seconds: 60,
        max_connections: 0,
        max_connections_per_ip: 64,
        max_devices_per_account: kemlock_app::config::DEFAULT_MAX_DEVICES_PER_ACCOUNT,
        config_file: None,
        settings_env: crate::config::settings_env(&|name| std::env::var(name).ok()),
    };
    let built = build(&config).await.map_err(|e| {
        format!(
            "the server wouldn't start from the archive: {e} \
             (is the server key the one the archive's server used?)"
        )
    })?;
    let router = built.router.layer(axum::middleware::from_fn(read_only));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| format!("can't listen for the drill: {e}"))?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("can't listen for the drill: {e}"))?;
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = stopped.await;
        })
        .await
    });
    let probes = async {
        let alive = http_status(address, "GET", "/alive").await?;
        let health = http_status(address, "GET", "/health").await?;
        let write = http_status(
            address,
            "PUT",
            "/kem/v1/items/00000000-0000-0000-0000-000000000000",
        )
        .await?;
        Ok::<_, String>((alive, health, write))
    }
    .await;
    let _ = stop.send(());
    let _ = server.await;
    if let Err(e) = built.store.close().await {
        tracing::warn!(error = %e, "couldn't close the drill's database cleanly");
    }
    let (alive, health, write) = probes?;
    if alive != 200 {
        return Err(format!(
            "the drill server's /alive answered {alive}, not 200"
        ));
    }
    if health != 200 {
        return Err(format!(
            "the drill server's /health answered {health}, not 200"
        ));
    }
    Ok(DrillReport {
        created_at: manifest.created_at.clone(),
        tables: manifest.tables.len(),
        rows: manifest.total_rows(),
        files,
        server_started: true,
        writes_refused: write == 503,
        authenticated: unauthenticated.is_none(),
    })
}

/// The `settings` key the last drill's outcome is kept under, for the admin console, which asks
/// for another drill after 90 days.
pub const DRILL_KEY: &str = "backup.last_drill";

/// The drill's outcome as the admin console reads it.
pub fn drill_json(at: OffsetDateTime, outcome: &Result<DrillReport, String>) -> String {
    let at = at
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    match outcome {
        Ok(report) => serde_json::json!({
            "at": at,
            "ok": true,
            "archiveCreatedAt": report.created_at,
            "tables": report.tables,
            "rows": report.rows,
            "files": report.files,
            "serverStarted": report.server_started,
            "writesRefused": report.writes_refused,
            "authenticated": report.authenticated,
        }),
        Err(message) => serde_json::json!({ "at": at, "ok": false, "error": message }),
    }
    .to_string()
}

/// `replaced-<at>.sqlite3` in `folder`, or the first later one that names nothing yet: a rename
/// writes over what it is renamed to.
fn unused_replaced_name(folder: &Path, at: i64) -> PathBuf {
    let mut at = at;
    loop {
        let path = folder.join(format!("replaced-{at}.sqlite3"));
        if !path.exists() {
            return path;
        }
        at += 1;
    }
}

/// Puts the copy the server made before the upgrade to `version` back as the SQLite database
/// (`kemlock-cli restore --pre-migration <version>`). Stop the server first. The database it
/// replaces, with its `-wal` and `-shm` files, is moved to `backups/replaced-<time>.sqlite3`, so
/// nothing is lost but the writes made since the upgrade are not in the copy. A copy SQLite finds
/// damaged is refused and nothing moves. The database put back is marked as restored, so devices
/// read everything again. Returns the path of the replaced database.
pub async fn restore_pre_migration(config: &Config, version: &str) -> Result<PathBuf, String> {
    if version.is_empty()
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+' | '_'))
    {
        return Err(format!("{version:?} isn't a version"));
    }
    let database = sqlite_file(&config.database_url).ok_or_else(|| {
        "this server's database isn't a SQLite file: PostgreSQL and MySQL keep no copy, restore the \
         backup archive written before the upgrade instead"
            .to_owned()
    })?;
    // A restore of an archive that did not finish has files still to place, which this would not
    // do: its note must not go.
    let aside = match read_unfinished_note(&config.data_folder)? {
        None => None,
        Some(said) => Some(
            said.strip_prefix(PRE_MIGRATION_NOTE)
                .ok_or_else(|| {
                    format!(
                        "a restore of an archive did not finish ({} is there): run that restore \
                         again first",
                        config.data_folder.join(UNFINISHED_RESTORE_FILE).display()
                    )
                })?
                .to_owned(),
        ),
    };
    let folder = database
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("backups");
    let copy = folder.join(format!("pre-{version}.sqlite3"));
    if !copy.is_file() {
        let mut have: Vec<String> = std::fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_prefix("pre-")
                    .and_then(|n| n.strip_suffix(".sqlite3"))
                    .map(str::to_owned)
            })
            .collect();
        have.sort();
        return Err(format!(
            "there is no {} (copies exist for: {})",
            copy.display(),
            if have.is_empty() {
                "none".to_owned()
            } else {
                have.join(", ")
            }
        ));
    }

    let url_of = |path: &Path| {
        format!(
            "sqlite://{}?mode=rw",
            path.to_string_lossy().replace('\\', "/")
        )
    };
    kemlock_store_sql::check_database(&url_of(&copy))
        .await
        .map_err(|e| format!("{} can't be used, nothing was changed: {e}", copy.display()))?;

    // The whole copy is written beside the database first: nothing moves if that fails.
    let partial = with_suffix(&database, ".partial");
    let put_back = |e: std::io::Error| format!("can't put {} back: {e}", copy.display());
    std::fs::copy(&copy, &partial)
        .and_then(|_| {
            std::fs::File::options()
                .write(true)
                .open(&partial)?
                .sync_all()
        })
        .map_err(put_back)?;
    // Marked while it is still beside its place: nothing can fail once the database has moved.
    kemlock_store_sql::mark_restored_at(&url_of(&partial))
        .await
        .map_err(|e| format!("can't mark the copy as restored, nothing was changed: {e}"))?;
    // The key files stay as they are now, newer than the copies an older database may hold.
    kemlock_store_sql::forget_shared_files(&url_of(&partial))
        .await
        .map_err(|e| format!("can't prepare the copy, nothing was changed: {e}"))?;

    // A run that was cut off may have moved the database and not the rest of it: what is left goes
    // under the same name. A database that is there is a whole one, and gets a name of its own.
    let replaced = match &aside {
        Some(name) if !database.exists() => folder.join(name),
        _ => unused_replaced_name(&folder, OffsetDateTime::now_utc().unix_timestamp()),
    };
    let name = replaced
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // With the database moved aside and the copy not yet in its place, a server would start on an
    // empty one.
    crate::keys::create_data_folder(&config.data_folder)
        .map_err(|e| format!("can't make {}: {e}", config.data_folder.display()))?;
    write_unfinished_note(&config.data_folder, &format!("{PRE_MIGRATION_NOTE}{name}"))?;
    let moved = ["", "-wal", "-shm"]
        .iter()
        .try_for_each(|suffix| {
            let from = with_suffix(&database, suffix);
            if !from.exists() {
                return Ok(());
            }
            std::fs::rename(&from, with_suffix(&replaced, suffix))
                .map_err(|e| format!("can't move {} aside: {e}", from.display()))
        })
        .and_then(|()| std::fs::rename(&partial, &database).map_err(put_back));
    if moved.is_ok() || (aside.is_none() && database.exists()) {
        remove_unfinished_note(&config.data_folder)?;
    }
    moved.map(|()| replaced)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_in(folder: &Path) -> Config {
        let data = folder.to_string_lossy().replace('\\', "/");
        Config::from_sources(
            &|name| match name {
                "KEMLOCK_DATA_FOLDER" => Some(data.clone()),
                _ => None,
            },
            None,
        )
        .expect("valid")
    }

    #[test]
    fn a_file_that_cannot_be_put_in_place_keeps_the_note_of_the_unfinished_restore() {
        let folder = tempfile::tempdir().expect("a folder");
        let data = folder.path();
        let staged = [Staged {
            beside: data.join("token-signing-key.sealed.restoring"),
            place: data.join("token-signing-key.sealed"),
        }];
        std::fs::write(&staged[0].beside, b"sealed").expect("staged");
        std::fs::create_dir_all(staged[0].place.join("in-the-way")).expect("a folder there");
        write_unfinished_note(data, ARCHIVE_NOTE).expect("noted");
        assert!(put_in_place(&staged, data).is_err());
        assert!(unfinished_restore(data).is_some());

        std::fs::remove_dir_all(&staged[0].place).expect("cleared");
        assert_eq!(put_in_place(&staged, data), Ok(1));
        assert!(unfinished_restore(data).is_none());
    }

    #[test]
    fn an_older_archive_or_a_renamed_one_is_pointed_out() {
        let dir = tempfile::tempdir().expect("a temp dir");
        for name in [
            "kemlock-backup-20261101T030000Z.tar.zst.age",
            "kemlock-backup-20261120T030000Z.tar.zst.age",
            "kemlock-premigration-0.1.4-20261125T030000Z.tar.zst.age",
            "notes.txt",
        ] {
            std::fs::write(dir.path().join(name), b"x").expect("a file");
        }
        let old = dir
            .path()
            .join("kemlock-backup-20261101T030000Z.tar.zst.age");
        let newest = dir
            .path()
            .join("kemlock-backup-20261120T030000Z.tar.zst.age");

        // The newest, with the date it says: nothing to say.
        assert!(archive_warnings(&newest, "2026-11-20T03:00:00Z").is_empty());
        // An older one: the newer one in its folder is named.
        let warnings = archive_warnings(&old, "2026-11-01T03:00:00Z");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("not the newest"), "{warnings:?}");
        assert!(warnings[0].contains("20261120T030000Z"), "{warnings:?}");
        // The old archive under the newest one's name: its own date gives it away.
        let warnings = archive_warnings(&newest, "2026-11-01T03:00:00Z");
        assert!(
            warnings.iter().any(|w| w.contains("renamed")),
            "{warnings:?}"
        );
        // A pre-migration archive is not a scheduled one: no newest to compare with.
        let pre = dir
            .path()
            .join("kemlock-premigration-0.1.4-20261125T030000Z.tar.zst.age");
        assert!(archive_warnings(&pre, "2026-11-25T03:00:00Z").is_empty());
        // Not a date: nothing is claimed.
        assert!(archive_warnings(&old, "yesterday").is_empty());
    }

    #[test]
    fn keys_and_database_files_in_an_archive_are_skipped_with_a_note_not_installed() {
        for name in ["server.key", "db.sqlite3", "db.sqlite3-wal", "vault.db"] {
            assert!(!is_restorable_data_file(name), "{name}");
            let note = skipped_data_file_note(name);
            assert!(note.contains(name) && note.contains("skipped"), "{note}");
            assert!(note.contains("never installs"), "{note}");
        }
        let other = skipped_data_file_note("notes.txt");
        assert!(other.contains("isn't a file a restore installs"), "{other}");
    }

    #[test]
    fn status_lines_parse() {
        assert_eq!(parse_status(b"HTTP/1.1 200 OK\r\nx: y\r\n\r\n"), Some(200));
        assert_eq!(
            parse_status(b"HTTP/1.1 503 Service Unavailable\r\n"),
            Some(503)
        );
        assert_eq!(parse_status(b"nope"), None);
        assert_eq!(parse_status(b""), None);
    }

    #[test]
    fn only_files_directly_in_data_are_the_data_folders() {
        assert_eq!(
            data_name("data/opaque-setup.sealed"),
            Some("opaque-setup.sealed")
        );
        assert_eq!(data_name("data/a/b"), None);
        assert_eq!(data_name("attachments/ab/c"), None);
    }

    /// A database of its own at `path`, closed again, and the server id it was made with.
    async fn database_at(path: &Path) -> kemlock_domain::ServerId {
        use kemlock_app::ports::ServerInfo;
        let url = format!(
            "sqlite://{}?mode=rwc",
            path.to_string_lossy().replace('\\', "/")
        );
        let store = SqlStore::connect(&url).await.expect("a database");
        let id = store.server_id();
        store.close().await.expect("closes");
        id
    }

    #[tokio::test]
    async fn the_copy_before_an_upgrade_goes_back_and_the_database_it_replaces_is_kept() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let config = config_in(dir.path());
        let database = dir.path().join("db.sqlite3");
        let after = database_at(&database).await;
        std::fs::create_dir_all(dir.path().join("backups")).expect("folder");
        let copy = dir.path().join("backups").join("pre-0.1.0.sqlite3");
        let before = database_at(&copy).await;
        let older = SqlStore::connect(&format!(
            "sqlite://{}?mode=rw",
            copy.to_string_lossy().replace('\\', "/")
        ))
        .await
        .expect("opens");
        older
            .add_shared_file("federation-identity.sealed", b"an older key")
            .await
            .expect("stored");
        older.close().await.expect("closes");

        let replaced = restore_pre_migration(&config, "0.1.0")
            .await
            .expect("restored");

        assert_eq!(database_at(&database).await, before);
        assert_eq!(database_at(&replaced).await, after);
        // The one put back tells devices to read everything again.
        let url = format!(
            "sqlite://{}?mode=rw",
            database.to_string_lossy().replace('\\', "/")
        );
        let store = SqlStore::connect(&url).await.expect("opens");
        let mark = kemlock_app::ports::ItemStore::restore_mark(&store).await;
        assert!(mark.expect("read").is_some());
        // And it holds no copy of a key file that could replace the one in use.
        let copy = store.shared_file("federation-identity.sealed").await;
        assert_eq!(copy.expect("read"), None);
        store.close().await.expect("closes");
    }

    #[tokio::test]
    async fn putting_the_copy_back_again_keeps_one_name_for_what_was_moved_aside() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let config = config_in(dir.path());
        let database = dir.path().join("db.sqlite3");
        let backups = dir.path().join("backups");
        std::fs::create_dir_all(&backups).expect("folder");
        let before = database_at(&backups.join("pre-0.1.0.sqlite3")).await;
        // Cut off between moving the database and its write-ahead log.
        std::fs::write(backups.join("replaced-123.sqlite3"), b"the database").expect("moved");
        std::fs::write(dir.path().join("db.sqlite3-wal"), b"its last writes").expect("the log");
        write_unfinished_note(dir.path(), "pre-migration replaced-123.sqlite3").expect("noted");

        let replaced = restore_pre_migration(&config, "0.1.0")
            .await
            .expect("restored");

        assert_eq!(replaced, backups.join("replaced-123.sqlite3"));
        assert_eq!(
            std::fs::read(backups.join("replaced-123.sqlite3-wal")).expect("moved too"),
            b"its last writes"
        );
        assert_eq!(database_at(&database).await, before);
        assert_eq!(unfinished_restore(dir.path()), None);
    }

    #[tokio::test]
    async fn an_unfinished_restore_of_an_archive_is_not_covered_by_a_copy_put_back() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let config = config_in(dir.path());
        std::fs::create_dir_all(dir.path().join("backups")).expect("folder");
        database_at(&dir.path().join("backups").join("pre-0.1.0.sqlite3")).await;
        write_unfinished_note(dir.path(), ARCHIVE_NOTE).expect("noted");

        let error = restore_pre_migration(&config, "0.1.0")
            .await
            .expect_err("refused");

        assert!(error.contains("restore of an archive"), "{error}");
        assert!(unfinished_restore(dir.path()).is_some());
        assert!(!dir.path().join("db.sqlite3").exists());
    }

    #[tokio::test]
    async fn a_damaged_copy_is_refused_and_nothing_moves() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let config = config_in(dir.path());
        let database = dir.path().join("db.sqlite3");
        std::fs::write(&database, b"the database in use").expect("db");
        std::fs::create_dir_all(dir.path().join("backups")).expect("folder");
        std::fs::write(
            dir.path().join("backups").join("pre-0.1.0.sqlite3"),
            b"SQLite format 3 and then nothing",
        )
        .expect("copy");

        let error = restore_pre_migration(&config, "0.1.0")
            .await
            .expect_err("damaged");

        assert!(error.contains("nothing was changed"), "{error}");
        assert_eq!(
            std::fs::read(&database).expect("db"),
            b"the database in use"
        );
    }

    #[tokio::test]
    async fn a_missing_copy_says_which_versions_have_one() {
        let dir = tempfile::tempdir().expect("a temp dir");
        let config = config_in(dir.path());
        std::fs::create_dir_all(dir.path().join("backups")).expect("folder");
        std::fs::write(dir.path().join("backups").join("pre-0.0.9.sqlite3"), b"x").expect("copy");

        let error = restore_pre_migration(&config, "0.1.0")
            .await
            .expect_err("no such copy");
        assert!(error.contains("0.0.9"), "{error}");
        assert!(restore_pre_migration(&config, "../../etc").await.is_err());
        assert!(restore_pre_migration(&config, "").await.is_err());
    }

    #[tokio::test]
    async fn only_a_sqlite_database_has_a_copy_to_put_back() {
        let mut config = config_in(Path::new("data"));
        config.database_url = "postgres://u:p@db/kemlock".to_owned();
        let error = restore_pre_migration(&config, "0.1.0")
            .await
            .expect_err("not SQLite");
        assert!(error.contains("PostgreSQL"), "{error}");
    }

    #[test]
    fn the_drill_outcome_is_saved_as_json() {
        let at = time::macros::datetime!(2026-11-23 10:00 UTC);
        let ok = drill_json(
            at,
            &Ok(DrillReport {
                created_at: "2026-11-23T03:00:00Z".to_owned(),
                tables: 3,
                rows: 10,
                files: 2,
                server_started: true,
                writes_refused: true,
                authenticated: true,
            }),
        );
        let parsed: serde_json::Value = serde_json::from_str(&ok).expect("json");
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["rows"], 10);
        assert_eq!(parsed["authenticated"], true);
        let failed = drill_json(at, &Err("boom".to_owned()));
        let parsed: serde_json::Value = serde_json::from_str(&failed).expect("json");
        assert_eq!(parsed["ok"], false);
        assert_eq!(parsed["error"], "boom");
    }
}
