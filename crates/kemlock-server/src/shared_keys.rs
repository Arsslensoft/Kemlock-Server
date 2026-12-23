//! The key files of the data folder that every replica must agree on, kept in the database too.
//!
//! `server.key` can be given to every replica (`KEMLOCK_SERVER_KEY`), but the files sealed under it
//! (the token signing key, the `opaque2` identity key, the OPAQUE setups and the federation
//! identity) are made on first start. A replica with a volume of its own, or a pod that replaced
//! another, would make its own: tokens of one pod refused by the next, and phones that pinned the
//! identity key refusing to sign in. So each file has a copy in the database, sealed as it is on
//! disk, and the two are kept the same. A server that has the files already stores them on its
//! first start with this release.

use crate::app::RunError;
use kemlock_store_sql::SqlStore;
use std::io::Write;
use std::path::Path;
use std::time::Duration;

/// How long a changed file must hold still before it is taken as written.
const SETTLE_PAUSE: Duration = Duration::from_millis(100);

/// What [`settle`] did to the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled {
    /// The file is as it was.
    Same,
    /// The database's copy was written over the file.
    Taken,
}

/// Makes the file `name` of `folder` and the database's copy of it the same. The database's copy
/// wins, except when the file has changed since `last` (what the two last agreed on) and the
/// database has not: that change is this server's own, and is stored. What they agreed on is kept
/// beside the file, so a change made just before the server stopped, or by hand while it was
/// stopped, is still told from a stale file.
pub async fn settle(
    store: &SqlStore,
    folder: &Path,
    name: &str,
    last: &mut Option<Vec<u8>>,
) -> Result<Settled, String> {
    let path = folder.join(name);
    let read = || match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("can't read {}: {e}", path.display())),
    };
    // Named `.tmp`: it is no part of a backup.
    let agreed = folder.join(format!("{name}.agreed.tmp"));
    if last.is_none() {
        *last = std::fs::read(&agreed)
            .ok()
            .filter(|bytes| !bytes.is_empty());
    }
    let mut file = read()?;
    let stored = store.shared_file(name).await.map_err(|e| e.to_string())?;
    if stored != file {
        // A file that is being written right now (not every writer renames it into place) is
        // never stored: it is left for the next look.
        tokio::time::sleep(SETTLE_PAUSE).await;
        let again = read()?;
        if again != file || again.as_ref().is_some_and(Vec::is_empty) {
            return Ok(Settled::Same);
        }
        file = again;
    }
    let kept = match (stored, &file) {
        (None, None) => return Ok(Settled::Same),
        (None, Some(file)) => store
            .add_shared_file(name, file)
            .await
            .map_err(|e| e.to_string())?,
        (Some(stored), Some(file)) if stored != *file && last.as_ref() == Some(&stored) => {
            if store
                .replace_shared_file(name, &stored, file)
                .await
                .map_err(|e| e.to_string())?
            {
                file.clone()
            } else {
                store
                    .shared_file(name)
                    .await
                    .map_err(|e| e.to_string())?
                    .unwrap_or(stored)
            }
        }
        (Some(stored), _) => stored,
    };
    *last = Some(kept.clone());
    // Written once the file holds it: before that, the file would pass for a change of its own.
    let agree = |bytes: &[u8]| {
        if std::fs::read(&agreed).is_ok_and(|old| old == bytes) {
            return;
        }
        if let Err(error) = write_over(&agreed, bytes) {
            tracing::warn!(file = %agreed.display(), %error, "couldn't note the shared copy");
        }
    };
    if file.as_ref() == Some(&kept) {
        agree(&kept);
        return Ok(Settled::Same);
    }
    let failed = |e: std::io::Error| format!("can't write {}: {e}", path.display());
    if let Some(old) = &file {
        // Kept, in case the database's copy is not the one that was wanted.
        let aside = folder.join(format!("{name}.replaced.tmp"));
        write_over(&aside, old).map_err(failed)?;
        tracing::warn!(
            file = %path.display(),
            kept = %aside.display(),
            "this file differs from the database's copy, which the other replicas use: replaced"
        );
    }
    write_over(&path, &kept).map_err(failed)?;
    agree(&kept);
    Ok(Settled::Taken)
}

/// Writes `bytes` to `path` in one step, readable by its owner only.
fn write_over(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = std::path::PathBuf::from(temporary);
    let _ = std::fs::remove_file(&temporary);
    let mut file = crate::keys::create_private(&temporary)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

/// Loads a key file as the database has it: `load` reads the file, or makes it when there is
/// none. Of two replicas that each made one, the second loads the first's.
pub async fn shared<T>(
    store: &SqlStore,
    folder: &Path,
    name: &str,
    mut load: impl FnMut() -> Result<T, RunError>,
) -> Result<T, RunError> {
    let mut last = None;
    settle(store, folder, name, &mut last)
        .await
        .map_err(RunError::Config)?;
    let made = load()?;
    match settle(store, folder, name, &mut last)
        .await
        .map_err(RunError::Config)?
    {
        Settled::Taken => load(),
        Settled::Same => Ok(made),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> SqlStore {
        SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory database")
    }

    fn read(folder: &Path, name: &str) -> Vec<u8> {
        std::fs::read(folder.join(name)).expect("the file")
    }

    #[tokio::test]
    async fn a_replica_with_an_empty_folder_takes_the_first_ones_keys() {
        let store = store().await;
        let first = tempfile::tempdir().expect("a folder");
        let second = tempfile::tempdir().expect("another");
        let load = |folder: &Path, made: &'static [u8]| {
            let path = folder.join("token-signing-key.sealed");
            move || {
                if !path.exists() {
                    std::fs::write(&path, made).expect("written");
                }
                Ok(std::fs::read(&path).expect("read"))
            }
        };
        let name = "token-signing-key.sealed";
        let one = shared(&store, first.path(), name, load(first.path(), b"one"))
            .await
            .expect("loads");
        let two = shared(&store, second.path(), name, load(second.path(), b"two"))
            .await
            .expect("loads");
        assert_eq!((one.as_slice(), two.as_slice()), (&b"one"[..], &b"one"[..]));
    }

    #[tokio::test]
    async fn a_change_made_just_before_a_restart_is_not_undone() {
        let store = store().await;
        let folder = tempfile::tempdir().expect("a folder");
        let name = "federation-identity.sealed";
        std::fs::write(folder.path().join(name), b"old").expect("written");
        settle(&store, folder.path(), name, &mut None)
            .await
            .expect("settles");

        // Rotated, and stopped before the database followed.
        std::fs::write(folder.path().join(name), b"new").expect("written");
        assert_eq!(
            settle(&store, folder.path(), name, &mut None).await,
            Ok(Settled::Same)
        );
        assert_eq!(
            store.shared_file(name).await.expect("read"),
            Some(b"new".to_vec())
        );

        // A file that is only behind takes the database's.
        store
            .put_shared_file(name, b"newer")
            .await
            .expect("replaced");
        assert_eq!(
            settle(&store, folder.path(), name, &mut None).await,
            Ok(Settled::Taken)
        );
        assert_eq!(read(folder.path(), name), b"newer");
    }

    #[tokio::test]
    async fn an_existing_file_is_stored_and_a_later_change_of_it_replaces_the_copy() {
        let store = store().await;
        let folder = tempfile::tempdir().expect("a folder");
        let name = "federation-identity.sealed";
        std::fs::write(folder.path().join(name), b"old").expect("written");
        let mut last = None;
        settle(&store, folder.path(), name, &mut last)
            .await
            .expect("settles");
        assert_eq!(
            store.shared_file(name).await.expect("read"),
            Some(b"old".to_vec())
        );

        // This server changed its file (a rotation): the database follows it.
        std::fs::write(folder.path().join(name), b"new").expect("written");
        assert_eq!(
            settle(&store, folder.path(), name, &mut last).await,
            Ok(Settled::Same)
        );
        assert_eq!(
            store.shared_file(name).await.expect("read"),
            Some(b"new".to_vec())
        );

        // Another replica changed the database: the file follows it, and the old one is kept.
        assert!(
            store
                .replace_shared_file(name, b"new", b"newer")
                .await
                .expect("replaced")
        );
        assert_eq!(
            settle(&store, folder.path(), name, &mut last).await,
            Ok(Settled::Taken)
        );
        assert_eq!(read(folder.path(), name), b"newer");
        assert_eq!(read(folder.path(), &format!("{name}.replaced.tmp")), b"new");
    }
}
