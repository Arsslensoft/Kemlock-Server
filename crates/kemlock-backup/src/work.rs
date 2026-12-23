//! The folders a backup, a restore and a drill work in, inside the data folder. They hold the
//! whole database in plain while they last, and a process that is killed leaves its folder behind.
//! Each is held by a lock on a file inside it, which the operating system releases when the
//! process is gone, so what nobody holds can be removed.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// What the names of the work folders start with.
pub const BACKUP_WORK: &str = ".kemlock-backup-work-";
pub const INSPECT_WORK: &str = ".kemlock-inspect-";
pub const RESTORE_WORK: &str = ".kemlock-restore-";
pub const DRILL_WORK: &str = ".kemlock-drill-";

const PREFIXES: [&str; 4] = [BACKUP_WORK, INSPECT_WORK, RESTORE_WORK, DRILL_WORK];
const LOCK_FILE: &str = ".lock";
/// A folder younger than this is left alone: its lock may not be taken yet.
const LOCK_GRACE: Duration = Duration::from_secs(60);
/// The same for a folder with no lock file, which an older release made and may still use.
const UNLOCKED_GRACE: Duration = Duration::from_secs(10 * 60);

/// A work folder, removed when this is dropped.
#[derive(Debug)]
pub struct WorkFolder {
    // Before the folder, so it is closed before the folder goes.
    _lock: File,
    folder: tempfile::TempDir,
}

impl WorkFolder {
    pub fn path(&self) -> &Path {
        self.folder.path()
    }
}

/// Makes a work folder of `data_folder` whose name starts with `prefix` (one of this module's),
/// after removing the ones that were left behind.
pub fn work_folder(data_folder: &Path, prefix: &str) -> io::Result<WorkFolder> {
    remove_abandoned_work(data_folder, SystemTime::now());
    let folder = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(data_folder)?;
    let lock = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(folder.path().join(LOCK_FILE))?;
    // A file system without locks: the folder is then only never removed by another process.
    if let Err(e) = lock.try_lock() {
        tracing::debug!(error = %e, "couldn't lock the work folder");
    }
    Ok(WorkFolder {
        _lock: lock,
        folder,
    })
}

/// Removes the work folders of `data_folder` that no process holds. Returns how many went.
pub fn remove_abandoned_work(data_folder: &Path, now: SystemTime) -> usize {
    let Ok(entries) = std::fs::read_dir(data_folder) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !PREFIXES.iter().any(|prefix| name.starts_with(prefix))
            || !entry.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let path = entry.path();
        let age = entry
            .metadata()
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .unwrap_or_default();
        let abandoned = match OpenOptions::new().write(true).open(path.join(LOCK_FILE)) {
            Ok(lock) => age >= LOCK_GRACE && lock.try_lock().is_ok(),
            Err(e) => e.kind() == io::ErrorKind::NotFound && age >= UNLOCKED_GRACE,
        };
        if !abandoned {
            continue;
        }
        match std::fs::remove_dir_all(&path) {
            Ok(()) => {
                tracing::warn!(folder = %path.display(), "removed a work folder left behind");
                removed += 1;
            }
            Err(e) => {
                tracing::warn!(folder = %path.display(), error = %e, "couldn't remove a work folder left behind");
            }
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_nobody_holds_is_removed_and_a_held_one_stays() {
        let data = tempfile::tempdir().expect("a folder");
        let held = work_folder(data.path(), BACKUP_WORK).expect("made");
        // What a killed process leaves: the lock file, and nobody holding it.
        let left = data.path().join(format!("{DRILL_WORK}left"));
        std::fs::create_dir(&left).expect("made");
        std::fs::write(left.join(LOCK_FILE), b"").expect("lock file");
        std::fs::write(left.join("users.jsonl"), b"rows").expect("rows");
        let other = data.path().join("attachments");
        std::fs::create_dir(&other).expect("made");
        let later = SystemTime::now() + Duration::from_secs(3600);

        assert_eq!(remove_abandoned_work(data.path(), SystemTime::now()), 0);
        assert_eq!(remove_abandoned_work(data.path(), later), 1);

        assert!(!left.exists());
        assert!(held.path().exists() && other.exists());
    }
}
