//! Attachments: builds the blob store from its settings (see `kemlock_blob::config`), the file
//! routes over it, and the job that removes files no item names any more.
//!
//! The routes are returned apart from the API router, because an upload takes longer than a JSON
//! request; `app` wraps them with `UPLOAD_REQUEST_TIMEOUT` when merging them.

use crate::adapters::ServerCrypto;
use crate::app::RunError;
use crate::privacy::ServerFiles;
use axum::Router;
use kemlock_api_kem::{Api, JwsTokenSigner, files_router};
use kemlock_app::files::{FileError, FilesConfig, PurgeOrphans};
use kemlock_app::privacy::delete_queued_files;
use kemlock_blob::{BlobConfig, ObjectBlobStore};
use kemlock_domain::AttachmentLimits;
use kemlock_federation::blobs::{BlobFetcher, OnDemandBlobs};
use kemlock_store_sql::SqlStore;
use std::path::Path;
use std::sync::Arc;

type Purge = PurgeOrphans<SqlStore, ObjectBlobStore, ServerCrypto>;

/// What the server keeps to run the attachment job.
pub struct Files {
    purge: Purge,
    store: SqlStore,
    erased: ServerFiles,
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Files").finish_non_exhaustive()
    }
}

/// Reads the file-storage settings and opens the blob store, making the folder if needed.
pub fn open_blobs(data_folder: &Path) -> Result<(ObjectBlobStore, BlobConfig), RunError> {
    let settings =
        BlobConfig::from_env(data_folder).map_err(|e| RunError::Config(e.to_string()))?;
    let blobs = ObjectBlobStore::from_config(&settings)
        .map_err(|e| RunError::Config(format!("file storage: {e}")))?;
    Ok((blobs, settings))
}

/// Builds the file routes over the blob store. A file a federated vault holds a row for but not
/// the bytes of (one over 50 MB, copied on first use) is fetched from a peer by `fetcher` when it
/// is first read.
pub fn wire(
    api: &Api<SqlStore, ServerCrypto, JwsTokenSigner>,
    store: &SqlStore,
    blobs: ObjectBlobStore,
    settings: &BlobConfig,
    fetcher: Arc<dyn BlobFetcher>,
) -> Result<(Router, Files), RunError> {
    let config = FilesConfig {
        limits: AttachmentLimits {
            max_size: settings.max_size,
        },
        ..FilesConfig::default()
    };
    let served = OnDemandBlobs::new(blobs.clone(), fetcher);
    let router = files_router(api.clone(), store.clone(), served, store.clone(), config);
    let purge = PurgeOrphans {
        attachments: store.clone(),
        blobs: blobs.clone(),
        clock: api.crypto.clone(),
        config,
    };
    let files = Files {
        purge,
        store: store.clone(),
        erased: ServerFiles::new(blobs, Path::new("")),
    };
    Ok((router, files))
}

impl Files {
    /// Deletes the files of purged items, the uploads that never finished and the files erasures
    /// left queued, and says how many went. `jobs::purge_files_once` runs it hourly, under a lease.
    pub async fn purge_once(&self) -> Result<u64, FileError> {
        let purged = self.purge.execute().await?;
        let erased = delete_queued_files(&self.store, &self.erased).await?;
        Ok(purged + erased)
    }
}
