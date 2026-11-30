//! Where attachment bytes go.
//!
//! A small trait of this crate's own, so the Bitwarden routes needn't know the storage. The server
//! wires it to `kemlock-blob`, so Bitwarden attachments use the same local folder or bucket as
//! every other file. Keys are `<cipher id>/<attachment id>`, as Vaultwarden names its files.
//! Futures are boxed so the trait can be held as `dyn BlobStore`.

use axum::body::{Body, Bytes};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A storage failure; the message is for logs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("blob store failure: {0}")]
pub struct BlobError(pub String);

/// Why a streaming upload chunk write failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UploadError {
    #[error("upload exceeded size limit")]
    TooLarge,
    #[error(transparent)]
    Store(#[from] BlobError),
}

/// An in-progress streaming blob upload. Dropping without `finish` discards the upload.
pub trait BlobUploadStream: Send {
    fn write<'a>(&'a mut self, chunk: Bytes) -> BoxFuture<'a, Result<(), UploadError>>;
    fn finish(self: Box<Self>) -> BoxFuture<'static, Result<u64, BlobError>>;
    fn abort(self: Box<Self>) -> BoxFuture<'static, ()>;
}

pub trait BlobStore: Send + Sync + 'static {
    /// Stores `bytes` under `key`, replacing what was there.
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BlobError>>;
    /// Starts a streaming upload under `key` capped at `max_size` bytes.
    fn begin<'a>(
        &'a self,
        key: &'a str,
        max_size: u64,
    ) -> BoxFuture<'a, Result<Box<dyn BlobUploadStream>, BlobError>>;
    /// The bytes under `key`, or `None` when there are none.
    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>>;
    /// Opens `key` as a streaming HTTP body, or `None` when absent.
    fn open_body<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Body>, BlobError>> {
        Box::pin(async move { Ok(self.get(key).await?.map(Body::from)) })
    }
    /// Removes `key`; removing what isn't there is fine.
    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BlobError>>;
}

/// Bytes in memory: for tests and for a server that keeps nothing on disk.
#[derive(Debug, Default)]
pub struct MemoryBlobStore {
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

struct MemoryUpload {
    blobs: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    key: String,
    max_size: u64,
    buf: Vec<u8>,
}

impl BlobUploadStream for MemoryUpload {
    fn write<'a>(&'a mut self, chunk: Bytes) -> BoxFuture<'a, Result<(), UploadError>> {
        Box::pin(async move {
            let next = (self.buf.len() as u64).saturating_add(chunk.len() as u64);
            if next > self.max_size {
                return Err(UploadError::TooLarge);
            }
            self.buf.extend_from_slice(&chunk);
            Ok(())
        })
    }

    fn finish(self: Box<Self>) -> BoxFuture<'static, Result<u64, BlobError>> {
        Box::pin(async move {
            let len = self.buf.len() as u64;
            self.blobs
                .lock()
                .map_err(|_| BlobError("poisoned".to_owned()))?
                .insert(self.key, self.buf);
            Ok(len)
        })
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, ()> {
        Box::pin(async {})
    }
}

impl MemoryBlobStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// How many blobs are held.
    pub fn len(&self) -> usize {
        self.blobs.lock().map_or(0, |m| m.len())
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl BlobStore for MemoryBlobStore {
    fn put<'a>(&'a self, key: &'a str, bytes: Vec<u8>) -> BoxFuture<'a, Result<(), BlobError>> {
        Box::pin(async move {
            self.blobs
                .lock()
                .map_err(|_| BlobError("poisoned".to_owned()))?
                .insert(key.to_owned(), bytes);
            Ok(())
        })
    }

    fn begin<'a>(
        &'a self,
        key: &'a str,
        max_size: u64,
    ) -> BoxFuture<'a, Result<Box<dyn BlobUploadStream>, BlobError>> {
        let upload = MemoryUpload {
            blobs: Arc::clone(&self.blobs),
            key: key.to_owned(),
            max_size,
            buf: Vec::new(),
        };
        Box::pin(async move { Ok(Box::new(upload) as Box<dyn BlobUploadStream>) })
    }

    fn get<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<Vec<u8>>, BlobError>> {
        Box::pin(async move {
            Ok(self
                .blobs
                .lock()
                .map_err(|_| BlobError("poisoned".to_owned()))?
                .get(key)
                .cloned())
        })
    }

    fn delete<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<(), BlobError>> {
        Box::pin(async move {
            self.blobs
                .lock()
                .map_err(|_| BlobError("poisoned".to_owned()))?
                .remove(key);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn round_trip(store: &dyn BlobStore) {
        assert_eq!(store.get("c1/a1").await, Ok(None));
        store.put("c1/a1", vec![1, 2, 3]).await.expect("put");
        assert_eq!(store.get("c1/a1").await, Ok(Some(vec![1, 2, 3])));
        store.put("c1/a1", vec![9]).await.expect("replace");
        assert_eq!(store.get("c1/a1").await, Ok(Some(vec![9])));
        store.delete("c1/a1").await.expect("delete");
        store.delete("c1/a1").await.expect("deleting twice is fine");
        assert_eq!(store.get("c1/a1").await, Ok(None));
    }

    #[tokio::test]
    async fn memory_blobs_round_trip() {
        let store = MemoryBlobStore::new();
        round_trip(&store).await;
        assert!(store.is_empty());
    }
}
