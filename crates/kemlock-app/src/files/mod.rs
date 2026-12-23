//! Attachments: files attached to an item, as `KMA1` bytes the server stores but can't read.
//!
//! An upload takes three steps, one use case each: [`StartUpload`] checks the actor may write
//! the item and the size is within the limit, records a pending attachment and hands back its
//! id (and, with pre-signed URLs on, a bucket URL); [`UploadBytes`] streams the body into blob
//! storage, which refuses bytes that don't start like a `KMA1` file; [`FinishUpload`] settles a
//! file that went to the bucket directly. [`Download`] and [`DeleteFile`] read and remove one,
//! and [`PurgeOrphans`] removes what no item names any more.
//!
//! An attachment belongs to an item revision: after uploading, the client writes the item with
//! the attachment's id inside its (sealed) JSON, so devices learn of it through the item's own
//! change. Nothing here touches the change log.
//!
//! The item need not exist when the upload starts, because the client may attach before it first
//! syncs the item; when it does exist it must not be a tombstone, and it must be the actor's own
//! or one of a space they may use it in: writing takes a confirmed member with edit on the item's
//! collection, reading takes access to the collection, and both wait while the space or the
//! collection waits for new keys, as item writes do.

pub mod delete;
pub mod download;
pub mod finish_upload;
pub mod list;
pub mod ports;
pub mod purge;
pub mod start_upload;
pub mod upload_bytes;

pub use delete::DeleteFile;
pub use download::{Download, Downloaded};
pub use finish_upload::FinishUpload;
pub use list::space_files;
pub use ports::{
    AttachmentRepo, BlobError, BlobRead, BlobStore, BlobUpload, BodyError, BodySource, ByteStream,
    PresignedUrl, range_of,
};
pub use purge::PurgeOrphans;
pub use start_upload::{StartUpload, Started};
pub use upload_bytes::UploadBytes;

use crate::authenticate::Actor;
use crate::ports::{ItemStore, StoreError};
use crate::quota::QuotaRefusal;
use crate::spaces::SpaceRepo;
use kemlock_domain::{
    Attachment, AttachmentError, AttachmentId, AttachmentLimits, ItemId, Owner, SpaceId,
};
use time::Duration;

/// Settings the attachment use cases read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FilesConfig {
    /// The size limit on one file (100 MiB by default).
    pub limits: AttachmentLimits,
    /// How long an attachment no item names, or an upload that never finished, is kept before
    /// [`PurgeOrphans`] removes it. A new item is written after its files are uploaded, so this
    /// must be longer than any upload takes.
    pub orphan_grace: Duration,
    /// The most bytes of attachments an account may keep, `None` for no limit and `Some(0)` for
    /// none allowed (in bytes).
    pub user_quota: Option<u64>,
    /// The same for a space (`KEMLOCK_ORG_ATTACHMENT_LIMIT`).
    pub space_quota: Option<u64>,
}

impl Default for FilesConfig {
    fn default() -> Self {
        FilesConfig {
            limits: AttachmentLimits::default(),
            orphan_grace: Duration::hours(24),
            user_quota: None,
            space_quota: None,
        }
    }
}

/// What an attachment use case can fail with. The API layer maps each variant to a status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FileError {
    /// The request is well-formed but breaks a rule; the text says which.
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    #[error("the file is larger than this server allows")]
    TooLarge,
    /// The owner's attachment quota refuses the file.
    #[error("the attachment quota refuses the file")]
    Quota(QuotaRefusal),
    /// The bytes can't be a `KMA1` file.
    #[error("the file isn't a KMA1 file: {0}")]
    NotKma1(&'static str),
    /// The body isn't as long as the size announced when the upload started.
    #[error("the body isn't the size announced")]
    LengthMismatch,
    #[error("forbidden")]
    Forbidden,
    /// The item's space or collection waits for new keys, so its files wait too.
    #[error("the space waits for its keys to be replaced")]
    KeysPending,
    #[error("not found")]
    NotFound,
    #[error("the file was uploaded already")]
    AlreadyUploaded,
    /// The body broke off before its end.
    #[error("the upload was interrupted")]
    Interrupted,
    /// The database failed; the message is for logs only.
    #[error("store failure: {0}")]
    Store(String),
    /// Blob storage failed; the message is for logs only.
    #[error("file storage failure: {0}")]
    Blob(String),
}

impl From<StoreError> for FileError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::NotFound => FileError::NotFound,
            StoreError::Duplicate => FileError::AlreadyUploaded,
            other => FileError::Store(other.to_string()),
        }
    }
}

impl From<BlobError> for FileError {
    fn from(e: BlobError) -> Self {
        match e {
            BlobError::NotFound => FileError::NotFound,
            BlobError::TooLarge => FileError::TooLarge,
            BlobError::NotKma1(why) => FileError::NotKma1(why),
            BlobError::WrongSize => FileError::LengthMismatch,
            BlobError::Backend(message) => FileError::Blob(message),
        }
    }
}

impl From<AttachmentError> for FileError {
    fn from(e: AttachmentError) -> Self {
        match e {
            AttachmentError::TooLarge => FileError::TooLarge,
            AttachmentError::Empty => FileError::Invalid("the file is empty"),
            AttachmentError::Forbidden => FileError::Forbidden,
        }
    }
}

/// What a use of a space's file does, which decides the rights it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Use {
    Read,
    Write,
}

/// Refuses unless `actor` may use the files of `item`, which `space` holds, as `wanted` says.
/// Someone outside the space, or with no access to the item's collection, is told `NotFound`.
async fn check_space<R: SpaceRepo>(
    spaces: &R,
    actor: &Actor,
    space: SpaceId,
    item: ItemId,
    wanted: Use,
) -> Result<(), FileError> {
    let state = spaces.load(space).await?.ok_or(FileError::NotFound)?;
    state
        .confirmed_actor(actor.user)
        .map_err(|_| FileError::NotFound)?;
    // On a chained space only the chain says who is confirmed: see `SyncOwners`.
    if let Some(by_chain) = spaces.chain_confirmed_members(space).await?
        && !by_chain.contains(&actor.user)
    {
        return Err(FileError::NotFound);
    }
    let (_, collection) = spaces
        .item_collections(&[item])
        .await?
        .into_iter()
        .next()
        .ok_or(FileError::NotFound)?;
    let collection = state.collection(collection).ok_or(FileError::NotFound)?;
    let rights = state
        .access(actor.user, collection.id)
        .ok_or(FileError::NotFound)?;
    if wanted == Use::Write && !rights.edit {
        return Err(FileError::Forbidden);
    }
    state
        .ensure_collection_open(collection)
        .map_err(|_| FileError::KeysPending)
}

/// Who owns what `item` will hold: the stored item's owner when it exists, else the actor's own
/// vault. A tombstone has no files (`NotFound`); another account's item is `Forbidden`, and a
/// space's item takes the right to write it.
pub(crate) async fn item_owner<I: ItemStore, R: SpaceRepo>(
    items: &I,
    spaces: &R,
    actor: &Actor,
    item: ItemId,
) -> Result<Owner, FileError> {
    let Some(stored) = items.get(item).await? else {
        return Ok(Owner::User(actor.user));
    };
    match stored.owner {
        Owner::Space(space) => check_space(spaces, actor, space, item, Use::Write).await?,
        Owner::User(user) if !stored.is_tombstone() && user != actor.user => {
            return Err(FileError::Forbidden);
        }
        Owner::User(_) => {}
    }
    if stored.is_tombstone() {
        return Err(FileError::NotFound);
    }
    Ok(stored.owner)
}

/// The attachment `file` of `item` as `actor` may reach it. One that doesn't exist, belongs to
/// another item or to another account is the same `NotFound`, so ids can't be probed. A space's
/// file takes the actor's rights on the item as the space holds it now.
pub(crate) async fn own_attachment<I: ItemStore, R: SpaceRepo, A: AttachmentRepo>(
    items: &I,
    spaces: &R,
    attachments: &A,
    actor: &Actor,
    item: ItemId,
    file: AttachmentId,
    wanted: Use,
) -> Result<Attachment, FileError> {
    let found = attachments
        .by_id(file)
        .await?
        .filter(|found| found.item == item)
        .ok_or(FileError::NotFound)?;
    match found.owner {
        Owner::User(user) if user == actor.user => Ok(found),
        Owner::User(_) => Err(FileError::NotFound),
        Owner::Space(space) => {
            if items
                .get(item)
                .await?
                .is_none_or(|stored| stored.owner != found.owner)
            {
                return Err(FileError::NotFound);
            }
            check_space(spaces, actor, space, item, wanted).await?;
            Ok(found)
        }
    }
}
