//! Finish upload: settles a file the client sent straight to the bucket through a pre-signed URL.
//! The server never saw those bytes, so it looks at what arrived: the blob must be the announced
//! size and start like a `KMA1` file (the store moves it from its staging name to the blob's own
//! as it checks it, so the signed URL can't change it afterwards). A blob that isn't is deleted. A
//! file uploaded through the server is ready already, and finishing it again changes nothing.

use super::ports::{AttachmentRepo, BlobError, BlobStore};
use super::{FileError, Use, own_attachment};
use crate::authenticate::Actor;
use crate::ports::{Clock, Event, EventLog, ItemStore};
use crate::spaces::SpaceRepo;
use kemlock_domain::{Attachment, AttachmentId, AttachmentStatus, ItemId};

#[derive(Debug)]
pub struct FinishUpload<I, R, A, B, V, C> {
    pub items: I,
    pub spaces: R,
    pub attachments: A,
    pub blobs: B,
    pub events: V,
    pub clock: C,
}

impl<I, R, A, B, V, C> FinishUpload<I, R, A, B, V, C>
where
    I: ItemStore,
    R: SpaceRepo,
    A: AttachmentRepo,
    B: BlobStore,
    V: EventLog,
    C: Clock,
{
    pub async fn execute(
        &self,
        actor: &Actor,
        item: ItemId,
        file: AttachmentId,
    ) -> Result<Attachment, FileError> {
        let mut attachment = own_attachment(
            &self.items,
            &self.spaces,
            &self.attachments,
            actor,
            item,
            file,
            Use::Write,
        )
        .await?;
        if attachment.is_ready() {
            return Ok(attachment);
        }
        match self.blobs.verify(attachment.blob, attachment.size).await {
            Ok(()) => {}
            Err(BlobError::NotFound) => {
                return Err(FileError::Invalid("the file hasn't been uploaded"));
            }
            Err(e @ (BlobError::WrongSize | BlobError::NotKma1(_) | BlobError::TooLarge)) => {
                // Bytes that can't be the file: don't keep them. The client may upload again.
                if let Err(delete) = self.blobs.delete(attachment.blob).await {
                    tracing::warn!(error = %delete, "couldn't delete a refused blob");
                }
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        }
        if self.attachments.mark_ready(file).await? {
            let event = Event {
                actor: Some(actor.user),
                device: Some(actor.device),
                action: "attachment.upload",
                target: Some(file.to_string()),
                at: self.clock.now(),
            };
            if let Err(e) = self.events.record(event).await {
                tracing::warn!(error = %e, "couldn't record an attachment event");
            }
        } else if self.attachments.by_id(file).await?.is_none() {
            // Deleted while the bytes were being checked: no row names them, so they go.
            if let Err(e) = self.blobs.delete(attachment.blob).await {
                tracing::warn!(error = %e, "couldn't delete the bytes of a deleted file");
            }
            return Err(FileError::NotFound);
        }
        attachment.status = AttachmentStatus::Ready;
        Ok(attachment)
    }
}
