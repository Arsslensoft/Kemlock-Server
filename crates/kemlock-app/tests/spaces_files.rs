//! Files of a space's items: who may attach, read and delete them.

mod fakes;
mod file_fakes;
mod space_fakes;

use fakes::{FakeEnv, FakeStore, actor};
use file_fakes::{FakeAttachments, FakeBlobs, VecBody, kma1_bytes};
use kemlock_app::Actor;
use kemlock_app::files::{DeleteFile, Download, FileError, FilesConfig, StartUpload, UploadBytes};
use kemlock_domain::spaces::{CollectionPermission, SpaceRole};
use kemlock_domain::{Attachment, ItemId, Owner, SpaceId, UserId};
use space_fakes::{SpaceWorld, Spaces};

/// Sam owns a space; Ana edits its first collection and Vic only views it. Sam's item is there.
struct Ctx {
    w: SpaceWorld,
    attachments: FakeAttachments,
    blobs: FakeBlobs,
    sam: UserId,
    ana: UserId,
    vic: UserId,
    space: SpaceId,
    item: ItemId,
}

impl Ctx {
    async fn new() -> Ctx {
        let w = SpaceWorld::new();
        let sam = w.user("sam@example.org").await;
        let ana = w.user("ana@example.org").await;
        let vic = w.user("vic@example.org").await;
        let (space, everyone) = w.make_space(sam).await;
        for (member, permission) in [
            (ana, CollectionPermission::Edit),
            (vic, CollectionPermission::View),
        ] {
            w.join(
                space,
                sam,
                sam,
                member,
                SpaceRole::Member,
                vec![(everyone, permission)],
            )
            .await;
        }
        let item = ItemId::random();
        w.put_space_item()
            .execute(&actor(sam), everyone, w.item_write(space, item, None, 1, 1))
            .await
            .expect("Sam writes the item");
        Ctx {
            w,
            attachments: FakeAttachments::new(),
            blobs: FakeBlobs::new(),
            sam,
            ana,
            vic,
            space,
            item,
        }
    }

    fn start(&self) -> StartUpload<FakeStore, Spaces, FakeAttachments, FakeBlobs, FakeEnv> {
        StartUpload {
            items: self.w.world.store.clone(),
            spaces: self.w.spaces.clone(),
            attachments: self.attachments.clone(),
            blobs: self.blobs.clone(),
            clock: self.w.world.env.clone(),
            config: FilesConfig::default(),
        }
    }

    fn upload(
        &self,
    ) -> UploadBytes<FakeStore, Spaces, FakeAttachments, FakeBlobs, FakeStore, FakeEnv> {
        UploadBytes {
            items: self.w.world.store.clone(),
            spaces: self.w.spaces.clone(),
            attachments: self.attachments.clone(),
            blobs: self.blobs.clone(),
            events: self.w.world.store.clone(),
            clock: self.w.world.env.clone(),
            config: FilesConfig::default(),
        }
    }

    fn download(&self) -> Download<FakeStore, Spaces, FakeAttachments, FakeBlobs> {
        Download {
            items: self.w.world.store.clone(),
            spaces: self.w.spaces.clone(),
            attachments: self.attachments.clone(),
            blobs: self.blobs.clone(),
        }
    }

    fn delete(
        &self,
    ) -> DeleteFile<FakeStore, Spaces, FakeAttachments, FakeBlobs, FakeStore, FakeEnv> {
        DeleteFile {
            items: self.w.world.store.clone(),
            spaces: self.w.spaces.clone(),
            attachments: self.attachments.clone(),
            blobs: self.blobs.clone(),
            events: self.w.world.store.clone(),
            clock: self.w.world.env.clone(),
        }
    }

    /// `who` attaches a file to the item and sends its bytes.
    async fn stored(&self, who: &Actor) -> Attachment {
        let bytes = kma1_bytes(100);
        let attachment = self
            .start()
            .execute(who, self.item, bytes.len() as u64)
            .await
            .expect("the upload starts")
            .attachment;
        self.upload()
            .execute(
                who,
                self.item,
                attachment.id,
                bytes.len() as u64,
                &mut VecBody::new(&bytes, 10),
            )
            .await
            .expect("the upload completes")
    }
}

#[tokio::test]
async fn a_space_item_takes_files_from_an_editor_and_a_viewer_reads_them() {
    let c = Ctx::new().await;
    let file = c.stored(&actor(c.ana)).await;
    assert_eq!(file.owner, Owner::Space(c.space));
    for reader in [c.sam, c.ana, c.vic] {
        c.download()
            .open(&actor(reader), c.item, file.id)
            .await
            .expect("a member with access reads");
    }
    assert!(matches!(
        c.start().execute(&actor(c.vic), c.item, 100).await,
        Err(FileError::Forbidden)
    ));
    assert_eq!(
        c.delete().execute(&actor(c.vic), c.item, file.id).await,
        Err(FileError::Forbidden)
    );
    c.delete()
        .execute(&actor(c.ana), c.item, file.id)
        .await
        .expect("an editor deletes");
}

#[tokio::test]
async fn an_outsider_and_a_removed_member_get_no_file_of_a_space() {
    let c = Ctx::new().await;
    let file = c.stored(&actor(c.sam)).await;
    let outsider = c.w.user("eve@example.org").await;
    assert!(matches!(
        c.start().execute(&actor(outsider), c.item, 100).await,
        Err(FileError::NotFound)
    ));
    assert!(matches!(
        c.download().open(&actor(outsider), c.item, file.id).await,
        Err(FileError::NotFound)
    ));

    c.w.offboard()
        .remove(&actor(c.sam), c.space, c.ana)
        .await
        .expect("Ana is removed");
    assert!(matches!(
        c.download().open(&actor(c.ana), c.item, file.id).await,
        Err(FileError::NotFound)
    ));
    assert!(matches!(
        c.start().execute(&actor(c.ana), c.item, 100).await,
        Err(FileError::NotFound)
    ));
    // Until the keys are replaced, the files wait as item writes do.
    assert!(matches!(
        c.download().open(&actor(c.sam), c.item, file.id).await,
        Err(FileError::KeysPending)
    ));
    assert_eq!(
        c.delete().execute(&actor(c.sam), c.item, file.id).await,
        Err(FileError::KeysPending)
    );
}
