//! A space's files, for its owner and admins: a file whose item write failed for good is named by
//! no item, so no member sees it, and it counts against the space's quota until one removes it.
//! Which files an item names is inside the sealed item, so only a client can tell.

use super::FileError;
use super::ports::AttachmentRepo;
use crate::authenticate::Actor;
use crate::spaces::SpaceRepo;
use kemlock_domain::spaces::SpaceRole;
use kemlock_domain::{Attachment, Owner, SpaceId};

/// The files of `space`, oldest first. `NotFound` outside the space, `Forbidden` for a member who
/// is neither its owner nor an admin.
pub async fn space_files<R: SpaceRepo, A: AttachmentRepo>(
    spaces: &R,
    attachments: &A,
    actor: &Actor,
    space: SpaceId,
) -> Result<Vec<Attachment>, FileError> {
    let state = spaces.load(space).await?.ok_or(FileError::NotFound)?;
    let me = state
        .confirmed_actor(actor.user)
        .map_err(|_| FileError::NotFound)?;
    // On a chained space only the chain says who is confirmed: see `SyncOwners`.
    if let Some(by_chain) = spaces.chain_confirmed_members(space).await?
        && !by_chain.contains(&actor.user)
    {
        return Err(FileError::NotFound);
    }
    if !matches!(me.role, SpaceRole::Owner | SpaceRole::Admin) {
        return Err(FileError::Forbidden);
    }
    Ok(attachments.of_owner(Owner::Space(space)).await?)
}
