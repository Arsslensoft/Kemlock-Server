//! Change-password requests: a space manager asks the editors of one item to change its password.
//!
//! The server never learns why, or what the item is called. It keeps one row per live request,
//! `{id, space, item, requested_by, requested_at}`, and tells the members with edit on the item's
//! collection that something changed, with the same content-free nudge a sync gets. The request
//! lives until someone clears it; it never expires by itself.
//!
//! - **Asking** (`request`) takes a confirmed Owner or Admin of the space, or a member with
//!   `manage` on the item's collection (the item's collection is server metadata, as
//!   `put_item` reads it). A second request for an item that has one is a no-op: the first one is
//!   kept, nobody is nudged again, no event is recorded.
//! - **Clearing** (`clear`) takes everyone who may ask, and members with edit on the item's
//!   collection: they are the ones who change the password.
//! - **Listing** (`list`) gives a member the requests on the items of the collections they hold.
//!   An Owner or Admin sees every request of the space, as they may ask and clear any.
//!
//! The item must be a live item of the space, in a collection of it. Times are the server's.

use super::error::SpacesError;
use super::ports::SpaceRepo;
use super::support::{load_state, record};
use crate::authenticate::Actor;
use crate::ports::{Clock, EventLog, ItemStore, StoreError};
use kemlock_domain::spaces::{CollectionId, SpaceError, SpaceRole, SpaceState};
use kemlock_domain::{ItemId, Owner, SpaceId, UserId};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use time::OffsetDateTime;
use uuid::Uuid;

/// A live request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChangePasswordRequest {
    pub id: Uuid,
    pub space: SpaceId,
    pub item: ItemId,
    pub requested_by: UserId,
    pub requested_at: OffsetDateTime,
}

/// Where the requests are kept: at most one per space and item.
pub trait ChangePasswordRepo: Send + Sync {
    /// Keeps `request` unless the item already has one. Returns the request that stands and
    /// whether it is the new one.
    fn put_request(
        &self,
        request: ChangePasswordRequest,
    ) -> impl Future<Output = Result<(ChangePasswordRequest, bool), StoreError>> + Send;

    /// Every request of the space, oldest first.
    fn requests_of(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<ChangePasswordRequest>, StoreError>> + Send;

    /// Removes the item's request; false when there was none.
    fn delete_request(
        &self,
        space: SpaceId,
        item: ItemId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// What asking for a change did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requested {
    /// The request that stands: the new one, or the one that was there.
    pub request: ChangePasswordRequest,
    /// Whether this call made it.
    pub created: bool,
    /// The members to nudge: confirmed members other than the asker with edit on the item's
    /// collection. Empty when the request was there already.
    pub editors: Vec<UserId>,
}

#[derive(Debug)]
pub struct ChangePasswordRequests<R, I, Q, V, C> {
    pub spaces: R,
    pub items: I,
    pub requests: Q,
    pub events: V,
    pub clock: C,
}

/// Whether `user`, a confirmed member, may ask for a change of an item of `collection`, or take a
/// request back: an Owner or Admin, or a member with `manage` on the collection.
fn authorize_ask(
    state: &SpaceState,
    user: UserId,
    collection: CollectionId,
) -> Result<(), SpaceError> {
    state
        .authorize_manage_collection(user, collection)
        .map(|_| ())
}

/// Whether `user`, a confirmed member, may clear a request on an item of `collection`: those who
/// may ask, and members with edit on it.
fn authorize_clear(
    state: &SpaceState,
    user: UserId,
    collection: CollectionId,
) -> Result<(), SpaceError> {
    let me = state.confirmed_actor(user)?;
    let privileged = matches!(me.role, SpaceRole::Owner | SpaceRole::Admin);
    if privileged
        || state
            .access(user, collection)
            .is_some_and(|a| a.edit || a.manage)
    {
        Ok(())
    } else {
        Err(SpaceError::Forbidden(
            "you need edit or manage access to this item's collection",
        ))
    }
}

/// The confirmed members, except `asker`, who have edit on `collection`.
fn editors_of(state: &SpaceState, collection: CollectionId, asker: UserId) -> Vec<UserId> {
    state
        .confirmed_members()
        .filter(|m| m.user != asker)
        .filter(|m| state.access(m.user, collection).is_some_and(|a| a.edit))
        .map(|m| m.user)
        .collect()
}

impl<R: SpaceRepo, I: ItemStore, Q: ChangePasswordRepo, V: EventLog, C: Clock>
    ChangePasswordRequests<R, I, Q, V, C>
{
    /// The collection of `item`, when it is a live item of `space` with one in the space. An item
    /// that isn't, that was deleted or that belongs to another space is `NotFound`: members can
    /// list a space's items anyway, and another space's items are not theirs to ask about.
    async fn collection_of(
        &self,
        state: &SpaceState,
        space: SpaceId,
        item: ItemId,
    ) -> Result<CollectionId, SpacesError> {
        let live = self
            .items
            .get(item)
            .await?
            .is_some_and(|i| !i.is_tombstone() && i.owner == Owner::Space(space));
        if !live {
            return Err(SpacesError::NotFound);
        }
        let collection = self
            .spaces
            .item_collections(&[item])
            .await?
            .into_iter()
            .next()
            .map(|(_, collection)| collection)
            .ok_or(SpacesError::NotFound)?;
        if state.collection(collection).is_none() {
            return Err(SpacesError::NotFound);
        }
        Ok(collection)
    }

    /// Asks the editors of `item` to change its password.
    pub async fn request(
        &self,
        actor: &Actor,
        space: SpaceId,
        item: ItemId,
    ) -> Result<Requested, SpacesError> {
        let state = load_state(&self.spaces, space).await?;
        state.confirmed_actor(actor.user)?;
        let collection = self.collection_of(&state, space, item).await?;
        authorize_ask(&state, actor.user, collection)?;
        let now = self.clock.now();
        let (request, created) = self
            .requests
            .put_request(ChangePasswordRequest {
                id: Uuid::new_v4(),
                space,
                item,
                requested_by: actor.user,
                requested_at: now,
            })
            .await?;
        let mut editors = Vec::new();
        if created {
            editors = editors_of(&state, collection, actor.user);
            record(
                &self.events,
                actor,
                "space.change-password-request",
                format!("{space}/{item}"),
                now,
            )
            .await;
        }
        Ok(Requested {
            request,
            created,
            editors,
        })
    }

    /// Takes the request on `item` back, or marks it done: true when there was one. Clearing
    /// what isn't there is not an error, so a client that missed its own delete can send it again.
    pub async fn clear(
        &self,
        actor: &Actor,
        space: SpaceId,
        item: ItemId,
    ) -> Result<bool, SpacesError> {
        let state = load_state(&self.spaces, space).await?;
        state.confirmed_actor(actor.user)?;
        let collection = self.collection_of(&state, space, item).await?;
        authorize_clear(&state, actor.user, collection)?;
        let removed = self.requests.delete_request(space, item).await?;
        if removed {
            record(
                &self.events,
                actor,
                "space.change-password-clear",
                format!("{space}/{item}"),
                self.clock.now(),
            )
            .await;
        }
        Ok(removed)
    }

    /// The requests the caller can see: those on items of collections they hold, and for an Owner
    /// or Admin all of them. A request whose item is gone, was deleted or moved out of the space
    /// is left out.
    pub async fn list(
        &self,
        actor: &Actor,
        space: SpaceId,
    ) -> Result<Vec<ChangePasswordRequest>, SpacesError> {
        let state = load_state(&self.spaces, space).await?;
        let me = state.confirmed_actor(actor.user)?;
        let privileged = matches!(me.role, SpaceRole::Owner | SpaceRole::Admin);
        let all = self.requests.requests_of(space).await?;
        if all.is_empty() {
            return Ok(all);
        }
        let ids: Vec<ItemId> = all.iter().map(|r| r.item).collect();
        let collections: BTreeMap<ItemId, CollectionId> = self
            .spaces
            .item_collections(&ids)
            .await?
            .into_iter()
            .collect();
        let live: BTreeSet<ItemId> = self
            .items
            .get_many(&ids)
            .await?
            .into_iter()
            .filter(|i| !i.is_tombstone() && i.owner == Owner::Space(space))
            .map(|i| i.id)
            .collect();
        let mut out = Vec::new();
        for request in all {
            let Some(collection) = collections.get(&request.item) else {
                continue;
            };
            if state.collection(*collection).is_none() {
                continue;
            }
            if !privileged && state.access(actor.user, *collection).is_none() {
                continue;
            }
            if live.contains(&request.item) {
                out.push(request);
            }
        }
        Ok(out)
    }
}
