//! Put a batch of items that may include items of spaces: up to 500 puts and deletes, stored all
//! together or not at all.
//!
//! A write to the actor's own vault goes through `ItemWrite::apply`, as in `PutBatch`. A write
//! to a space goes through [`SpaceAccess`] and `apply_space_write`, as in `PutSpaceItem`, and
//! names its collection. Every write is checked before anything is stored, then
//! `SpaceRepo::put_items` stores them in one transaction, so a refused write leaves the others
//! unwritten.

use super::access::SpaceAccess;
use super::error::SpacesError;
use super::ports::SpaceRepo;
use super::support::load_state;
use crate::authenticate::Actor;
use crate::config::AuthConfig;
use crate::error::AppError;
use crate::ports::{Clock, Event, EventLog, ItemStore, Notifier, UserRepo};
use crate::put_batch::MAX_BATCH;
use crate::put_item::{check_key_version, names_account_key};
use crate::signed_writes::refuses_unsigned_once;
use kemlock_domain::spaces::{CollectionId, SpaceError, SpaceState, apply_space_write};
use kemlock_domain::{ChangeId, Item, ItemError, ItemId, ItemWrite, Owner, SpaceId};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug)]
pub struct PutSpaceBatch<R, I, V, N, C> {
    pub spaces: R,
    pub items: I,
    pub events: V,
    pub push: N,
    pub clock: C,
    pub config: AuthConfig,
}

/// A refused item write as this module's error: the id of a stranger's item reads as taken, as
/// `AppError::from_item` has it.
fn item_error(id: ItemId, e: ItemError) -> SpacesError {
    match e {
        ItemError::Taken => SpacesError::Duplicate,
        other => SpacesError::from_item(id, other),
    }
}

/// A refused key version of a vault item as this module's error.
fn key_version_error(e: AppError) -> SpacesError {
    match e {
        AppError::Invalid(why) => SpaceError::Invalid(why).into(),
        AppError::Store(message) => SpacesError::Store(message),
        _ => SpacesError::NotFound,
    }
}

impl<R: SpaceRepo, I: ItemStore, V: EventLog + UserRepo, N: Notifier, C: Clock>
    PutSpaceBatch<R, I, V, N, C>
{
    /// Stores every write or none, returning the items as stored. Each write comes with the
    /// collection it belongs in: required for an item of a space, absent for one of the actor's
    /// own vault. A refused write names its item (`StaleItem`), and nothing is stored. An item
    /// may appear once in a batch.
    pub async fn execute(
        &self,
        actor: &Actor,
        writes: Vec<(ItemWrite, Option<CollectionId>)>,
    ) -> Result<Vec<Item>, SpacesError> {
        if writes.is_empty() {
            return Ok(Vec::new());
        }
        if writes.len() > MAX_BATCH {
            return Err(SpaceError::Invalid("a batch holds at most 500 writes").into());
        }
        let mut seen: HashSet<ItemId> = HashSet::with_capacity(writes.len());
        if !writes.iter().all(|(w, _)| seen.insert(w.id)) {
            return Err(SpaceError::Invalid("an item appears twice in the batch").into());
        }

        let now = self.clock.now();
        let mut states: BTreeMap<SpaceId, SpaceState> = BTreeMap::new();
        let mut drafts = Vec::with_capacity(writes.len());
        // The stored items and their collections are read once for the whole batch; the account's
        // key version and each owner's signature rule are asked once.
        let ids: Vec<ItemId> = writes.iter().map(|(w, _)| w.id).collect();
        let current: HashMap<ItemId, Item> = self
            .items
            .get_many(&ids)
            .await?
            .into_iter()
            .map(|item| (item.id, item))
            .collect();
        let held_in: HashMap<ItemId, CollectionId> = self
            .spaces
            .item_collections(&ids)
            .await?
            .into_iter()
            .collect();
        let mut accepted: HashSet<u32> = HashSet::new();
        let mut signed_only = BTreeMap::new();
        for (write, collection) in writes {
            let id = write.id;
            let stored = current.get(&id);
            let draft = match write.owner {
                Owner::User(_) => {
                    if collection.is_some() {
                        return Err(
                            SpaceError::Invalid("an item of a vault has no collection").into()
                        );
                    }
                    // As `PutBatch` does: a vault item sealed under another key version than the
                    // account's current one is refused, whatever else the batch holds.
                    if names_account_key(actor.user, &write)
                        && !accepted.contains(&write.key_version)
                    {
                        check_key_version(&self.events, actor.user, &write)
                            .await
                            .map_err(key_version_error)?;
                        accepted.insert(write.key_version);
                    }
                    write
                        .apply(stored, actor.user, self.config.item_limits, now)
                        .map_err(|e| item_error(id, e))?
                }
                Owner::Space(space) => {
                    let collection = collection
                        .ok_or(SpaceError::Invalid("an item of a space needs a collection"))?;
                    if let std::collections::btree_map::Entry::Vacant(slot) = states.entry(space) {
                        slot.insert(load_state(&self.spaces, space).await?);
                    }
                    let state = &states[&space];
                    let key_version = write.sealed.as_ref().map(|_| write.key_version);
                    SpaceAccess::authorize_write(state, actor.user, collection, key_version)?;
                    if stored.is_some() {
                        let previous = held_in
                            .get(&id)
                            .copied()
                            .ok_or(SpaceError::Invalid("the item has no collection"))?;
                        if previous != collection {
                            // Moving out of a collection takes edit there too.
                            SpaceAccess::authorize_write(state, actor.user, previous, None)?;
                        }
                    }
                    apply_space_write(
                        write,
                        stored,
                        actor.user,
                        self.config.item_limits,
                        now,
                    )
                    .map_err(|e| item_error(id, e))?
                }
            };
            if refuses_unsigned_once(&self.items, &draft, &mut signed_only).await? {
                return Err(item_error(id, ItemError::SignatureRequired));
            }
            let collection = matches!(draft.owner, Owner::Space(_))
                .then_some(collection)
                .flatten();
            drafts.push((draft, collection));
        }
        let stored = self.spaces.put_items(actor.user, drafts).await?;

        let event = Event {
            actor: Some(actor.user),
            device: Some(actor.device),
            action: "item.batch",
            target: Some(format!("{} items", stored.len())),
            at: now,
        };
        if let Err(e) = self.events.record(event).await {
            tracing::warn!(error = %e, "couldn't record a batch event");
        }

        // One nudge per owner, with that owner's newest change.
        let mut newest: BTreeMap<Owner, ChangeId> = BTreeMap::new();
        for item in &stored {
            let newer = newest
                .get(&item.owner)
                .is_none_or(|known| item.change.seq > known.seq);
            if newer {
                newest.insert(item.owner, item.change);
            }
        }
        for (owner, change) in newest {
            self.push.sync_now(owner, change).await;
        }
        Ok(stored)
    }
}
