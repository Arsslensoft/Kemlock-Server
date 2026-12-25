//! The ports the spaces use cases call. `kemlock-store-sql` implements [`SpaceRepo`]; tests use an
//! in-memory fake. Like `crate::ports`, async methods return `impl Future + Send`, and every
//! method is cancel-safe.

use super::chain::{ChainHead, ExternalChangeMode, PendingExternal};
use crate::ports::StoreError;
use kemlock_domain::policies::{PoliciesBySpace, SpacePolicies};
use kemlock_domain::spaces::{
    Collection, CollectionGrant, CollectionId, Grantee, Group, GroupId, KeyCopy, Member,
    MemberState, Space, SpaceState,
};
use kemlock_domain::{Item, ItemDraft, ItemFormat, ItemId, Revision, SpaceId, UserId};
use std::collections::BTreeSet;
use std::future::Future;

/// A set of changes to one space, applied in one transaction. Removals apply first, then
/// upserts.
///
/// - `members` are inserted or replaced by `(space, user)`; `members_removed` delete the member's
///   row, their grants, their group memberships and every key copy they hold in the space.
/// - `groups` are inserted or replaced, with their member sets; `groups_removed` delete the group,
///   its members and the grants made to it.
/// - `collections` are inserted or replaced; `collections_removed` delete the collection, its
///   grants, its key copies and the item-to-collection rows that point at it.
/// - Collection and group ids are unique across spaces: a store refuses (`Duplicate`) changes that
///   name a collection or group of another space, in any field, rather than take it over.
/// - `grants` and `key_copies` are inserted or replaced by their keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceChanges {
    /// The space these changes are to.
    pub space_id: SpaceId,
    /// The state the change was made from. A store reads the space again in the transaction that
    /// writes the change and refuses it (`SPACE_CHANGED`) when anything differs, so a change made
    /// from a stale read can't undo one made meanwhile: a removal, a key replacement or a mark
    /// that a key must be replaced. `None`: no check, as for a new space or a signed record,
    /// which is checked against its head.
    pub base: Option<Box<SpaceState>>,
    pub space: Option<Space>,
    pub members: Vec<Member>,
    /// The state each of these members had in the row the change was made from. A store checks it
    /// in the transaction that writes `members` (`MEMBER_CHANGED` when a row is gone or in another
    /// state), so a change made from a stale read can't restore a member who was removed or
    /// replace a row that has moved on. Empty: no check, as for a new member.
    pub members_expected: Vec<(UserId, MemberState)>,
    pub members_removed: Vec<UserId>,
    pub groups: Vec<Group>,
    pub groups_removed: Vec<GroupId>,
    pub collections: Vec<Collection>,
    pub collections_removed: Vec<CollectionId>,
    pub grants: Vec<CollectionGrant>,
    pub grants_removed: Vec<(CollectionId, Grantee)>,
    pub key_copies: Vec<KeyCopy>,
    pub key_copies_removed: Vec<(CollectionId, UserId)>,
    /// The space's policy settings and the account that set them: written in the same transaction,
    /// by a chain append whose records set the space's policies (`kemlock_app::spaces::chain_project`).
    pub policies: Option<(SpacePolicies, UserId)>,
    /// The server admin who asked for these changes in the admin console. Set, a store queues
    /// the changes a chained space would need a signed record for (or refuses them, by the
    /// outside-changes setting); unset, it refuses them.
    pub asked_by: Option<UserId>,
}

impl SpaceChanges {
    /// No changes yet, to `space_id`.
    pub fn new(space_id: SpaceId) -> SpaceChanges {
        SpaceChanges {
            space_id,
            base: None,
            space: None,
            members: Vec::new(),
            members_expected: Vec::new(),
            members_removed: Vec::new(),
            groups: Vec::new(),
            groups_removed: Vec::new(),
            collections: Vec::new(),
            collections_removed: Vec::new(),
            grants: Vec::new(),
            grants_removed: Vec::new(),
            key_copies: Vec::new(),
            key_copies_removed: Vec::new(),
            policies: None,
            asked_by: None,
        }
    }
}

/// What a store says (as `StoreError::Backend`) when it refuses `SpaceRepo::apply` because it would
/// leave a space that had a confirmed owner without one. Two owners removing each other at once
/// each pass the use case's check against the state they read; the store checks the state it
/// writes. [`SpacesError`](super::SpacesError) turns it into `SpaceError::LastOwner`.
pub const OWNER_REQUIRED: &str = "a space needs at least one confirmed owner";

/// Why a store refuses to delete a collection that still holds a live item, checked in the
/// transaction that deletes it, so no write can land between the check and the delete.
pub const COLLECTION_HOLDS_ITEMS: &str = "the collection still holds items";

/// What a store says (as `StoreError::Backend`) when it refuses `SpaceRepo::apply` because a member
/// named in `members_expected` is gone or in another state than the change was made from: the
/// invitee accepting while an admin removes them, say. [`SpacesError`](super::SpacesError) turns it
/// into a rule error that asks to try again.
pub const MEMBER_CHANGED: &str = "a member changed while the change was being made";

/// What a store says (as `StoreError::Backend`) when the space is no longer as
/// [`SpaceChanges::base`] read it. [`SpacesError`](super::SpacesError) turns it into a rule error
/// that asks to try again.
pub const SPACE_CHANGED: &str = "the space changed while the change was being made";

/// What the server knows about one item of a space without opening it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceItemInfo {
    pub id: ItemId,
    /// The collection the item is in; `None` only for an item written before collections.
    pub collection: Option<CollectionId>,
    pub format: ItemFormat,
    pub key_version: u32,
    pub revision: Revision,
    /// A tombstone.
    pub deleted: bool,
}

/// A key replacement: the new keys and names, and the items re-wrapped under the new keys, stored
/// together or not at all. Each write is stored as `ItemStore::put_batch` would store it, with
/// its collection recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyReplacement {
    pub changes: SpaceChanges,
    pub writes: Vec<(ItemDraft, CollectionId)>,
}

pub trait SpaceRepo: Send + Sync {
    /// The space with its members, groups, collections and grants.
    fn load(
        &self,
        id: SpaceId,
    ) -> impl Future<Output = Result<Option<SpaceState>, StoreError>> + Send;

    /// Which of these spaces have a say over the accounts of this server. A space another server
    /// is the home of (it is federated here as a replica) decides nothing about who signs in here:
    /// its policies (Require SSO, single space, two-step to join, no Sends, ...) bind its own
    /// server's accounts, and a home could otherwise list any local account as a member and lock it
    /// out. Every check of a policy asks this first.
    ///
    /// The default is all of them, for a store that keeps no federation.
    fn spaces_binding_here(
        &self,
        ids: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<SpaceId>, StoreError>> + Send {
        let all = ids.to_vec();
        async move { Ok(all) }
    }

    /// The account's rows in every space, in any state.
    fn memberships(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<Vec<Member>, StoreError>> + Send;

    /// The spaces with these ids, as stored.
    fn spaces(
        &self,
        ids: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<Space>, StoreError>> + Send;

    /// The head of the chain of each of these spaces that has one, in any order. The default is
    /// none, for a store that keeps no chains.
    fn chain_heads(
        &self,
        ids: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<(SpaceId, ChainHead)>, StoreError>> + Send {
        let _ = ids;
        async { Ok(Vec::new()) }
    }

    /// The counter of the signed list of items of each of these spaces that has one, in any order.
    /// The default is none, for a store that keeps no lists.
    fn manifest_counters(
        &self,
        ids: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<(SpaceId, u64)>, StoreError>> + Send {
        let _ = ids;
        async { Ok(Vec::new()) }
    }

    /// The space that holds the collection with this id, if any does. Collection ids are chosen by
    /// clients and are unique across spaces, so creating one checks every space, not only the
    /// caller's.
    fn collection_space(
        &self,
        id: CollectionId,
    ) -> impl Future<Output = Result<Option<SpaceId>, StoreError>> + Send;

    /// The space that holds the group with this id, if any does; see `collection_space`.
    fn group_space(
        &self,
        id: GroupId,
    ) -> impl Future<Output = Result<Option<SpaceId>, StoreError>> + Send;

    /// The collection keys sealed to one member.
    fn key_copies(
        &self,
        space: SpaceId,
        user: UserId,
    ) -> impl Future<Output = Result<Vec<KeyCopy>, StoreError>> + Send;

    /// Who holds a key copy of which collection, as `(collection, member)`.
    fn holders(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<(CollectionId, UserId)>, StoreError>> + Send;

    /// The space's items, as the server sees them.
    fn space_items(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<Vec<SpaceItemInfo>, StoreError>> + Send;

    /// The collection of each of these items that has one.
    fn item_collections(
        &self,
        items: &[ItemId],
    ) -> impl Future<Output = Result<Vec<(ItemId, CollectionId)>, StoreError>> + Send;

    /// Applies `changes`, which must carry the new space; `Duplicate` when it exists.
    fn create(&self, changes: SpaceChanges) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Applies `changes` in one transaction.
    fn apply(&self, changes: SpaceChanges) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Stores one space item, as `ItemStore::put` does, and records its collection, in one
    /// transaction. A conflict names the item. The caller has authorized the write (I1, I2), and
    /// the store authorizes it again as `actor` in that transaction, so a removal or a mark that
    /// lands in between refuses it (`StoreError::Space`): a confirmed member with edit on the
    /// collection (and on the one the item moves out of), no key awaiting replacement, and the
    /// collection's current key version. A store releases the item if it was held (I4), but keeps
    /// it held unless the write is a tombstone or its `key_version` is the collection's current one.
    fn put_item(
        &self,
        actor: UserId,
        draft: ItemDraft,
        collection: CollectionId,
    ) -> impl Future<Output = Result<Item, StoreError>> + Send;

    /// Stores personal and space items together or not at all, as `ItemStore::put_batch` stores
    /// drafts, and records the collection of each item that has one. A conflict names the item.
    /// Each space item is authorized again as `actor`, and held items are released, as `put_item`
    /// does both.
    fn put_items(
        &self,
        actor: UserId,
        writes: Vec<(ItemDraft, Option<CollectionId>)>,
    ) -> impl Future<Output = Result<Vec<Item>, StoreError>> + Send;

    /// Which of these spaces have the "Require SSO" policy on. A space with no stored policy
    /// doesn't. It reads the same policies as `PolicyRepo`: a store keeps them in one place.
    fn require_sso_of(
        &self,
        spaces: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<SpaceId>, StoreError>> + Send;

    /// Turns the "Require SSO" policy of a space on or off, leaving its other policies as they
    /// are. It writes the same policies as `PolicyRepo`; the use cases set them through that.
    fn set_require_sso(
        &self,
        space: SpaceId,
        on: bool,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Applies a key replacement in one transaction: the changes and every write, or nothing.
    fn replace_keys(
        &self,
        replacement: KeyReplacement,
    ) -> impl Future<Output = Result<Vec<Item>, StoreError>> + Send;

    /// The policy settings of these spaces, from `space_policy_settings`, for the join check of a
    /// use case that holds no policy store. A space with none set is not in the map, which reads as
    /// everything off. A store without policies keeps this default.
    fn join_policies_of(
        &self,
        _spaces: &[SpaceId],
    ) -> impl Future<Output = Result<PoliciesBySpace, StoreError>> + Send {
        async { Ok(PoliciesBySpace::new()) }
    }

    /// Whether the space has a chain: its members, roles, keys and policies then change only by
    /// signed records (docs/crypto.md, "Space chain"). A store without chains keeps this default.
    fn is_chained(&self, _space: SpaceId) -> impl Future<Output = Result<bool, StoreError>> + Send {
        async { Ok(false) }
    }

    /// The members the chain of a chained space says are confirmed (`spaces::chain_confirmed`),
    /// or `None` for a space with no chain. A store without chains keeps this default.
    ///
    /// The members table says "confirmed" too, but on a chained space only the chain may: what
    /// asks whether someone is confirmed of a chained space (sync, policies) asks here.
    fn chain_confirmed_members(
        &self,
        _space: SpaceId,
    ) -> impl Future<Output = Result<Option<BTreeSet<UserId>>, StoreError>> + Send {
        async { Ok(None) }
    }

    /// What happens to a change from outside Klavidor clients on a chained space: the setting
    /// `space_chain_external_changes`, `refuse` unless it says otherwise.
    fn external_change_mode(
        &self,
    ) -> impl Future<Output = Result<ExternalChangeMode, StoreError>> + Send {
        async { Ok(ExternalChangeMode::Queue) }
    }

    /// Keeps a change from outside Klavidor clients for the space's admins to sign as a record.
    fn queue_external(
        &self,
        _change: PendingExternal,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }

    /// Marks live items as held by a key replacement: kept, but not served as live, and counted as
    /// covered by the replacement's completeness check.
    fn hold_items(
        &self,
        _space: SpaceId,
        _items: &[ItemId],
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        async { Ok(()) }
    }

    /// The collections of these spaces that hold held items, with their space: the ones every
    /// confirmed member of the space is sent those items from (I4).
    fn held_collections(
        &self,
        _spaces: &[SpaceId],
    ) -> impl Future<Output = Result<Vec<(SpaceId, CollectionId)>, StoreError>> + Send {
        async { Ok(Vec::new()) }
    }

    /// The items a key replacement held, still awaiting a client that can read them.
    fn held_items(
        &self,
        _space: SpaceId,
    ) -> impl Future<Output = Result<Vec<ItemId>, StoreError>> + Send {
        async { Ok(Vec::new()) }
    }
}

/// What a confirmation of a member says, as the server knows it: the statement the confirmer
/// signs is built from exactly these (docs/crypto.md, "Member confirmation").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmationFacts<'a> {
    pub space: SpaceId,
    pub member: UserId,
    /// The key version of the member's bundle, which the fingerprint belongs to.
    pub member_key_version: u32,
    /// The fingerprint the confirmer compared.
    pub fingerprint: &'a [u8],
    pub confirmer: UserId,
}

/// What the server asks of `kemlock-crypto` about public-key bundles: their fingerprints
/// (docs/crypto.md: `SHA-512("kemlock/v1/fingerprint" ‖ bundle)`), and whether a confirmation is
/// signed with the confirmer's key. The server wires it to `kemlock-crypto`.
pub trait BundleFingerprints: Send + Sync {
    /// The 64-byte fingerprint of an encoded bundle, or `None` when it doesn't parse.
    fn fingerprint(&self, bundle: &[u8]) -> Option<[u8; 64]>;

    /// Whether `statement` is exactly the statement of `facts` and `signature` is the `sig1`
    /// signature over it, under context `"confirm"`, of the key in `confirmer_bundle`.
    fn verify_confirmation(
        &self,
        confirmer_bundle: &[u8],
        facts: &ConfirmationFacts<'_>,
        statement: &[u8],
        signature: &[u8],
    ) -> bool;
}
