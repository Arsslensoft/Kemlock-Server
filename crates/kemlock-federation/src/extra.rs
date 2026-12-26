//! The storage ports of the pieces that wire federation to a running server: consent to a vault,
//! the member accounts a replica holds, attachments, and the lease a replication job runs under.
//!
//! Every method of [`FedAdminRepo`], [`MemberStore`], [`BlobSync`], [`ErasureOutbox`] and
//! [`VaultErasure`] has a default body that
//! answers "nothing here", so a store that doesn't do a part (the in-memory fake) needs only an
//! empty `impl`. `kemlock-store-sql` implements them all on `SqlStore`.

use crate::home::VaultFederation;
use crate::insight::{MismatchRecord, PeerSecurityRecord, VaultInfo};
use crate::members::{MemberAccount, MemberDevice, SignedOutDevice};
use crate::message::OfferState;
use crate::ports::Peer;
use kemlock_app::ports::StoreError;
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::{
    Attachment, AttachmentId, BlobId, DeviceId, Item, ItemId, Owner, ServerId, UserId,
    VersionVector,
};
use std::collections::HashMap;
use std::future::{Future, ready};

type R<T> = std::result::Result<T, StoreError>;

/// How far past the moment an account was taken out of a space, or replaced its keys, a change
/// made by a server with a slow clock may still be dated and be taken as made before.
pub const WRITE_SKEW_SECS: u64 = 300;

/// What an admin acknowledged when pairing with a server another organisation runs: the peer sees
/// the metadata of the vaults it holds, it can't be forced to delete them, and a peer in another
/// country is a cross-border transfer. Kept as the operator's record of the data sharing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acknowledgement {
    pub metadata: bool,
    pub deletion: bool,
    pub cross_border: bool,
    /// Who acknowledged, as the console names them.
    pub by: String,
    /// Unix seconds.
    pub at: u64,
}

impl Acknowledgement {
    /// Whether all three were acknowledged.
    pub fn complete(&self) -> bool {
        self.metadata && self.deletion && self.cross_border
    }
}

/// An offer of a vault the home made to this server, and where its admin left it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredOffer {
    pub vault: Owner,
    pub home: ServerId,
    pub epoch: u64,
    /// The replicas in the home's order; this server is one of them.
    pub replicas: Vec<ServerId>,
    pub state: OfferState,
    /// Unix seconds the offer was first received.
    pub received_at: u64,
}

/// What a server does with a promotion a replica signed for itself and announces unasked. The
/// setting `federation_promotion` (environment `KEMLOCK_FEDERATION_PROMOTION`) chooses it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PromotionMode {
    /// Keep it, unapplied, for this server's admin to accept or refuse. The default.
    #[default]
    Hold,
    /// Apply it at once, when it checks out. (The home of a vault still holds one that would
    /// take the vault from it.)
    Auto,
}

impl PromotionMode {
    /// `auto` is the one word that turns holding off; anything else holds.
    pub fn parse(text: &str) -> PromotionMode {
        if text.trim().eq_ignore_ascii_case("auto") {
            PromotionMode::Auto
        } else {
            PromotionMode::Hold
        }
    }
}

pub trait FedAdminRepo: Send + Sync {
    /// Whether nobody could sign in to `user`'s account here were this server the home of its
    /// vault: no password record, no device that may sign in by its key, no passkey and no single
    /// sign-on link to a provider this server offers them. The console warns before such a vault
    /// is made home here.
    fn no_way_in(&self, _user: UserId) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// What to do with a promotion another server signed for itself: see [`PromotionMode`].
    fn promotion_mode(&self) -> impl Future<Output = R<PromotionMode>> + Send {
        ready(Ok(PromotionMode::Hold))
    }

    /// Refreshes what a peer's descriptor says: operator, addresses and suites. The identity key
    /// is never changed here. A peer that isn't known is not an error.
    fn update_peer_descriptor(
        &self,
        _peer: ServerId,
        _operator: &str,
        _addresses: &[String],
        _suites: &[String],
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// The addresses of `peer` the admin chose: typed at pairing, listed by its descriptor when the
    /// pairing was confirmed, or approved since. Only these may be `http` or on a private network
    /// (see [`crate::addr`]).
    fn trusted_addresses(&self, _peer: ServerId) -> impl Future<Output = R<Vec<String>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Adds addresses the admin chose to `peer`'s trusted ones.
    fn trust_addresses(
        &self,
        _peer: ServerId,
        _addresses: &[String],
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// Pins a peer whose pairing the admin confirmed, in one step: the row is added, or written
    /// over the one its id has, and what was held of an earlier pairing (past and waiting keys, a
    /// mismatch, how far it was read, its log switches and acknowledgement) goes with it.
    /// `trusted` is the address the admin typed, added to the ones the admin chose.
    fn pin_pairing(
        &self,
        peer: &Peer,
        trusted: Option<&str>,
        acknowledgement: Option<&Acknowledgement>,
    ) -> impl Future<Output = R<()>> + Send;

    /// Records (or replaces) the admin's acknowledgements for a peer.
    fn put_acknowledgement(
        &self,
        _peer: ServerId,
        _ack: &Acknowledgement,
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn acknowledgement(
        &self,
        _peer: ServerId,
    ) -> impl Future<Output = R<Option<Acknowledgement>>> + Send {
        ready(Ok(None))
    }

    /// Adds or replaces an offer received from a home.
    fn put_offer(&self, _offer: &StoredOffer) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn offer(&self, _vault: Owner) -> impl Future<Output = R<Option<StoredOffer>>> + Send {
        ready(Ok(None))
    }

    /// Drops the offer of `vault`, whatever it says: the home took it back.
    fn delete_offer(&self, _vault: Owner) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// Writes the vault as `vault` and its offer as `accepted`, in one, and only while the stored
    /// offer is still `read` and this server doesn't speak for the account whose vault it is.
    fn accept_stored_offer(
        &self,
        read: &StoredOffer,
        accepted: &StoredOffer,
        vault: &VaultFederation,
    ) -> impl Future<Output = R<OfferWrite>> + Send
    where
        Self: crate::ports::VaultRepo,
    {
        async move {
            if self.offer(read.vault).await?.as_ref() != Some(read)
                || self
                    .get_vault(read.vault)
                    .await?
                    .is_some_and(|held| held.supersedes(vault))
            {
                return Ok(OfferWrite::Changed);
            }
            self.put_vault(vault).await?;
            self.put_offer(accepted).await?;
            Ok(OfferWrite::Written)
        }
    }

    fn list_offers(&self) -> impl Future<Output = R<Vec<StoredOffer>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Whether `vault` is one this server is the original home of: its account or space exists
    /// here and wasn't copied from another server.
    fn owns_vault(&self, _vault: Owner) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(true))
    }

    /// Every version held beside the head of an item of any of these owners, by item, then origin
    /// and sequence number.
    fn siblings_of_owners(&self, _owners: &[Owner]) -> impl Future<Output = R<Vec<Item>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// The items of `owner` that have versions held beside their head.
    fn items_with_siblings(&self, _owner: Owner) -> impl Future<Output = R<Vec<ItemId>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Every vault homed on this server: each account that isn't a copy, and each space. For the
    /// console's list of what may be federated.
    fn local_vaults(&self) -> impl Future<Output = R<Vec<VaultInfo>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// What the console shows of one vault: `None` when this store can't say.
    fn vault_info(&self, _vault: Owner) -> impl Future<Output = R<Option<VaultInfo>>> + Send {
        ready(Ok(None))
    }

    /// When the newest item of `vault` written by `origin` was updated, in Unix seconds.
    fn newest_change_from(
        &self,
        _vault: Owner,
        _origin: ServerId,
    ) -> impl Future<Output = R<Option<u64>>> + Send {
        ready(Ok(None))
    }

    /// Keeps (or replaces) what is known of a peer's descriptor.
    fn put_peer_security(
        &self,
        _record: &PeerSecurityRecord,
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn peer_security(
        &self,
        _peer: ServerId,
    ) -> impl Future<Output = R<Option<PeerSecurityRecord>>> + Send {
        ready(Ok(None))
    }

    /// Keeps (or replaces) the record of a peer's key mismatch.
    fn put_mismatch(&self, _record: &MismatchRecord) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn mismatch(&self, _peer: ServerId) -> impl Future<Output = R<Option<MismatchRecord>>> + Send {
        ready(Ok(None))
    }
}

/// How an account copied from a home was applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemberApply {
    /// The account is new here or changed.
    Applied,
    /// Nothing differed.
    Unchanged,
    /// An account of this server (not a copy) has the same id or email, so the copy was refused.
    Refused,
}

/// What [`FedAdminRepo::accept_stored_offer`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferWrite {
    Written,
    /// The offer or the vault is not what was read any more.
    Changed,
    /// This server speaks for the account, which it kept: no offer may take it.
    SpokenForHere,
}

/// What this server knows of an account id: whether it is its own, a copy, or not here at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccountStanding {
    /// No account of this id lives here, as an original or as a copy.
    Unknown,
    /// An account of this server (not a copy from another server).
    Local,
    /// A copy that came from this server.
    Copy(ServerId),
}

/// The member accounts of a federated vault: what the home publishes and a replica keeps. Never
/// an OPAQUE record, so no password secret is shared; the copy signs in with its device keys.
pub trait MemberStore: Send + Sync {
    /// The accounts that are members of `vault`: for a personal vault its account, for a space
    /// its confirmed members.
    fn member_ids(&self, _vault: Owner) -> impl Future<Output = R<Vec<UserId>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// The latest signed manifest of `vault` held here.
    fn latest_manifest(
        &self,
        _vault: Owner,
    ) -> impl Future<Output = R<Option<SignedManifest>>> + Send {
        ready(Ok(None))
    }

    /// Whether `user` may write the manifest of `vault`, by the test a write of one is put to
    /// (`kemlock_app::manifests`): for a space, a confirmed member with edit on a collection
    /// while no key replacement waits.
    ///
    /// The default asks for a member only, for a store that keeps no permissions.
    fn may_sign_manifest(
        &self,
        vault: Owner,
        user: UserId,
    ) -> impl Future<Output = R<bool>> + Send {
        let members = self.member_ids(vault);
        async move { Ok(members.await?.contains(&user)) }
    }

    /// The newest revision held here of each item of `vault`, tombstones included. A manifest
    /// that lists what is not held is not kept.
    ///
    /// The default holds none, so no manifest that lists an item is kept.
    fn item_revisions(
        &self,
        _vault: Owner,
    ) -> impl Future<Output = R<HashMap<ItemId, u64>>> + Send {
        ready(Ok(HashMap::new()))
    }

    /// The published key bundle of the account `user` held here, which a manifest it signed is
    /// checked under.
    fn signer_bundle(&self, _user: UserId) -> impl Future<Output = R<Option<Vec<u8>>>> + Send {
        ready(Ok(None))
    }

    /// Stores a manifest another server held, already checked, when its counter is above the
    /// stored one.
    fn keep_manifest(&self, _manifest: &SignedManifest) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// The accounts that may have written an item of `vault`: its members, and those who were (a
    /// space keeps the row of a member who was taken out). A write is checked by who signed it, so
    /// one made before the account left is still good.
    ///
    /// The default is the members.
    fn writer_ids(&self, vault: Owner) -> impl Future<Output = R<Vec<UserId>>> + Send {
        self.member_ids(vault)
    }

    /// Whether `user` may edit `collection` of the space `vault`, from the member list and grants
    /// this server holds, for a change dated `made_secs` (Unix seconds, the origin's HLC):
    /// `Some(true)` for a confirmed member with edit on it, and for one taken out of the space since
    /// who held edit on it and whose change was made before they were taken out (with
    /// [`WRITE_SKEW_SECS`] of slack for a slow clock); `Some(false)` for a confirmed member without,
    /// for a taken-out member who never could edit it, or whose change is dated after they left,
    /// and `None` when the server doesn't know the collection yet (the space's records may not have
    /// arrived).
    ///
    /// The default says yes, for a store that keeps no spaces.
    fn writer_may_edit(
        &self,
        _vault: Owner,
        _user: UserId,
        _collection: kemlock_domain::spaces::CollectionId,
        _made_secs: u64,
    ) -> impl Future<Output = R<Option<bool>>> + Send {
        ready(Ok(Some(true)))
    }

    /// Whether `collection` is one of the space `vault`: `Some(true)` when it is, `Some(false)` when
    /// it belongs to another space (or `vault` has no collections), and `None` when this server
    /// doesn't know it yet (the space's records may not have arrived). What a change that names a
    /// collection is checked against, signed or not.
    ///
    /// The default says yes, for a store that keeps no spaces.
    fn space_has_collection(
        &self,
        _vault: Owner,
        _collection: kemlock_domain::spaces::CollectionId,
    ) -> impl Future<Output = R<Option<bool>>> + Send {
        ready(Ok(Some(true)))
    }

    /// The public part of an account this server speaks for, with its device registrations: one
    /// that lives here, or a copy whose personal vault this server became the home of. `None` when
    /// there is no such account or another server speaks for it.
    fn member_account(
        &self,
        _user: UserId,
    ) -> impl Future<Output = R<Option<MemberAccount>>> + Send {
        ready(Ok(None))
    }

    /// The account of a copy this server doesn't speak for, with the server it follows: what a
    /// space's new home may publish, where the space has that server's word for the account.
    /// `None` for an account that began here or one this server speaks for.
    fn copied_account(
        &self,
        _user: UserId,
    ) -> impl Future<Output = R<Option<(ServerId, MemberAccount)>>> + Send {
        ready(Ok(None))
    }

    /// The registrations of `user` that were really removed here, of devices not registered
    /// again, the latest first, at most `limit`.
    fn signed_out_devices(
        &self,
        _user: UserId,
        _limit: usize,
    ) -> impl Future<Output = R<Vec<SignedOutDevice>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Takes away, from the copy of `user` held here, the registrations `signer`, the home of a
    /// space, says were signed out, and records that they were. A device held here under a later
    /// registration, or another key than the one named, has signed in again, and stays; an entry
    /// that names no key matches any. It only ever takes away, and
    /// only where the copy follows `signer` or one of `vouched` (the servers the space has a
    /// record of this account by): never from an account that began here, a copy this server
    /// speaks for, or one whose personal vault is federated here. Returns how many devices went.
    fn sign_out_copied_devices(
        &self,
        _signer: ServerId,
        _user: UserId,
        _vouched: &[ServerId],
        _devices: &[SignedOutDevice],
    ) -> impl Future<Output = R<u64>> + Send {
        ready(Ok(0))
    }

    /// For an account kept from `origin` that no admin has allowed yet: signs out each device
    /// held here that another server listed for it (one that never registered at this server) and
    /// that `listed`, what `origin` lists for it now, no longer holds. A registration is still
    /// listed under the same id and time, with the same key where the device here has one. It
    /// only ever takes away. Returns how many devices went.
    fn sign_out_unlisted_devices(
        &self,
        _origin: ServerId,
        _user: UserId,
        _listed: &[MemberDevice],
    ) -> impl Future<Output = R<u64>> + Send {
        ready(Ok(0))
    }

    /// Whether the stored member records were applied again since this version first ran.
    fn member_records_replayed(&self) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Notes that they were.
    fn mark_member_records_replayed(&self) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// [`apply_member_account`](Self::apply_member_account) for an account `home` publishes in
    /// the place of `origin`, which spoke for it before `home` took the space over. It makes a
    /// copy where there is none and updates one that follows `home`, and nothing else; the copy it
    /// makes takes `origin`'s own record later.
    fn apply_inherited_account(
        &self,
        _vault: Owner,
        _home: ServerId,
        _origin: ServerId,
        _account: &MemberAccount,
    ) -> impl Future<Output = R<MemberApply>> + Send {
        ready(Ok(MemberApply::Unchanged))
    }

    /// Stores a copy of an account, published by `home` as the home of `vault`, replacing an
    /// earlier copy. The home of the account's own personal vault may replace a copy that came
    /// in through a space; the home of a space may not (and creates one only while this server
    /// doesn't federate that personal vault at all).
    ///
    /// An account that began here is followed only by the home its own vault was handed to, and
    /// that home can sign nobody in here: it only takes devices away from an admin's account, adds
    /// no password record, and changes neither the role nor the email of any.
    fn apply_member_account(
        &self,
        _vault: Owner,
        _home: ServerId,
        _account: &MemberAccount,
    ) -> impl Future<Output = R<MemberApply>> + Send {
        ready(Ok(MemberApply::Unchanged))
    }

    /// The server that speaks for the account `user`, when it is a copy kept here. `None` for an
    /// account that began here.
    fn account_home(&self, _user: UserId) -> impl Future<Output = R<Option<ServerId>>> + Send {
        ready(Ok(None))
    }

    /// The server the account `user` came from, where this server keeps it as its own because
    /// that server stopped sharing it.
    fn kept_from(&self, _user: UserId) -> impl Future<Output = R<Option<ServerId>>> + Send {
        ready(Ok(None))
    }

    /// Whether `user` came here as a copy from another server, whoever speaks for it now: it
    /// signs in with its device keys.
    fn is_replica_account(&self, _user: UserId) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Whether this server gives `user` a password though it holds no record of one: it took the
    /// account over from another server, or the account began here, another server was its home
    /// and gave it a password, and this server is its home again.
    fn became_home(&self, user: UserId) -> impl Future<Output = R<bool>> + Send {
        async move {
            Ok(self.is_replica_account(user).await?
                && self.account_standing(user).await? == AccountStanding::Local)
        }
    }

    /// For an account that began here and came back: whether `device` may sign in with the key
    /// `jkt`. It must have registered at this server with that key, which a device another home
    /// listed never did, and the account must have no single sign-on link.
    fn may_sign_in_by_key(
        &self,
        _user: UserId,
        _device: DeviceId,
        _jkt: &str,
    ) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// What this server holds under the account id `user`: nothing, an account of its own, or a
    /// copy and the server it came from. A replica asks before it lets a space's home name `user`
    /// as a member, a group seat, a grantee or the owner of key copies: only an id this server has
    /// no account for yet, or a copy that came from that home, may be named.
    ///
    /// The default says nothing is held, for a store that keeps no accounts.
    fn account_standing(&self, _user: UserId) -> impl Future<Output = R<AccountStanding>> + Send {
        ready(Ok(AccountStanding::Unknown))
    }

    /// The public-key bundle `user` had at `key_version` as this server holds it, whether the
    /// account lives here or is the copy a replica keeps of a member, past bundles included: what a
    /// writer's signature is checked against (docs/crypto.md, "Signed item writes"). `None` when
    /// this server holds no such bundle.
    fn writer_bundle(
        &self,
        _user: UserId,
        _key_version: u32,
    ) -> impl Future<Output = R<Option<Vec<u8>>>> + Send {
        ready(Ok(None))
    }

    /// When `user` replaced its bundle at `key_version`, Unix seconds, as this server knows it:
    /// `None` for the current version and for one whose end it doesn't know. What an account's
    /// replaced keys sign after that is not the account's.
    fn writer_bundle_retired_at(
        &self,
        _user: UserId,
        _key_version: u32,
    ) -> impl Future<Output = R<Option<i64>>> + Send {
        ready(Ok(None))
    }
}

/// Attachments as federation moves them: the rows here, the bytes in blob storage.
pub trait BlobSync: Send + Sync {
    /// The ready attachments of `owner` with an id after `after`, in id order, at most `limit`.
    fn attachments_after(
        &self,
        _owner: Owner,
        _after: AttachmentId,
        _limit: u32,
    ) -> impl Future<Output = R<Vec<Attachment>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Where the list of `vault`'s attachments stopped last time with `peer`: the id the next page
    /// asks after (all zeros to start). A vault with more attachments than one visit lists is listed
    /// over several, and the list starts again from the beginning when it was reached the end of.
    fn blob_cursor(
        &self,
        _peer: ServerId,
        _vault: Owner,
    ) -> impl Future<Output = R<[u8; 16]>> + Send {
        ready(Ok([0; 16]))
    }

    /// Keeps where the list stopped. Idempotent.
    fn set_blob_cursor(
        &self,
        _peer: ServerId,
        _vault: Owner,
        _after: [u8; 16],
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// The attachment stored as `blob`, if any.
    fn attachment_of_blob(
        &self,
        _blob: BlobId,
    ) -> impl Future<Output = R<Option<Attachment>>> + Send {
        ready(Ok(None))
    }

    /// The attachment with this id, if any.
    fn attachment(&self, _id: AttachmentId) -> impl Future<Output = R<Option<Attachment>>> + Send {
        ready(Ok(None))
    }

    /// Stores a row for an attachment a peer holds, as ready. False when its id is taken.
    fn add_replicated_attachment(
        &self,
        _attachment: &Attachment,
    ) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }
}

/// An erasure of a vault that this server, its home, still has to tell a replica about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingErasure {
    pub peer: ServerId,
    pub vault: Owner,
    /// Unix seconds the home erased the vault.
    pub queued_at: u64,
}

/// The erasures a home owes its replicas. When a home erases a vault (an account's, or a space's
/// that went with its last owner) its store queues one for each replica of the vault, in the same
/// transaction, because the vault's federation settings are deleted with it. The replication job
/// sends each in the peer's next session ([`Request::Erase`](crate::message::Request::Erase)) and
/// completes it when the peer acknowledges; one the peer can't take now stays queued.
pub trait ErasureOutbox: Send + Sync {
    /// What `peer` hasn't been told, oldest first.
    fn pending_erasures(
        &self,
        _peer: ServerId,
    ) -> impl Future<Output = R<Vec<PendingErasure>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// The peer acknowledged: the erasure is done for it. A repeat is not an error.
    fn complete_erasure(
        &self,
        _peer: ServerId,
        _vault: Owner,
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// Drops a queued erasure that has nothing left to say, without recording that a peer was
    /// told.
    fn drop_erasure(&self, _peer: ServerId, _vault: Owner) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }
}

/// What a replica deleted of a vault its home erased.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultErased {
    /// Item rows, tombstones included.
    pub items: u64,
    /// The attachment files whose rows went: the replica deletes them from its file storage.
    pub blobs: Vec<BlobId>,
    /// Copied accounts removed (the account of a personal vault, which lived here only as a copy).
    pub accounts: u64,
}

/// Deleting a replica's copy of a vault.
pub trait VaultErasure: Send + Sync {
    /// Deletes everything this server holds of `vault`: its items and every version of them, the
    /// change log, attachment rows, home records, cursors, the offer and the federation settings,
    /// and, for a personal vault, the copied account with its devices. Never an account that lives
    /// here (a copy is marked as one). One transaction.
    fn erase_vault(&self, _vault: Owner) -> impl Future<Output = R<VaultErased>> + Send {
        ready(Ok(VaultErased::default()))
    }

    /// `home` says it erased `vault`, which this server holds nothing of. An account erased here
    /// that could still return (an admin erased the copy) stays erased from now on, when that
    /// copy followed `home`. A store that keeps no such mark does nothing.
    fn keep_erased(&self, _vault: Owner, _home: ServerId) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// `home` stopped copying `vault` here: deletes the copy as an unpairing does. Unlike
    /// [`erase_vault`](Self::erase_vault) it deletes a space whole, takes along the account
    /// copies of `home` that were here only for this vault, and remembers no account as erased,
    /// so the vault can be copied here again. Nothing is deleted for the personal vault of an
    /// account that lives here, while a version is held that `has` (what `home` is known to hold)
    /// doesn't cover, or while a Send made here would go with it. One transaction, under the lock
    /// that item writes take, and only while `home` still is the vault's home at `epoch`.
    fn withdraw_vault(
        &self,
        _vault: Owner,
        _home: ServerId,
        _epoch: u64,
        _has: &VersionVector,
    ) -> impl Future<Output = R<Withdrawal>> + Send {
        ready(Ok(Withdrawal::Erased(VaultErased::default())))
    }
}

/// What a replica did when the home stopped copying a vault to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Withdrawal {
    /// The copy is deleted.
    Erased(VaultErased),
    /// Kept: the vault's account lives here.
    OwnAccount,
    /// Kept: it holds versions the home has not taken.
    Untaken,
    /// Kept: it holds Sends made here.
    Sends,
    /// Kept: the vault has another home or epoch by now, or is no longer federated here.
    Moved,
}

/// Named leases, so a job runs on one replica of the server at a time. A holder that lives
/// releases its lease; expiry is the safety net for one that crashed.
pub trait Leases: Send + Sync {
    /// Tries once to take `name` for `ttl_secs`. False when someone else holds it.
    fn acquire_lease(
        &self,
        name: &str,
        holder: &str,
        ttl_secs: u64,
    ) -> impl Future<Output = R<bool>> + Send;

    fn drop_lease(&self, name: &str, holder: &str) -> impl Future<Output = R<()>> + Send;
}
