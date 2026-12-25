//! What the Klavidor API needs to know about federation, and nothing more.
//!
//! `/kem/v1/config` lists a vault's servers (the home first, then its replicas), `/kem/v1/sync`
//! lists the siblings of an item (versions that two servers accepted apart), and a replica signs a
//! device in with the device key registered at the home. All three are answered from the
//! federation state, which lives in `kemlock-federation`; this trait is the seam, so the API
//! crates depend on the use-case crate only.
//!
//! The methods return boxed futures, so the server can hand the API one `Arc<dyn FederationView>`
//! (through a request extension) without making every API type generic over a federation store.
//! A server with no federation wired answers no extension, and the routes behave as they did.

use crate::notices::SignInHint;
use crate::ports::StoreError;
use kemlock_domain::sends::SendId;
use kemlock_domain::{DeviceId, Item, ItemId, Owner, Revision, ServerId, UserId};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// A boxed, sendable future, the return type of [`FederationView`]'s methods.
pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A server's place in a vault's set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerRole {
    Home,
    Replica,
}

impl ServerRole {
    pub fn as_str(self) -> &'static str {
        match self {
            ServerRole::Home => "home",
            ServerRole::Replica => "replica",
        }
    }
}

/// One server a vault is held on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerEntry {
    pub server: ServerId,
    /// The base URL devices use, such as `https://vps.example.net`.
    pub address: String,
    /// The server's federation identity key (`sig1` public key), as the peers pinned it. A device
    /// keeps it as first seen and checks a promotion record against it.
    pub identity_key: Vec<u8>,
    pub role: ServerRole,
}

/// A vault's servers in failover order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultServers {
    pub vault: Owner,
    /// The home epoch, from 1.
    pub epoch: u64,
    /// The home first, then each replica in order.
    pub servers: Vec<ServerEntry>,
    /// The signed promotion record that made this epoch, as `docs/federation.md` defines it.
    /// `None` at epoch 1.
    pub promotion: Option<Vec<u8>>,
}

/// An item with versions held beside its head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiblingSet {
    pub item: ItemId,
    /// The siblings only; the head is what sync lists as the item.
    pub siblings: Vec<Item>,
}

impl SiblingSet {
    /// The sets of `versions`, which come with each item's together.
    pub fn group(versions: Vec<Item>) -> Vec<SiblingSet> {
        let mut sets: Vec<SiblingSet> = Vec::new();
        for version in versions {
            match sets.last_mut() {
                Some(set) if set.item == version.id => set.siblings.push(version),
                _ => sets.push(SiblingSet {
                    item: version.id,
                    siblings: vec![version],
                }),
            }
        }
        sets
    }
}

/// One version of an item as a client names it: its revision and the SHA-256 of its ciphertext,
/// 32 zeros for a tombstone, as a signed manifest does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MergedVersion {
    pub revision: Revision,
    pub hash: [u8; 32],
}

/// Who resolves an item's siblings, and which of them go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    /// The account that asks, whose right to write the item the store checks again as it drops.
    pub actor: UserId,
    /// The versions the device merged. `None` for a request that names none.
    pub merged: Option<Vec<MergedVersion>>,
}

impl Resolution {
    /// Whether `sibling` of an item whose head is at `head` goes: it is one the device named, or,
    /// with none named, it is at a revision below the head's. A version the device may not have
    /// seen is never dropped by name.
    pub fn drops(&self, sibling: &Item, head: Revision) -> bool {
        let Some(merged) = &self.merged else {
            return sibling.revision < head;
        };
        let hash = match (&sibling.deleted_at, &sibling.ciphertext) {
            (None, Some(ciphertext)) => kemlock_crypto::hash::sha256(ciphertext),
            _ => [0; 32],
        };
        merged
            .iter()
            .any(|named| named.revision == sibling.revision && named.hash == hash)
    }
}

/// A promotion before the one a vault holds now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EarlierRecord {
    /// The signed promotion record.
    pub record: Vec<u8>,
    /// The server it made the home.
    pub new_home: ServerId,
    /// That server's identity key, when this server still holds one that verifies the record.
    pub identity_key: Option<Vec<u8>>,
}

/// Whether a peer server answers, as this server's probes of it say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerStatus {
    /// Not probed yet.
    Unknown,
    Online,
    /// It answers, slowly, or it missed a probe or two.
    Degraded,
    /// Several probes in a row failed.
    Offline,
    /// It answered with an identity key other than the pinned one.
    KeyMismatch,
}

impl PeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PeerStatus::Unknown => "unknown",
            PeerStatus::Online => "online",
            PeerStatus::Degraded => "degraded",
            PeerStatus::Offline => "offline",
            PeerStatus::KeyMismatch => "key-mismatch",
        }
    }
}

/// What this server knows of a peer's health.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerHealthView {
    pub status: PeerStatus,
    /// Unix seconds of the last time the peer answered.
    pub last_seen: Option<u64>,
    /// How long its last answer took, in milliseconds.
    pub latency_ms: Option<u64>,
    /// Why the last probe failed, while it is failing.
    pub last_error: Option<String>,
    /// Unix seconds since when it has been failing.
    pub offline_since: Option<u64>,
}

impl PeerHealthView {
    /// A server nothing is known of.
    pub fn unknown() -> PeerHealthView {
        PeerHealthView {
            status: PeerStatus::Unknown,
            last_seen: None,
            latency_ms: None,
            last_error: None,
            offline_since: None,
        }
    }
}

/// The changes of a vault that one peer has not been given yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitingChanges {
    /// The server they wait for.
    pub peer: ServerId,
    /// How many, counted to a limit.
    pub changes: u64,
    /// The count stopped at the limit.
    pub at_least: bool,
    /// When the oldest was written, Unix seconds.
    pub oldest_at: Option<u64>,
}

/// What taking back a cancel did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// The withheld changes are offered to the peer again.
    Resumed,
    /// Nothing was withheld from that peer.
    NothingHeld,
    /// This server doesn't federate the vault with that peer.
    Unknown,
}

/// What cancelling the changes waiting for a peer did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The queued push to the peer was dropped: this many changes will not be sent to it.
    Cancelled { dropped: u64 },
    /// Nothing was waiting for that server.
    NothingWaiting,
    /// The peer is not offline, so its changes are on their way: nothing is dropped.
    NotOffline,
    /// This server doesn't federate the vault with that peer.
    Unknown,
}

/// Read access to federation state for the Klavidor API, and the one write a device may make: saying
/// it merged an item's siblings.
pub trait FederationView: Send + Sync {
    /// The servers `vault` is held on, or `None` when it isn't federated (or this server doesn't
    /// hold it).
    fn vault_servers(&self, vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>>;

    /// The items of `owner` that have siblings, with the siblings.
    fn siblings(&self, owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>>;

    /// The sibling sets of all these owners. The default asks for each owner in turn.
    fn siblings_of<'a>(
        &'a self,
        owners: &'a [Owner],
    ) -> BoxFut<'a, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async move {
            let mut sets = Vec::new();
            for owner in owners {
                sets.extend(self.siblings(*owner).await?);
            }
            Ok(sets)
        })
    }

    /// Marks the siblings `resolution` drops as replaced by the item's head, deleting them.
    /// Returns how many went. A device calls it after it wrote the version that merged them. The
    /// store refuses (`StoreError::Space`) an actor who may no longer write a space's item.
    fn resolve_siblings(
        &self,
        owner: Owner,
        item: ItemId,
        resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>>;

    /// Whether `user`'s account on this server was copied from its home (a federated vault's
    /// member), so that it has no OPAQUE record here and signs in with its device key.
    fn is_replica_account(&self, user: UserId) -> BoxFut<'_, Result<bool, StoreError>>;

    /// Whether this server became the home of `user`'s account and holds no password record of
    /// it: it came here as a copy, or began here and was away under another home, and this
    /// server speaks for it now. Such an account signs in with its device key and may be given
    /// a password.
    fn became_home(&self, _user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }

    /// For an account that began here and came back ([`FederationView::became_home`]): whether
    /// `device` may sign in with the key `jkt`. It registered here with that key, so no other
    /// server put it on the account, and the account has no single sign-on a device key would go
    /// past.
    fn may_sign_in_by_key<'a>(
        &'a self,
        _user: UserId,
        _device: DeviceId,
        _jkt: &'a str,
    ) -> BoxFut<'a, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }

    /// How a server answers this server's probes. Nothing is known of a server that isn't a paired
    /// peer, nor before the first probe.
    fn peer_health(&self, _server: ServerId) -> BoxFut<'_, Result<PeerHealthView, StoreError>> {
        Box::pin(async { Ok(PeerHealthView::unknown()) })
    }

    /// The changes of `vault` waiting for each other server that holds it, those with something
    /// waiting only.
    fn waiting_changes(
        &self,
        _vault: Owner,
    ) -> BoxFut<'_, Result<Vec<WaitingChanges>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// What a mail to the account `user` says about signing in here. It doesn't know whether the
    /// account has a password here: the caller does.
    fn sign_in_hint(&self, _user: UserId) -> BoxFut<'_, Result<SignInHint, StoreError>> {
        Box::pin(async { Ok(SignInHint::ThisServer) })
    }

    /// The replicas of `vault` that hold no copy: their admins have not accepted it, or declined
    /// it. Known at the vault's home only.
    fn not_accepted(&self, _vault: Owner) -> BoxFut<'_, Result<Vec<ServerId>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// The servers `vault`'s changes are being withheld from (a cancel not yet taken back).
    fn withheld_from(&self, _vault: Owner) -> BoxFut<'_, Result<Vec<ServerId>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    /// Takes back a cancel: the changes withheld from `peer` in `vault` are offered to it again.
    /// Allowed at any time, whether or not the peer is back.
    fn resume_waiting(
        &self,
        _vault: Owner,
        _peer: ServerId,
        _by: UserId,
    ) -> BoxFut<'_, Result<ResumeOutcome, StoreError>> {
        Box::pin(async { Ok(ResumeOutcome::Unknown) })
    }

    /// Where an account's Sends are kept, when it isn't here: the address of the home of the
    /// account's vault (its server id when no address is known), if this server holds the vault as
    /// a replica. `None` when the vault isn't federated here or this server is its home. A Send is
    /// made at the home only, since the other servers refuse one made elsewhere, and a Send with a
    /// view limit is opened there only, since two servers counting apart would each allow the
    /// whole limit.
    fn send_home(&self, _owner: UserId) -> BoxFut<'_, Result<Option<String>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    /// Whether the Send is a copy taken from another server, not one made here. A replica can't
    /// change a copy: the change would never reach the home.
    fn is_send_copy(&self, _send: SendId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async { Ok(false) })
    }

    /// Drops the changes of `vault` that wait for `peer`, which must be offline, on behalf of
    /// `by`. Nothing held here is deleted: the changes stay in this server's copy and are only
    /// not sent to that peer. See `docs/federation.md`, "Waiting changes".
    fn cancel_waiting(
        &self,
        _vault: Owner,
        _peer: ServerId,
        _by: UserId,
    ) -> BoxFut<'_, Result<CancelOutcome, StoreError>> {
        Box::pin(async { Ok(CancelOutcome::Unknown) })
    }

    /// The identity key that verifies `record`, the vault's current promotion, when this server
    /// holds one: the new home's, or one that home has rotated away from since it signed.
    fn promotion_key<'a>(
        &'a self,
        _vault: Owner,
        _record: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(async { Ok(None) })
    }

    /// The signed promotion records of `vault` before the one it holds now, oldest first, as far
    /// as this server kept them: what a space's chain that missed one names in its `fence`
    /// (docs/crypto.md, "`fence`").
    fn earlier_promotions(
        &self,
        _vault: Owner,
    ) -> BoxFut<'_, Result<Vec<EarlierRecord>, StoreError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

/// The view as the API holds it, in a request extension.
pub type SharedView = Arc<dyn FederationView>;
