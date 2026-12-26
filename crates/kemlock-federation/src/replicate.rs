//! Replication: what a server does when a peer asks (`serve`), and what it does to catch up with
//! a peer (`pull`, `reconcile`, `pull_home_records`, `nudge`, `announce`).
//!
//! It is written over the storage ports and a [`Channel`], so it runs the same over a real
//! session or an in-process one in the tests.
//!
//! - Items replicate from any server holding the vault: a peer pulls the versions its cursor
//!   doesn't cover, every record verified against its origin's signature before it is applied.
//! - Home-only records (members, roles, keys, policies) are fenced by the vault's epoch.
//! - A peer may only read or write a vault if it is in the vault's set (its home and replicas).

use crate::blobs::{BlobFiles, Partial};
use crate::change::{self, ChangeRecord};
use crate::conflict::Rank;
use crate::descriptor::SignedDescriptor;
use crate::error::{FedError, Result};
use crate::eventsync::EventSync;
use crate::extra::{
    BlobSync, ErasureOutbox, FedAdminRepo, MemberStore, PromotionMode, VaultErasure,
};
use crate::forget::Forgetting;
use crate::frame::Padding;
use crate::hashtree::{self, Tree};
use crate::home::{self, HomeRecord, Policy, PromotionRecord, VaultFederation, Verdict};
use crate::identity::LocalIdentity;
use crate::keyrecs::KeyStore;
use crate::message::{MAX_LEAVES, MAX_PAGE, MAX_PAGES_PER_VISIT, Request, Response, code};
use crate::notes::{Ended, Kept, Notes};
use crate::outbox::Withholding;
use crate::ports::{
    ApplyOutcome, Exported, HomeStatus, Peer, PeerRepo, PeerState, ReplicaStore, StoredHomeRecord,
    VaultRepo,
};
use crate::publish;
use crate::quota::{Admission, Meter, Quota, WorkLimits, WorkMeter};
use crate::relay::OriginKeys;
use crate::sendsync::SendSync;
use crate::signed::Signed;
use crate::spaces::SpaceMirror;
use crate::tagsync::TagSync;
use crate::writes;
use kemlock_app::ports::StoreError;
use kemlock_crypto::sig::SigPublicKey;
#[cfg(test)]
use kemlock_crypto::sig1;
use kemlock_domain::{BlobId, ItemId, Owner, ServerId, VersionVector};
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Instant;

/// Everything federation needs from storage.
pub trait FedStore:
    ReplicaStore
    + VaultRepo
    + PeerRepo
    + FedAdminRepo
    + MemberStore
    + BlobSync
    + ErasureOutbox
    + VaultErasure
    + SpaceMirror
    + EventSync
    + Forgetting
    + KeyStore
    + OriginKeys
    + TagSync
    + SendSync
    + Withholding
{
}
impl<
    T: ReplicaStore
        + VaultRepo
        + PeerRepo
        + FedAdminRepo
        + MemberStore
        + BlobSync
        + ErasureOutbox
        + VaultErasure
        + SpaceMirror
        + EventSync
        + Forgetting
        + KeyStore
        + OriginKeys
        + TagSync
        + SendSync
        + Withholding,
> FedStore for T
{
}

/// A pull page stops growing past this many bytes, so a frame stays far below its cap.
const PAGE_BYTES: usize = 1_500_000;
/// How many home records are read at once while a page of them is filled.
const HOME_CHUNK: u32 = 64;
/// How many items one fetch asks for.
const FETCH_CHUNK: usize = 256;
/// The refusal of a request for leaves that don't fit one answer, which the asker reads.
const TOO_MANY_LEAVES: &str = "too many leaves: ask for fewer buckets";
/// The most quarantined home records one vault keeps; a stale-epoch record past it is dropped.
const MAX_QUARANTINED: usize = 256;
/// The most of them one signer may hold when who was the home of the record's epoch isn't known
/// (a missed promotion): any member of the set could sign such records, so one can't fill the
/// quarantine and push out the others'.
const MAX_QUARANTINED_PER_SIGNER: usize = 32;
/// The most applied home records one vault keeps. A vault holds one record of each (kind, entity),
/// the newest, so this is a bound on its members, collections and groups, far above real use. A
/// record past it is not dropped: the visit fails, and the admin sees the failure.
const MAX_HOME_RECORDS_PER_VAULT: u64 = 200_000;
/// The most applied home records of one vault that one signer may have made: the bound above, as a
/// share of it, so a server that was once the home can't take the room of the current one.
const MAX_HOME_RECORDS_PER_SIGNER: u64 = 100_000;

/// Sends a request to a peer and returns its response.
pub trait Channel: Send {
    fn call(&mut self, request: &Request) -> impl Future<Output = Result<Response>> + Send;
}

/// How many records of each outcome a pull or fetch applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Records that became the head of their item.
    pub applied: usize,
    /// Records kept beside a head: conflicts.
    pub siblings: usize,
    /// Records already held or replaced.
    pub duplicates: usize,
    /// Records left out: an item id another owner holds, a change from the future, a record whose
    /// origin signature no key of the origin's verifies, a writer signature that is missing or
    /// doesn't verify, an origin over its quota, and a rollback.
    pub refused: usize,
    /// Of the refused, the ones a later comparison may apply: a change from the future or past an
    /// origin's quota, an origin whose key hasn't arrived, a writer whose keys or space membership
    /// haven't arrived. The rest (a bad
    /// signature, an unsigned change for a signed-only owner, a rollback) will be refused again, so
    /// a pull that left only those has nothing to compare.
    pub retry: usize,
    /// Of the refused, the ones no key this server holds verifies: the admin is told of them.
    pub unverified: usize,
}

impl Counts {
    pub fn add(&mut self, other: &Counts) {
        self.applied += other.applied;
        self.siblings += other.siblings;
        self.duplicates += other.duplicates;
        self.refused += other.refused;
        self.retry += other.retry;
        self.unverified += other.unverified;
    }
}

/// The outcome of [`Replica::pull`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullReport {
    pub counts: Counts,
    pub pages: usize,
}

/// The outcome of [`Replica::reconcile`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileReport {
    /// The roots matched: nothing to do.
    pub in_step: bool,
    /// What fetching the differing items applied.
    pub fetched: Counts,
    /// Items we hold that the peer lacks or holds differently: nudge it to pull.
    pub to_push: Vec<ItemId>,
}

/// The outcome of [`Replica::pull_home_records`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HomeSync {
    pub applied: usize,
    pub quarantined: usize,
    /// Records left out: an index that doesn't belong to its epoch, a stale-epoch record from a
    /// server that wasn't the home of that epoch, one that collides with another server's record
    /// at the same index, and ones past the quarantine cap.
    pub refused: usize,
    /// A record came from a newer epoch than ours: a promotion was missed.
    pub behind: bool,
}

/// The answer to a request, and a vault to pull if the request showed the peer has more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Served {
    pub response: Response,
    pub pull: Option<Owner>,
}

/// This server's federation engine over a store.
pub struct Replica<S> {
    pub(crate) store: S,
    identity: RwLock<Arc<LocalIdentity>>,
    /// Held while the identity is changed: each change reads what the last one kept.
    identity_changes: tokio::sync::Mutex<()>,
    pub(crate) padding: Padding,
    pub(crate) files: Option<Arc<dyn BlobFiles>>,
    quota: Quota,
    meter: Meter,
    pub(crate) work: WorkMeter,
    pub(crate) work_limits: WorkLimits,
    /// The most applied home records of a vault one signer may have made
    /// ([`MAX_HOME_RECORDS_PER_SIGNER`]).
    home_record_cap: u64,
    notes: Mutex<Notes>,
    /// Files half fetched from a peer, to go on with.
    partials: Mutex<HashMap<(ServerId, Owner, BlobId), Partial>>,
    /// The largest file this server takes from anyone, where it has a limit for uploads.
    largest_file: Option<LargestFile>,
    /// Told of a vault some of whose changes just arrived from a peer.
    on_arrival: Option<OnArrival>,
    /// The bytes of files taken back from each peer in the hour that started at the instant.
    taken_back: Mutex<HashMap<ServerId, (Instant, u64)>>,
    /// The most bytes taken back from one peer in an hour ([`TAKE_BACK_PER_HOUR`]).
    take_back_budget: u64,
}

impl<S> std::fmt::Debug for Replica<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Replica").finish_non_exhaustive()
    }
}

/// The most bytes of files taken back from one peer in an hour: a server that was taken off a
/// vault and goes on offering files can't fill the disk.
const TAKE_BACK_PER_HOUR: u64 = 2 << 30;
const TAKE_BACK_WINDOW: std::time::Duration = std::time::Duration::from_secs(60 * 60);

type LargestFile = Box<dyn Fn() -> u64 + Send + Sync>;
type OnArrival = Box<dyn Fn(Owner) + Send + Sync>;

fn error_response(e: &FedError) -> Response {
    match e {
        FedError::UnknownVault => Response::error(code::UNKNOWN_VAULT, "unknown vault"),
        FedError::Refused(why) => Response::error(code::REFUSED, why),
        FedError::UnknownPeer => Response::error(code::REFUSED, "unknown peer"),
        FedError::Malformed(why) | FedError::Invalid(why) => {
            Response::error(code::BAD_REQUEST, why)
        }
        other => {
            tracing::warn!(error = %other, "a federation request failed");
            Response::error(code::INTERNAL, "internal error")
        }
    }
}

/// What reading these versions cost.
/// The differing buckets in batches to ask leaves for, sized by what this server holds in them: a
/// peer that holds more says so, and the batch is halved.
fn bucket_batches(local: &[hashtree::Leaf], differing: &[u8]) -> VecDeque<Vec<u8>> {
    let mut held = [0usize; hashtree::BUCKETS];
    for leaf in local {
        held[usize::from(hashtree::bucket_of(leaf.item))] += 1;
    }
    let mut batches = VecDeque::new();
    let mut batch = Vec::new();
    let mut leaves = 0;
    for &bucket in differing {
        let more = held[usize::from(bucket)];
        if !batch.is_empty() && leaves + more > MAX_LEAVES {
            batches.push_back(std::mem::take(&mut batch));
            leaves = 0;
        }
        batch.push(bucket);
        leaves += more;
    }
    batches.push_back(batch);
    batches
}

fn ciphertext_bytes(entries: &[Exported]) -> u64 {
    entries
        .iter()
        .map(|e| e.item.ciphertext.as_ref().map_or(0, |c| c.len() as u64))
        .sum()
}

/// What a server answers about a vault whose set does not list the asker.
pub(crate) const NOT_IN_SET: &str = "the peer is not in the vault's set";

fn expect_changes(response: Response, vault: Owner) -> Result<(Vec<Vec<u8>>, VersionVector, bool)> {
    match response {
        Response::Changes {
            vault: v,
            records,
            next,
            more,
        } if v == vault => Ok((records, next, more)),
        Response::Error { detail, .. } => Err(FedError::Remote(detail)),
        _ => Err(FedError::Malformed("an unexpected response")),
    }
}

impl<S: FedStore> Replica<S> {
    pub fn new(store: S, identity: Arc<LocalIdentity>) -> Replica<S> {
        Replica {
            store,
            identity: RwLock::new(identity),
            identity_changes: tokio::sync::Mutex::new(()),
            padding: Padding::Step4096,
            files: None,
            quota: Quota::default(),
            meter: Meter::default(),
            work: WorkMeter::default(),
            work_limits: WorkLimits::default(),
            home_record_cap: MAX_HOME_RECORDS_PER_SIGNER,
            notes: Mutex::default(),
            partials: Mutex::default(),
            largest_file: None,
            on_arrival: None,
            taken_back: Mutex::default(),
            take_back_budget: TAKE_BACK_PER_HOUR,
        }
    }

    pub(crate) fn partials(&self) -> MutexGuard<'_, HashMap<(ServerId, Owner, BlobId), Partial>> {
        self.partials.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn notes(&self) -> MutexGuard<'_, Notes> {
        self.notes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why `peer` still holds `vault` though this server stopped copying it there, as its last
    /// answer said. `None` when it has not answered since this server started.
    pub fn kept_by(&self, peer: ServerId, vault: Owner) -> Option<Kept> {
        self.notes().kept.get(&(peer, vault)).copied()
    }

    /// The pairings that ended since this server started.
    pub fn ended_pairings(&self) -> Vec<(ServerId, Ended)> {
        self.notes()
            .ended
            .iter()
            .map(|(peer, ended)| (*peer, ended.clone()))
            .collect()
    }

    /// Notes that the pairing with `peer` is ending, before the peer's row goes.
    pub(crate) async fn note_ended(&self, peer: ServerId, by_peer: bool, at: u64) -> Result<()> {
        let address = self
            .store
            .get_peer(peer)
            .await?
            .and_then(|p| p.addresses.into_iter().next())
            .unwrap_or_default();
        self.notes().end(
            peer,
            Ended {
                address,
                by_peer,
                at,
            },
        );
        Ok(())
    }

    /// The servers that stopped copying `vault` to this one, which kept it.
    pub fn stopped_copying(&self, vault: Owner) -> Vec<(ServerId, Kept)> {
        self.notes()
            .stopped
            .iter()
            .filter(|((_, held), _)| *held == vault)
            .map(|((peer, _), kept)| (*peer, *kept))
            .collect()
    }

    /// Whether `home` last answered that it doesn't share `vault` with this server, which holds
    /// it all the same. Nothing is waiting for anyone then. In memory: a visit says it again.
    pub fn home_stopped_sharing(&self, home: ServerId, vault: Owner) -> bool {
        self.notes().unshared.contains(&(home, vault))
    }

    /// Gives the engine this server's file storage, so it serves and fetches attachments.
    pub fn with_blob_files(mut self, files: Arc<dyn BlobFiles>) -> Replica<S> {
        self.files = Some(files);
        self
    }

    /// The largest file this server accepts as it stands now, so no larger one is taken back
    /// from a peer.
    pub fn with_largest_file(
        mut self,
        largest: impl Fn() -> u64 + Send + Sync + 'static,
    ) -> Replica<S> {
        self.largest_file = Some(Box::new(largest));
        self
    }

    /// Has `told` called with a vault each time changes to it arrive from a peer, so the devices
    /// connected here sync at once and don't wait for their next look. It must not wait.
    pub fn with_on_arrival(mut self, told: impl Fn(Owner) + Send + Sync + 'static) -> Replica<S> {
        self.on_arrival = Some(Box::new(told));
        self
    }

    /// Says that something of `vault` arrived from a peer.
    fn arrived(&self, vault: Owner) {
        if let Some(told) = &self.on_arrival {
            told(vault);
        }
    }

    #[cfg(test)]
    pub(crate) fn with_take_back_budget(mut self, bytes: u64) -> Replica<S> {
        self.take_back_budget = bytes;
        self
    }

    pub(crate) fn largest_file(&self) -> u64 {
        self.largest_file
            .as_ref()
            .map_or(u64::MAX, |largest| largest())
    }

    /// Counts `bytes` of files about to be taken back from `peer` against this hour's share, or
    /// says there is not that much left. Asked and counted in one step, so two takes that run at
    /// once can't both fit into the same room.
    pub(crate) fn reserve_taken(&self, peer: ServerId, bytes: u64) -> bool {
        let mut held = self
            .taken_back
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = held.entry(peer).or_insert((Instant::now(), 0));
        if entry.0.elapsed() >= TAKE_BACK_WINDOW {
            *entry = (Instant::now(), 0);
        }
        let used = entry.1.saturating_add(bytes);
        if used > self.take_back_budget {
            return false;
        }
        entry.1 = used;
        true
    }

    /// Gives back what was reserved and did not come from `peer`.
    pub(crate) fn refund_taken(&self, peer: ServerId, bytes: u64) {
        let mut held = self
            .taken_back
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = held.get_mut(&peer) {
            entry.1 = entry.1.saturating_sub(bytes);
        }
    }

    /// Sets what one origin may write to this server (docs/federation.md, "Per-origin quotas").
    pub fn with_quota(mut self, quota: Quota) -> Replica<S> {
        self.quota = quota;
        self
    }

    /// Sets what one peer may make this server read or scan (docs/federation.md, "Amplification").
    pub fn with_work_limits(mut self, limits: WorkLimits) -> Replica<S> {
        self.work_limits = limits;
        self
    }

    /// Lowers the home records one vault keeps, to test the bound.
    #[cfg(test)]
    fn with_home_record_cap(mut self, cap: u64) -> Replica<S> {
        self.home_record_cap = cap;
        self
    }

    /// Turns frame padding off or on (on by default).
    pub fn with_padding(mut self, padding: Padding) -> Replica<S> {
        self.padding = padding;
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// This server's identity as it is now: a refresh replaces it (see
    /// [`replace_identity`](Self::replace_identity)), so callers hold the `Arc` only for as long as
    /// they use it.
    pub fn identity(&self) -> Arc<LocalIdentity> {
        self.identity
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The turn to change the identity, waited for.
    pub(crate) async fn identity_turn(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.identity_changes.lock().await
    }

    /// The turn to change the identity, if nothing else is changing it.
    pub fn try_identity_turn(&self) -> Result<tokio::sync::MutexGuard<'_, ()>> {
        self.identity_changes
            .try_lock()
            .map_err(|_| FedError::Refused("another change of this server's keys is under way"))
    }

    /// Swaps in a refreshed identity: a descriptor signed afresh, or a new KEM key. The server id
    /// and the identity key must not change (a new key means pairing again).
    pub fn replace_identity(&self, identity: Arc<LocalIdentity>) -> Result<()> {
        let mut current = self
            .identity
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if current.server != identity.server || current.public != identity.public {
            return Err(FedError::Invalid(
                "a refresh must keep the server id and the identity key",
            ));
        }
        *current = identity;
        Ok(())
    }

    /// Installs an identity with a new signing key, after a rotation or a revocation made its
    /// record. [`replace_identity`](Self::replace_identity) refuses such a change.
    pub(crate) fn set_identity(&self, identity: Arc<LocalIdentity>) {
        *self
            .identity
            .write()
            .unwrap_or_else(PoisonError::into_inner) = identity;
    }

    pub fn server_id(&self) -> ServerId {
        self.identity().server
    }

    /// Whether every paired server of `vault`'s set, this one aside, says in its descriptor that it
    /// understands `capability`. A vault nobody else holds has no one to disagree.
    pub async fn vault_advertises(&self, vault: Owner, capability: &str) -> Result<bool> {
        let Some(settings) = self.store.get_vault(vault).await? else {
            return Ok(true);
        };
        let me = self.server_id();
        Ok(self.store.list_peers().await?.iter().all(|peer| {
            peer.id == me
                || peer.state != PeerState::Paired
                || !settings.holds(peer.id)
                || peer.advertises(capability)
        }))
    }

    /// The identity keys of the peers we are paired with: who may open a session.
    pub(crate) async fn peer_keys(&self) -> Result<HashMap<ServerId, SigPublicKey>> {
        let mut keys = HashMap::new();
        for peer in self.store.list_peers().await? {
            if peer.state == PeerState::Paired {
                keys.insert(peer.id, peer.key()?);
            }
        }
        Ok(keys)
    }

    /// Pins a peer after pairing: stores its identity key and what its descriptor says.
    pub async fn pin_peer(&self, descriptor: &SignedDescriptor, now: u64) -> Result<Peer> {
        let peer = self.peer_of(descriptor, now)?;
        self.store.insert_peer(&peer).await?;
        Ok(peer)
    }

    /// The peer a verified descriptor describes, as it is pinned.
    pub(crate) fn peer_of(&self, descriptor: &SignedDescriptor, now: u64) -> Result<Peer> {
        let d = &descriptor.descriptor;
        if d.server == self.server_id() {
            return Err(FedError::Refused("a server can't pair with itself"));
        }
        let peer = Peer {
            id: d.server,
            operator: d.operator.clone(),
            identity_key: d.identity_key.as_bytes().to_vec(),
            addresses: d.addresses.clone(),
            suites: d.suites.clone(),
            state: PeerState::Paired,
            paired_at: now,
            last_seen: None,
        };
        Ok(peer)
    }

    /// Writes `next` in place of `read`, the settings it was made from. `Refused` when they have
    /// changed since, so that a promotion taken meanwhile isn't written over: the sender, or the
    /// admin, tries again against what is there.
    pub(crate) async fn write_over(
        &self,
        read: &VaultFederation,
        next: &VaultFederation,
    ) -> Result<()> {
        if self.store.replace_vault(Some(read), next).await? {
            Ok(())
        } else {
            Err(FedError::Refused(
                "the vault's settings changed meanwhile: try again",
            ))
        }
    }

    /// Federates one of this server's own vaults to `replicas`, in that order. This server is
    /// the home. Each replica's admin must accept it with [`accept_vault`](Self::accept_vault).
    pub async fn federate(&self, owner: Owner, replicas: Vec<ServerId>) -> Result<VaultFederation> {
        let vault = VaultFederation::federated(owner, self.server_id(), replicas);
        self.store.put_vault(&vault).await?;
        Ok(vault)
    }

    /// Accepts holding a replica of a vault whose home is `home`: this server's admin consents to
    /// the storage, the metadata and the responsibility.
    pub async fn accept_vault(
        &self,
        owner: Owner,
        home: ServerId,
        replicas: Vec<ServerId>,
    ) -> Result<VaultFederation> {
        let vault = VaultFederation::federated(owner, home, replicas);
        if !vault.holds(self.server_id()) {
            return Err(FedError::Refused("this server is not in the vault's set"));
        }
        self.store.put_vault(&vault).await?;
        Ok(vault)
    }

    /// The vault's settings if this server federates it and `peer` is paired and in its set.
    pub(crate) async fn authorize(&self, peer: ServerId, vault: Owner) -> Result<VaultFederation> {
        let settings = self
            .store
            .get_vault(vault)
            .await?
            .filter(|v| v.policy == Policy::Federated && v.holds(self.server_id()))
            .ok_or(FedError::UnknownVault)?;
        let paired = self
            .store
            .get_peer(peer)
            .await?
            .is_some_and(|p| p.state == PeerState::Paired);
        if !paired {
            return Err(FedError::UnknownPeer);
        }
        if !settings.holds(peer) {
            return Err(FedError::Refused(NOT_IN_SET));
        }
        Ok(settings)
    }

    // ---- serving ----

    /// Counts what `peer` made this server read, and refuses it once it has had its share.
    fn meter_export(&self, peer: ServerId, bytes: u64, now: u64) -> Result<()> {
        if self.work.allow_export(&self.work_limits, peer, bytes, now) {
            Ok(())
        } else {
            Err(FedError::Refused(
                "too much was read for this server: try again later",
            ))
        }
    }

    /// Answers one request from `peer`.
    pub async fn serve(&self, peer: ServerId, request: &Request, now: u64) -> Served {
        match self.serve_inner(peer, request, now).await {
            Ok(mut served) => {
                // A server asks about a vault offered to it only once its admin accepted, so the
                // offer need not be asked again at the next minute: visit it now.
                if let Some(vault) = request.vault()
                    && self.notes().awaiting.remove(&(peer, vault))
                {
                    served.pull = Some(vault);
                }
                served
            }
            Err(e) => Served {
                response: error_response(&e),
                pull: None,
            },
        }
    }

    async fn serve_inner(&self, peer: ServerId, request: &Request, now: u64) -> Result<Served> {
        let answer = |response: Response| Served {
            response,
            pull: None,
        };
        match request {
            Request::Pull {
                vault,
                since,
                limit,
            } => {
                let settings = self.authorize(peer, *vault).await?;
                self.meter_export(peer, 0, now)?;
                if settings.home == peer {
                    self.notes()
                        .taken
                        .entry((peer, *vault))
                        .or_default()
                        .merge(since);
                }
                let page = self
                    .store
                    .export_since_within(*vault, since, (*limit).min(MAX_PAGE), PAGE_BYTES)
                    .await?;
                self.meter_export(peer, ciphertext_bytes(&page.entries), now)?;
                let mut next = since.clone();
                let mut records = Vec::new();
                let mut bytes = 0usize;
                let mut cut = false;
                // Versions this server was told not to send this peer (see `outbox`) are passed
                // over: the cursor moves past them, so the peer doesn't ask for them again.
                let withheld = self.store.withheld(peer, *vault).await?;
                for entry in &page.entries {
                    if withheld
                        .as_ref()
                        .is_some_and(|w| w.covers(&entry.item.change))
                    {
                        next.observe(&entry.item.change);
                        continue;
                    }
                    let envelope = self.signed_record(entry).await?;
                    if !records.is_empty() && bytes + envelope.len() > PAGE_BYTES {
                        cut = true;
                        break;
                    }
                    bytes += envelope.len();
                    next.observe(&entry.item.change);
                    records.push(envelope);
                }
                Ok(answer(Response::Changes {
                    vault: *vault,
                    records,
                    next,
                    more: page.more || cut,
                }))
            }
            Request::Nudge { vault, latest } => {
                let settings = self.authorize(peer, *vault).await?;
                let ours = self.store.latest(*vault).await?;
                // The vault's home also nudges when only its records changed (a member, a right,
                // a device), which no vector shows.
                Ok(Served {
                    response: Response::Ack,
                    pull: (settings.home == peer || !ours.dominates(latest)).then_some(*vault),
                })
            }
            Request::Summary { vault } => {
                self.authorize(peer, *vault).await?;
                self.admit_scan(peer, *vault, now)?;
                let tree = Tree::build(&self.store.leaves(*vault).await?);
                Ok(answer(Response::Summary {
                    vault: *vault,
                    root: tree.root,
                    buckets: tree.buckets,
                }))
            }
            Request::Leaves { vault, buckets } => {
                self.authorize(peer, *vault).await?;
                self.admit_scan(peer, *vault, now)?;
                let leaves: Vec<_> = self
                    .store
                    .leaves(*vault)
                    .await?
                    .into_iter()
                    .filter(|l| buckets.contains(&hashtree::bucket_of(l.item)))
                    .collect();
                if leaves.len() > MAX_LEAVES {
                    return Err(FedError::Refused(TOO_MANY_LEAVES));
                }
                Ok(answer(Response::Leaves {
                    vault: *vault,
                    leaves,
                }))
            }
            Request::Fetch { vault, items } => {
                self.authorize(peer, *vault).await?;
                let mut records = Vec::new();
                let mut bytes = 0usize;
                self.meter_export(peer, 0, now)?;
                let withheld = self.store.withheld(peer, *vault).await?;
                let (entries, mut cut) = self
                    .store
                    .export_items_within(*vault, items, PAGE_BYTES)
                    .await?;
                self.meter_export(peer, ciphertext_bytes(&entries), now)?;
                for entry in entries {
                    if withheld
                        .as_ref()
                        .is_some_and(|w| w.covers(&entry.item.change))
                    {
                        continue;
                    }
                    let envelope = self.signed_record(&entry).await?;
                    // A page stops growing at the same size a pull's does; what is left is asked
                    // for again (the answer says there is more).
                    if !records.is_empty() && bytes + envelope.len() > PAGE_BYTES {
                        cut = true;
                        break;
                    }
                    bytes += envelope.len();
                    records.push(envelope);
                }
                Ok(answer(Response::Changes {
                    vault: *vault,
                    records,
                    next: VersionVector::new(),
                    more: cut,
                }))
            }
            Request::HomeRecords {
                vault,
                after,
                limit,
            } => {
                self.authorize(peer, *vault).await?;
                let wanted = usize::try_from((*limit).min(MAX_PAGE)).unwrap_or(usize::MAX);
                let mut records = Vec::new();
                let mut bytes = 0;
                let mut after = *after;
                let mut more = false;
                // Read a few at a time: a page is held to its bytes as well as its count, or it
                // could pass what one frame carries.
                'read: loop {
                    let chunk = self.store.home_records(*vault, after, HOME_CHUNK).await?;
                    let last = chunk.len() < HOME_CHUNK as usize;
                    for stored in chunk {
                        after = stored.record.index;
                        // Quarantined records stay with the vault's admins; peers get the
                        // applied ones.
                        if stored.status != HomeStatus::Applied {
                            continue;
                        }
                        if records.len() >= wanted
                            || (!records.is_empty() && bytes + stored.signed.len() > PAGE_BYTES)
                        {
                            more = true;
                            break 'read;
                        }
                        bytes += stored.signed.len();
                        records.push(stored.signed);
                    }
                    if last {
                        break;
                    }
                }
                Ok(answer(Response::HomeRecords {
                    vault: *vault,
                    records,
                    more,
                }))
            }
            Request::Promote { record } => {
                // The key that checks the promotion is the one held for its vault.
                let (keys, pinned) = self
                    .directory_with_pinned(home::peek_promotion(record)?.vault)
                    .await?;
                let promotion = home::open_promotion(record, &keys)?;
                let current = self
                    .store
                    .get_vault(promotion.vault)
                    .await?
                    .ok_or(FedError::UnknownVault)?;
                if !current.holds(peer) {
                    return Err(FedError::Refused(NOT_IN_SET));
                }
                // Kept for the admin of this server too, and answered as any passed epoch is, which
                // older and newer servers read alike.
                if home::rivals(&current, &promotion) {
                    let mut held = current.held_demotion.clone();
                    held.retain(|r| {
                        home::peek_promotion(r).is_ok_and(|p| p.new_home != promotion.new_home)
                    });
                    held.push(record.clone());
                    if held != current.held_demotion {
                        let held = VaultFederation {
                            held_demotion: held,
                            ..current.clone()
                        };
                        self.write_over(&current, &held).await?;
                    }
                    return Err(FedError::Refused(home::ALREADY_PASSED));
                }
                let mut next = home::apply_promotion(&current, &promotion)?;
                // A promotion that takes the home away from this server waits for this server's
                // admin. Applied at once, any replica (or anyone holding its key) could make
                // itself the home of every vault it holds, and then, as the home, erase this
                // server's copy.
                // Every other replica holds it too, unless the setting `federation_promotion` says
                // `auto`: a replica that signs a promotion unasked (or whose key was stolen)
                // would otherwise become the home of the vault here at once, and "first to
                // arrive wins" would let it win. A promotion whose signer key is only a learned
                // key (vouched for by another peer, not pinned at pairing) is always held even in
                // `auto` mode.
                let is_home = current.home == self.server_id();
                let learned_only = !pinned.contains(&promotion.new_home);
                if is_home
                    || learned_only
                    || self.store.promotion_mode().await? == PromotionMode::Hold
                {
                    // One promotion is held for each server that would become the home. A later
                    // one from the same server replaces its own, never another's, so repeating an
                    // announcement can't push the legitimate one out; one that no longer fits the
                    // vault (an epoch already passed) is dropped.
                    let mut held = current.held_demotion.clone();
                    held.retain(|r| {
                        home::peek_promotion(r).is_ok_and(|p| {
                            p.new_home != promotion.new_home
                                && (home::apply_promotion(&current, &p).is_ok()
                                    || home::rivals(&current, &p))
                        })
                    });
                    held.push(record.clone());
                    if held != current.held_demotion {
                        let held = VaultFederation {
                            held_demotion: held,
                            ..current.clone()
                        };
                        self.write_over(&current, &held).await?;
                    }
                    return Err(FedError::Refused(if is_home {
                        "this server is the vault's home: its admin must accept the promotion"
                    } else if learned_only {
                        "the new home's key is only learned, not pinned: this server's admin must accept the promotion"
                    } else {
                        "this server's admin must accept the promotion"
                    }));
                }
                next.promotion = Some(record.clone());
                self.write_over(&current, &next).await?;
                self.retire_offer(&next).await?;
                Ok(answer(Response::Ack))
            }
            Request::Bye => Ok(answer(Response::Ack)),
            Request::Offer {
                vault,
                home,
                epoch,
                replicas,
            } => {
                let state = self
                    .receive_offer(peer, *vault, *home, *epoch, replicas, now)
                    .await?;
                Ok(answer(Response::OfferStatus {
                    vault: *vault,
                    state,
                }))
            }
            Request::Blobs {
                vault,
                after,
                limit,
            } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(self.serve_blob_list(*vault, *after, *limit).await?))
            }
            Request::Blob {
                vault,
                blob,
                offset,
                len,
            } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(
                    self.serve_blob_chunk(peer, *vault, *blob, *offset, *len, now)
                        .await?,
                ))
            }
            Request::Erase { vault } => {
                self.receive_erasure(peer, *vault).await?;
                Ok(answer(Response::Ack))
            }
            Request::Events {
                vault,
                after,
                limit,
            } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(
                    self.serve_events(peer, *vault, *after, *limit).await?,
                ))
            }
            Request::Forget { notice } => Ok(answer(self.receive_forget(peer, notice, now).await?)),
            Request::OriginKeys { vault } => {
                Ok(answer(self.serve_origin_keys(peer, *vault).await?))
            }
            Request::Tags { vault, items } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(self.serve_tags(peer, *vault, items).await?))
            }
            Request::Sends {
                vault,
                after,
                limit,
            } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(
                    self.serve_sends(peer, *vault, *after, *limit).await?,
                ))
            }
            Request::Manifest { vault, have } => {
                self.authorize(peer, *vault).await?;
                Ok(answer(self.serve_manifest(*vault, *have).await?))
            }
        }
    }

    /// Counts one scan of `vault` for `peer`: a summary or a list of leaves reads every item of the
    /// vault, so one peer may ask for only so many in a window.
    fn admit_scan(&self, peer: ServerId, vault: Owner, now: u64) -> Result<()> {
        if self.work.allow_scan(&self.work_limits, peer, vault, now) {
            Ok(())
        } else {
            Err(FedError::Refused(
                "too many comparisons of this vault: try later",
            ))
        }
    }

    /// The signed envelope of a stored version, signing it first if this server accepted it and
    /// hasn't sent it before.
    async fn signed_record(&self, entry: &Exported) -> Result<Vec<u8>> {
        let record = ChangeRecord::from_item(&entry.item, entry.lineage.clone())
            .in_collection(entry.collection);
        let signature = match &entry.signature {
            Some(signature) => signature.clone(),
            None => {
                if record.change.origin != self.server_id() {
                    return Err(FedError::Refused(
                        "a replicated change is held without its origin's signature",
                    ));
                }
                let signed = record.sign(&self.identity().signing)?;
                self.store
                    .store_signature(record.key(), &record.lineage, &signed.signature)
                    .await?;
                signed.signature
            }
        };
        Ok(Signed {
            body: record.to_body(),
            signature,
        }
        .encode())
    }

    // ---- catching up ----

    /// How this server ranks the versions of `vault`: by revision from the first time every server
    /// of its set advertises it, and by revision from then on.
    pub(crate) async fn rank_of(&self, vault: Owner) -> Result<Rank> {
        if self.store.revision_ranked(vault).await? {
            return Ok(Rank::Revision);
        }
        if self
            .vault_advertises(vault, writes::SIGNED_WRITES_CAPABILITY)
            .await?
        {
            self.store.pin_revision_ranking(vault).await?;
            return Ok(Rank::Revision);
        }
        Ok(Rank::Clock)
    }

    /// Opens a record: the origin's signature checked with the key we hold for it, or with one it
    /// used before and replaced, for a record dated up to then. `None` when no key verifies it (an
    /// origin whose key we don't hold, a revoked or unpaired one, a forgery, garbage), with whether a
    /// later comparison may apply it once the origin's key arrives.
    async fn open_envelope(
        &self,
        envelope: &[u8],
        keys: &HashMap<ServerId, SigPublicKey>,
    ) -> Result<std::result::Result<ChangeRecord, bool>> {
        let failure = match change::open(envelope, keys) {
            Ok(record) => return Ok(Ok(record)),
            Err(e) => e,
        };
        let Ok(origin) = change::claimed_origin(envelope) else {
            tracing::warn!(error = %failure, "a change that does not parse was left out");
            return Ok(Err(false));
        };
        let past: Vec<(Vec<u8>, u64)> = self
            .store
            .past_keys(origin)
            .await?
            .into_iter()
            .map(|past| (past.key, past.replaced_at))
            .collect();
        if !past.is_empty()
            && let Ok(record) = change::open_with_past_keys(envelope, &past)
        {
            return Ok(Ok(record));
        }
        tracing::warn!(%origin, error = %failure, "a change that can't be verified was left out");
        // An origin whose key may still arrive (a peer vouches for it) is worth asking for again.
        Ok(Err(!keys.contains_key(&origin)))
    }

    /// Verifies and applies records of `vault`. A record that no key of its origin verifies is left
    /// out and counted, and the rest of the batch goes on: one record that can never be checked
    /// (signed by a key since replaced or revoked) must not hold the cursor, and every replica
    /// behind it, still.
    pub(crate) async fn apply_envelopes(
        &self,
        from: ServerId,
        vault: Owner,
        envelopes: &[Vec<u8>],
    ) -> Result<Counts> {
        let mut counts = Counts::default();
        let applied = self
            .apply_envelopes_into(from, vault, envelopes, &mut counts)
            .await;
        // Also when the batch stopped half way: what it applied is there to be read.
        if counts.applied + counts.siblings > 0 {
            self.arrived(vault);
        }
        applied.map(|()| counts)
    }

    async fn apply_envelopes_into(
        &self,
        from: ServerId,
        vault: Owner,
        envelopes: &[Vec<u8>],
        counts: &mut Counts,
    ) -> Result<()> {
        let keys = self.directory(vault).await?;
        let direct = self.peer_keys().await?;
        let settings = self
            .store
            .get_vault(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        let me = self.server_id();
        let now_ms = crate::session::unix_now().saturating_mul(1000);
        // The head is chosen by revision first once every server of the vault says it ranks so
        // (`x-kemlock-signed-writes1`): servers must agree on the head, and one that ranks by clock
        // alone would pick another. Once on it stays on for the vault: a server of the set that
        // later leaves the capability out of its own descriptor must not turn rollback protection
        // off for the rest.
        let rank = self.rank_of(vault).await?;
        for envelope in envelopes {
            let record = match self.open_envelope(envelope, &keys).await? {
                Ok(record) => record,
                Err(retry) => {
                    counts.refused += 1;
                    counts.unverified += 1;
                    counts.retry += usize::from(retry);
                    continue;
                }
            };
            if record.owner != vault {
                return Err(FedError::Invalid("a record for another vault"));
            }
            // A time far ahead of our clock would raise it with the record. The record is left
            // out and the rest of the batch goes on, so one bad record doesn't stop the sync; a
            // later comparison fetches it again, once the clock has caught up.
            if change::check_not_future(&record, now_ms).is_err() {
                tracing::warn!(origin = %record.change.origin, "a change with a time far ahead of this server's clock was refused");
                counts.refused += 1;
                counts.retry += 1;
                continue;
            }
            // A relayed change is accepted from an origin we are paired with or one in the vault's
            // set (whose key a peer vouched for), and from no other.
            let origin = record.change.origin;
            // One that has left the set keeps what it wrote: the home vouched for it, or it was
            // the home, and a key is still held that the signature verified under.
            let former = settings.home_history.iter().any(|(_, s)| *s == origin)
                && keys.contains_key(&origin);
            if origin != me && !direct.contains_key(&origin) && !settings.holds(origin) && !former {
                tracing::warn!(%origin, "a change from an origin outside the vault's set was left out");
                counts.refused += 1;
                counts.retry += 1;
                continue;
            }
            // A change is applied once: one already held costs nothing, so a peer that sends the
            // same records again (a comparison fetches whatever differs) can't use up the quota of
            // the origin it relays, which would keep that origin's new changes out.
            if self.store.holds_change(record.key()).await? {
                counts.duplicates += 1;
                continue;
            }
            // What one origin may write through the server that sent it, before the expensive
            // checks: a flood is cut off here, and what one peer relays doesn't spend what another
            // does.
            match self
                .meter
                .admit(&self.quota, from, origin, envelope.len(), now_ms / 1000)
            {
                Admission::Admitted => {}
                over => {
                    tracing::warn!(%origin, ?over, "a change past the origin's quota was refused");
                    counts.refused += 1;
                    counts.retry += 1;
                    continue;
                }
            }
            // The writing account's signature: the origin's signature says which server accepted
            // the write, this says who made it.
            match writes::judge(&self.store, &record).await? {
                writes::Verdict::Accept => {}
                writes::Verdict::Refuse(why) => {
                    tracing::warn!(%origin, why, "a change was refused");
                    counts.refused += 1;
                    continue;
                }
                writes::Verdict::Defer(why) => {
                    tracing::warn!(%origin, why, "a change was left out for now");
                    counts.refused += 1;
                    counts.retry += 1;
                    continue;
                }
            }
            let signature = Signed::decode(envelope)?.signature;
            match self.store.apply_ranked(&record, &signature, rank).await {
                Ok(ApplyOutcome::Applied) => counts.applied += 1,
                Ok(ApplyOutcome::Sibling) => counts.siblings += 1,
                Ok(ApplyOutcome::Duplicate) => counts.duplicates += 1,
                Ok(ApplyOutcome::Refused) => counts.refused += 1,
                Err(StoreError::Duplicate) => counts.refused += 1,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    /// Pulls everything `peer` holds of `vault` that we haven't seen, page by page, and moves our
    /// cursor for that peer after each page.
    pub async fn pull<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<PullReport> {
        self.authorize(peer, vault).await?;
        self.pull_from(channel, peer, vault).await
    }

    /// [`pull`](Self::pull) without asking whether `peer` is one of the vault's servers: also
    /// for one this server is about to stop copying to.
    pub(crate) async fn pull_from<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<PullReport> {
        let mut report = PullReport {
            counts: Counts::default(),
            pages: 0,
        };
        loop {
            let since = self.store.peer_cursor(peer, vault).await?;
            let response = channel
                .call(&Request::Pull {
                    vault,
                    since: since.clone(),
                    limit: MAX_PAGE,
                })
                .await?;
            let (records, next, more) = expect_changes(response, vault)?;
            let counts = self.apply_envelopes(peer, vault, &records).await?;
            report.counts.add(&counts);
            let mut cursor = since.clone();
            cursor.merge(&next);
            self.store.set_peer_cursor(peer, vault, &cursor).await?;
            report.pages += 1;
            if !more {
                return Ok(report);
            }
            if report.pages >= MAX_PAGES_PER_VISIT {
                // Enough for one visit: the rest comes at the next, and the cursor is kept.
                tracing::info!(%peer, pages = report.pages, "a pull stopped at its page limit");
                return Ok(report);
            }
            if cursor == since {
                return Err(FedError::Refused("the peer has more but sent nothing new"));
            }
        }
    }

    /// Tells `peer` what we hold of `vault`, so it pulls.
    pub async fn nudge<C: Channel>(&self, channel: &mut C, vault: Owner) -> Result<()> {
        let latest = self.store.latest(vault).await?;
        match channel.call(&Request::Nudge { vault, latest }).await? {
            Response::Ack => Ok(()),
            Response::Error { detail, .. } => Err(FedError::Remote(detail)),
            _ => Err(FedError::Malformed("an unexpected response to a nudge")),
        }
    }

    /// Compares hash-tree summaries of `vault` with `peer`'s and fetches the items that differ.
    pub async fn reconcile<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<ReconcileReport> {
        self.authorize(peer, vault).await?;
        self.reconcile_from(channel, peer, vault).await
    }

    /// [`reconcile`](Self::reconcile), as [`pull_from`](Self::pull_from) is to pull.
    pub(crate) async fn reconcile_from<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<ReconcileReport> {
        let local = self.store.leaves(vault).await?;
        let tree = Tree::build(&local);
        let (root, buckets) = match channel.call(&Request::Summary { vault }).await? {
            Response::Summary {
                vault: v,
                root,
                buckets,
            } if v == vault => (root, buckets),
            Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
            _ => return Err(FedError::Malformed("an unexpected response to a summary")),
        };
        if root == tree.root {
            return Ok(ReconcileReport {
                in_step: true,
                fetched: Counts::default(),
                to_push: Vec::new(),
            });
        }
        let differing = hashtree::differing_buckets(&tree.buckets, &buckets);
        let mut wanted = bucket_batches(&local, &differing);
        let mut fetched = Counts::default();
        let mut to_push = Vec::new();
        while let Some(batch) = wanted.pop_front() {
            let remote = match channel
                .call(&Request::Leaves {
                    vault,
                    buckets: batch.clone(),
                })
                .await?
            {
                Response::Leaves { vault: v, leaves } if v == vault => leaves,
                // The peer holds more in these buckets than one answer carries: ask for half.
                Response::Error { detail, .. } if detail == TOO_MANY_LEAVES && batch.len() > 1 => {
                    let (first, second) = batch.split_at(batch.len() / 2);
                    wanted.push_front(second.to_vec());
                    wanted.push_front(first.to_vec());
                    continue;
                }
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to leaves")),
            };
            // Only the leaves of the buckets we asked about are comparable.
            let local_in_buckets: Vec<_> = local
                .iter()
                .filter(|l| batch.contains(&hashtree::bucket_of(l.item)))
                .cloned()
                .collect();
            let remote: Vec<_> = remote
                .into_iter()
                .filter(|l| batch.contains(&hashtree::bucket_of(l.item)))
                .collect();
            let diff = hashtree::diff(&local_in_buckets, &remote);
            for chunk in diff.fetch.chunks(FETCH_CHUNK) {
                let response = channel
                    .call(&Request::Fetch {
                        vault,
                        items: chunk.to_vec(),
                    })
                    .await?;
                let (records, _, more) = expect_changes(response, vault)?;
                fetched.add(&self.apply_envelopes(peer, vault, &records).await?);
                if more {
                    // The peer cut the answer short: what it left out is asked for at the next
                    // comparison, which comes soon.
                    fetched.retry += 1;
                }
            }
            to_push.extend(diff.push);
        }
        Ok(ReconcileReport {
            in_step: false,
            fetched,
            to_push,
        })
    }

    /// Pulls the home records of `vault` from `peer` and judges each by its epoch: records of the
    /// current epoch from the home are stored as applied, older ones are quarantined, and a newer
    /// one stops the sync with `behind` set.
    ///
    /// The cursor is the highest index among the records we hold that `peer` signed. An index
    /// carries its epoch, so a record the old home made after it was replaced sorts before the
    /// records of the new epoch we already hold; asking after our highest index would never find
    /// it, while asking after the peer's own last record does. Records of the current epoch held
    /// in quarantine don't move the cursor: they are asked for again, and apply once their
    /// signer is paired.
    pub async fn pull_home_records<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<HomeSync> {
        self.authorize(peer, vault).await?;
        let mut sync = HomeSync {
            applied: 0,
            quarantined: 0,
            refused: 0,
            behind: false,
        };
        let pulled = self
            .pull_home_records_into(channel, peer, vault, &mut sync)
            .await;
        if sync.applied > 0 {
            self.arrived(vault);
        }
        pulled.map(|()| sync)
    }

    async fn pull_home_records_into<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        sync: &mut HomeSync,
    ) -> Result<()> {
        let settings = self
            .store
            .get_vault(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        let epoch = settings.epoch;
        let me = self.server_id();
        let mut after = self.store.last_home_index_of(vault, peer, epoch).await?;
        // A server that was never the home holds nothing of its own to give the home: what it
        // has up to the home's newest record came from here, and isn't read again every visit.
        if settings.home == me && !settings.home_history.iter().any(|(_, s)| *s == peer) {
            after = after.max(self.store.last_home_index_of(vault, me, epoch).await?);
        }
        // What the vault holds, with the records a newer one of the same entity replaces dropped.
        let (_, mut plan) = self.survey_home_records(vault).await?;
        // A visit reads a bounded number of pages, and picks up where it stopped at the next.
        for _ in 0..MAX_PAGES_PER_VISIT {
            let response = channel
                .call(&Request::HomeRecords {
                    vault,
                    after,
                    limit: MAX_PAGE,
                })
                .await?;
            let (envelopes, more) = match response {
                Response::HomeRecords {
                    vault: v,
                    records,
                    more,
                } if v == vault => (records, more),
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => {
                    return Err(FedError::Malformed(
                        "an unexpected response to home records",
                    ));
                }
            };
            let (keys, pinned) = self.directory_with_pinned(vault).await?;
            let page_start = after;
            for envelope in envelopes {
                // One record that can't be checked or placed (a server that has left the vault
                // since) is left out; the newer ones behind it still apply.
                let record: HomeRecord = match home::open_home_record(&envelope, &keys) {
                    Ok(record) => record,
                    Err(e) => {
                        tracing::warn!(%peer, error = %e, "a home record that can't be checked was left out");
                        sync.refused += 1;
                        if let Some(index) = home::claimed_index(&envelope) {
                            after = after.max(index);
                        }
                        continue;
                    }
                };
                if record.vault != vault {
                    return Err(FedError::Invalid("a home record for another vault"));
                }
                after = after.max(record.index);
                // An index carries the epoch it was made under. A record whose index lies in
                // another epoch's range would sit where a later home's record belongs and keep
                // that one from being stored.
                if home::index_epoch(record.index) != record.epoch {
                    tracing::warn!(%peer, index = record.index, epoch = record.epoch, "a home record whose index is not of its epoch was refused");
                    sync.refused += 1;
                    continue;
                }
                let current = self
                    .store
                    .get_vault(vault)
                    .await?
                    .ok_or(FedError::UnknownVault)?;
                let verdict = match home::judge(&current, &record) {
                    Ok(verdict) => verdict,
                    Err(e) => {
                        tracing::warn!(%peer, signer = %record.signer, error = %e, "a home record was left out");
                        sync.refused += 1;
                        continue;
                    }
                };
                // A record an applied one of the same entity has replaced was held, and dropped, or
                // is about to be: it is not stored again. An old epoch's record from the server
                // that made it is another matter: it is past what this server had from it, so it
                // was written without this server, and is kept for the admins. A new home says
                // the whole state again, which would otherwise hide every such change.
                let missed = verdict == Verdict::Quarantine && record.signer == peer;
                let entity =
                    publish::entity_key(&record.payload).map(|key| (record.kind.clone(), key));
                if !missed
                    && entity
                        .as_ref()
                        .and_then(|key| plan.heads.get(key))
                        .is_some_and(|head| *head > record.index)
                {
                    continue;
                }
                if verdict == Verdict::Behind {
                    sync.behind = true;
                    return Ok(());
                }
                // A home record verified only by a key learned from a peer's attestation (not
                // directly pinned at pairing) is never applied automatically: a compromised
                // voucher could otherwise forge home records (member accounts, space state,
                // signed-only flags) for a vault whose home this server never paired with. Keep
                // it quarantined until this server pairs with the signer.
                let learned_only = !pinned.contains(&record.signer);
                // What is held at this index stays, but for one case: a record held because its
                // signer's key was only learned applies once that server is paired, now that it
                // has been checked against the pinned key.
                let held = self
                    .store
                    .home_records(vault, record.index - 1, 1)
                    .await?
                    .into_iter()
                    .find(|held| held.record.index == record.index);
                let release = match held {
                    None => false,
                    // Two servers' records at one index can't both be kept: the first stays, and
                    // the second is refused out loud instead of being dropped without a word.
                    Some(held) if held.record.signer != record.signer => {
                        tracing::warn!(%peer, index = record.index, "a home record collides with another server's record at its index: refused");
                        sync.refused += 1;
                        continue;
                    }
                    Some(held)
                        if held.status == HomeStatus::Quarantined
                            && held.record == record
                            && verdict == Verdict::Apply
                            && !learned_only =>
                    {
                        true
                    }
                    Some(_) => continue,
                };
                let status = match verdict {
                    Verdict::Apply if !learned_only => HomeStatus::Applied,
                    _ => {
                        // Only the server that was the home of that epoch could have made a stale
                        // record.
                        if verdict == Verdict::Quarantine
                            && current
                                .epoch_home(record.epoch)
                                .is_some_and(|home| home != record.signer)
                        {
                            tracing::warn!(%peer, epoch = record.epoch, "a stale home record from a server that was not the home of its epoch was refused");
                            sync.refused += 1;
                            continue;
                        }
                        let held = self.store.quarantined(vault).await?;
                        if held.len() >= MAX_QUARANTINED {
                            tracing::warn!(%peer, "the vault's quarantine is full: a home record was dropped");
                            sync.refused += 1;
                            continue;
                        }
                        if (learned_only || current.epoch_home(record.epoch).is_none())
                            && held
                                .iter()
                                .filter(|r| r.record.signer == record.signer)
                                .count()
                                >= MAX_QUARANTINED_PER_SIGNER
                        {
                            tracing::warn!(%peer, "a signer holds its share of the quarantine: a home record was dropped");
                            sync.refused += 1;
                            continue;
                        }
                        if learned_only && verdict == Verdict::Apply {
                            tracing::warn!(
                                %peer,
                                signer = %record.signer,
                                index = record.index,
                                "a home record verified only by a learned key was quarantined for the admin"
                            );
                        }
                        HomeStatus::Quarantined
                    }
                };
                // A record of an entity the vault holds one of replaces it, and takes no room.
                let room = entity
                    .as_ref()
                    .is_none_or(|key| !plan.heads.contains_key(key));
                let signer = record.signer;
                let index = record.index;
                if status == HomeStatus::Applied
                    && room
                    && (plan.applied >= MAX_HOME_RECORDS_PER_VAULT
                        || plan.per_signer.get(&signer).copied().unwrap_or(0)
                            >= self.home_record_cap)
                {
                    tracing::warn!(%peer, "the vault holds as many home records as it may");
                    return Err(FedError::Refused(
                        "the vault holds as many home records as it may",
                    ));
                }
                let stored = StoredHomeRecord {
                    signed: envelope,
                    record,
                    status,
                };
                if release {
                    // Should the put below fail, the record is no longer held and the cursor is
                    // still behind it, so the next visit fetches it again.
                    self.store.delete_home_records(vault, &[index]).await?;
                }
                if self.store.put_home_record(&stored).await? {
                    match status {
                        HomeStatus::Applied => {
                            if room {
                                plan.applied += 1;
                                *plan.per_signer.entry(signer).or_insert(0) += 1;
                            }
                            if let Some(key) = entity {
                                plan.heads.insert(key, index);
                            }
                            self.apply_home_record(&stored.record).await;
                            sync.applied += 1;
                        }
                        HomeStatus::Quarantined => sync.quarantined += 1,
                    }
                }
            }
            // A page of records we already held still moves the cursor on; a page that doesn't
            // is the end, whatever the peer says.
            if !more || after == page_start {
                return Ok(());
            }
        }
        Ok(())
    }

    // ---- promotion ----

    /// Makes this server the home of `vault` (it must be a replica), after the admin's fresh
    /// check. Returns the signed promotion record to announce to the other servers.
    pub async fn promote(&self, vault: Owner, now: u64) -> Result<Vec<u8>> {
        let current = self
            .store
            .get_vault(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        let record = PromotionRecord::build(&current, self.server_id(), now)?;
        let signed = record.sign(&self.identity().signing)?.encode();
        let mut next = home::apply_promotion(&current, &record)?;
        next.promotion = Some(signed.clone());
        self.write_over(&current, &next).await?;
        self.retire_offer(&next).await?;
        Ok(signed)
    }

    /// Applies the promotion held for `vault` (see [`VaultFederation::held_demotion`]): another
    /// server becomes its home and this one a replica, last in the order. The caller has checked
    /// the admin with a fresh passkey or password. The record is checked again as it was when it
    /// arrived: signed by the new home, for the next epoch, from this server as the home.
    pub async fn accept_demotion(&self, vault: Owner) -> Result<VaultFederation> {
        self.accept_promotion_of(vault, None).await
    }

    /// [`accept_demotion`](Self::accept_demotion) for the promotion of `new_home`. `None` names it
    /// only when exactly one waits.
    pub async fn accept_promotion_of(
        &self,
        vault: Owner,
        new_home: Option<ServerId>,
    ) -> Result<VaultFederation> {
        let current = self
            .store
            .get_vault(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        let record = pick_held(&current, new_home)?;
        let keys = self.directory(vault).await?;
        let promotion = home::open_promotion(&record, &keys)?;
        let mut next = home::apply_promotion(&current, &promotion)?;
        next.promotion = Some(record);
        self.write_over(&current, &next).await?;
        self.retire_offer(&next).await?;
        Ok(next)
    }

    /// The admin refuses the promotion held for `vault`: it is dropped and nothing changes. The
    /// server that signed it announces it again at its next visit, and it is held
    /// again; the way to stop that is to unpair it, or to take it out of the vault's set.
    pub async fn refuse_demotion(&self, vault: Owner) -> Result<VaultFederation> {
        self.refuse_promotion_of(vault, None).await
    }

    /// [`refuse_demotion`](Self::refuse_demotion) for the promotion of `new_home`. `None` names it
    /// only when exactly one waits.
    pub async fn refuse_promotion_of(
        &self,
        vault: Owner,
        new_home: Option<ServerId>,
    ) -> Result<VaultFederation> {
        let current = self
            .store
            .get_vault(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        let record = pick_held(&current, new_home)?;
        let next = VaultFederation {
            held_demotion: current
                .held_demotion
                .iter()
                .filter(|r| **r != record)
                .cloned()
                .collect(),
            ..current.clone()
        };
        self.write_over(&current, &next).await?;
        Ok(next)
    }

    /// The vaults that hold a promotion for this server's admin, with the promotion's fields.
    pub async fn held_promotions(&self) -> Result<Vec<(Owner, PromotionRecord)>> {
        let mut out = Vec::new();
        for vault in self.store.list_vaults().await? {
            for record in &vault.held_demotion {
                if let Ok(promotion) = home::peek_promotion(record) {
                    out.push((vault.owner, promotion));
                }
            }
        }
        Ok(out)
    }

    /// Announces `record`, the promotion that made this server `vault`'s home, and first any the
    /// peer missed before it. True once the peer is at its epoch or past it, false while the peer
    /// holds it for its admin or won't take it: it is announced again at the next visit.
    pub async fn announce_up_to<C: Channel>(
        &self,
        channel: &mut C,
        vault: Owner,
        record: &[u8],
    ) -> Result<bool> {
        match self.announce(channel, record.to_vec()).await {
            Ok(()) => return Ok(true),
            // The peer is past this epoch already.
            Err(FedError::Remote(why)) if why == home::ALREADY_PASSED => return Ok(true),
            Err(FedError::Remote(why)) if why == home::SKIPS_AN_EPOCH => {}
            Err(FedError::Remote(why)) => {
                tracing::debug!(%why, "a peer didn't take a promotion");
                return Ok(false);
            }
            Err(e) => return Err(e),
        }
        for earlier in self.store.earlier_promotions(vault).await? {
            match self.announce(channel, earlier).await {
                // The ones the peer has passed, or holds for its admin, say so.
                Ok(()) | Err(FedError::Remote(_)) => {}
                Err(e) => return Err(e),
            }
        }
        match self.announce(channel, record.to_vec()).await {
            Ok(()) => Ok(true),
            Err(FedError::Remote(why)) => {
                tracing::debug!(%why, "a peer didn't take a promotion");
                Ok(why == home::ALREADY_PASSED)
            }
            Err(e) => Err(e),
        }
    }

    /// Sends a signed promotion record to a peer.
    pub async fn announce<C: Channel>(&self, channel: &mut C, record: Vec<u8>) -> Result<()> {
        match channel.call(&Request::Promote { record }).await? {
            Response::Ack => Ok(()),
            Response::Error { detail, .. } => Err(FedError::Remote(detail)),
            _ => Err(FedError::Malformed("an unexpected response to a promotion")),
        }
    }
}

/// The held promotion `new_home` signed, or the only one held when none is named.
fn pick_held(vault: &VaultFederation, new_home: Option<ServerId>) -> Result<Vec<u8>> {
    let mut found = vault.held_demotion.iter().filter(|record| {
        new_home
            .is_none_or(|wanted| home::peek_promotion(record).is_ok_and(|p| p.new_home == wanted))
    });
    match (found.next(), found.next()) {
        (Some(record), None) => Ok(record.clone()),
        (None, _) => Err(FedError::Refused("no promotion waits for this vault")),
        (Some(_), Some(_)) => Err(FedError::Refused(
            "several promotions wait for this vault: name the server",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryStore;
    use crate::testing::{draft, identity};
    use kemlock_domain::UserId;

    /// A channel that calls another replica directly, as a session would after the frames.
    struct Direct<'a, S: FedStore> {
        remote: &'a Replica<S>,
        caller: ServerId,
    }

    impl<S: FedStore + Sync> Channel for Direct<'_, S> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            Ok(self.remote.serve(self.caller, request, 0).await.response)
        }
    }

    const NOW: u64 = 1_800_000_000;

    struct Two {
        a: Replica<MemoryStore>,
        b: Replica<MemoryStore>,
        vault: Owner,
    }

    async fn two() -> Two {
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        a.federate(vault, vec![ib.server]).await.expect("federate");
        b.accept_vault(vault, ia.server, vec![ib.server])
            .await
            .expect("accept");
        Two { a, b, vault }
    }

    #[tokio::test]
    async fn ranking_by_revision_stays_on_once_every_server_says_it_does() {
        let t = two().await;
        let a = t.a.server_id();
        let address = vec!["https://a.example.org".to_owned()];
        let capable = vec![writes::SIGNED_WRITES_CAPABILITY.to_owned()];
        let set = |suites: Vec<String>| {
            let b = &t.b;
            let address = address.clone();
            async move {
                b.store
                    .update_peer_descriptor(a, "A", &address, &suites)
                    .await
                    .expect("update");
            }
        };
        // A server of the set that doesn't say it ranks by revision keeps the vault on the clock.
        set(Vec::new()).await;
        assert_eq!(t.b.rank_of(t.vault).await.expect("rank"), Rank::Clock);
        set(capable).await;
        assert_eq!(t.b.rank_of(t.vault).await.expect("rank"), Rank::Revision);
        // It can't turn rollback protection off again by leaving the capability out.
        set(Vec::new()).await;
        assert_eq!(t.b.rank_of(t.vault).await.expect("rank"), Rank::Revision);
    }

    #[tokio::test]
    async fn a_pull_copies_items_and_a_second_pull_finds_nothing() {
        let t = two().await;
        for n in 0..3 {
            t.a.store
                .put(draft(ItemId::random(), t.vault, None, 1, 1_000 + n))
                .expect("put");
        }
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let report =
            t.b.pull(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!(report.counts.applied, 3);
        assert_eq!(t.b.store.len(), 3);
        let again =
            t.b.pull(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!(again.counts, Counts::default());
        // The change records carry the origin's id: A's, not B's.
        let leaves_a = t.a.store.leaves(t.vault).await.expect("leaves");
        let leaves_b = t.b.store.leaves(t.vault).await.expect("leaves");
        assert_eq!(leaves_a, leaves_b);
    }

    #[tokio::test]
    async fn changes_that_arrive_are_told_once_and_a_pull_that_finds_nothing_is_not() {
        let mut t = two().await;
        let told = Arc::new(Mutex::new(Vec::new()));
        let heard = told.clone();
        t.b =
            t.b.with_on_arrival(move |vault| heard.lock().expect("lock").push(vault));
        let count = || told.lock().expect("lock").len();
        for n in 0..3 {
            t.a.store
                .put(draft(ItemId::random(), t.vault, None, 1, 1_000 + n))
                .expect("put");
        }
        let a = t.a.server_id();
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        t.b.pull(&mut channel, a, t.vault).await.expect("pull");
        assert_eq!(*told.lock().expect("lock"), vec![t.vault]);
        t.b.pull(&mut channel, a, t.vault).await.expect("pull");
        t.b.reconcile(&mut channel, a, t.vault)
            .await
            .expect("reconcile");
        assert_eq!(count(), 1, "nothing new came");

        // What only the comparison brings in, then a record of the home.
        t.a.store
            .put(draft(ItemId::random(), t.vault, None, 1, 2_000))
            .expect("put");
        t.b.reconcile(&mut channel, a, t.vault)
            .await
            .expect("reconcile");
        assert_eq!(count(), 2);
        let payload = crate::cbor::Value::map(vec![
            (0, crate::cbor::Value::Uint(1)),
            (1, crate::cbor::Value::bytes(&[1; 16])),
        ])
        .encode();
        t.a.publish_home_record(t.vault, "k", payload)
            .await
            .expect("publish");
        let sync =
            t.b.pull_home_records(&mut channel, a, t.vault)
                .await
                .expect("home records");
        assert_eq!((sync.applied, count()), (1, 3));
        t.b.pull_home_records(&mut channel, a, t.vault)
            .await
            .expect("home records");
        assert_eq!(count(), 3);
    }

    #[tokio::test]
    async fn a_peer_outside_the_set_or_a_local_vault_is_refused() {
        let t = two().await;
        let local_vault = Owner::User(UserId::random());
        t.a.store
            .put(draft(ItemId::random(), local_vault, None, 1, 1_000))
            .expect("put");
        let served =
            t.a.serve(
                t.b.server_id(),
                &Request::Pull {
                    vault: local_vault,
                    since: VersionVector::new(),
                    limit: 10,
                },
                NOW,
            )
            .await;
        assert_eq!(
            served.response,
            Response::error(code::UNKNOWN_VAULT, "unknown vault")
        );
        let served =
            t.a.serve(
                ServerId::random(),
                &Request::Pull {
                    vault: t.vault,
                    since: VersionVector::new(),
                    limit: 10,
                },
                NOW,
            )
            .await;
        assert!(matches!(served.response, Response::Error { code: 1, .. }));
    }

    #[tokio::test]
    async fn a_peer_that_always_has_more_is_pulled_from_for_a_bounded_number_of_pages() {
        use kemlock_domain::{ChangeId, Hlc};
        let t = two().await;
        struct Endless {
            calls: u64,
            origin: ServerId,
        }
        impl Channel for Endless {
            async fn call(&mut self, request: &Request) -> Result<Response> {
                let Request::Pull { vault, since, .. } = request else {
                    return Err(FedError::Malformed("not a pull"));
                };
                self.calls += 1;
                // Nothing to apply, but the cursor moves each time and there is always more.
                let mut next = since.clone();
                next.observe(&ChangeId {
                    origin: self.origin,
                    seq: self.calls,
                    hlc: Hlc(1),
                });
                Ok(Response::Changes {
                    vault: *vault,
                    records: Vec::new(),
                    next,
                    more: true,
                })
            }
        }
        let mut channel = Endless {
            calls: 0,
            origin: ServerId::random(),
        };
        let report =
            t.b.pull(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("a bounded pull");
        assert_eq!(report.pages, MAX_PAGES_PER_VISIT);
        assert_eq!(channel.calls, MAX_PAGES_PER_VISIT as u64);
    }

    #[tokio::test]
    async fn a_forged_record_is_left_out_and_the_cursor_still_moves() {
        let t = two().await;
        t.a.store
            .put(draft(ItemId::random(), t.vault, None, 1, 1_000))
            .expect("put");
        // A channel that alters the ciphertext of what the peer sends.
        struct Tamper<'a>(Direct<'a, MemoryStore>);
        impl Channel for Tamper<'_> {
            async fn call(&mut self, request: &Request) -> Result<Response> {
                let response = self.0.call(request).await?;
                if let Response::Changes {
                    vault,
                    mut records,
                    next,
                    more,
                } = response
                {
                    for r in &mut records {
                        let n = r.len();
                        r[n - 1] ^= 1;
                    }
                    return Ok(Response::Changes {
                        vault,
                        records,
                        next,
                        more,
                    });
                }
                Ok(response)
            }
        }
        let mut channel = Tamper(Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        });
        // The record is counted and left out, and the pull goes on: one record nobody can check
        // must not hold the cursor, and every replica behind it, still.
        let report =
            t.b.pull(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!(
            (
                report.counts.applied,
                report.counts.refused,
                report.counts.retry
            ),
            (0, 1, 0)
        );
        assert_eq!(t.b.store.len(), 0);
        assert!(
            !t.b.store
                .peer_cursor(t.a.server_id(), t.vault)
                .await
                .expect("cursor")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn changes_signed_before_the_origin_rotated_still_verify_and_later_ones_do_not() {
        let t = two().await;
        let a = t.a.server_id();
        let now = crate::session::unix_now();
        t.a.store
            .put(draft(ItemId::random(), t.vault, None, 1, 1_000))
            .expect("put");
        // A signed that change with its old key. B learns that A rotated a while ago.
        let old = t.a.identity().public.as_bytes().to_vec();
        let new =
            crate::crypto::sign_public(&sig1::SigningKey::from_bytes(&[9; 64])).expect("a key");
        t.b.store
            .set_peer_identity(a, new.as_bytes())
            .await
            .expect("pinned");
        t.b.store
            .push_past_key(a, &old, now - 10_000)
            .await
            .expect("kept");
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let report = t.b.pull(&mut channel, a, t.vault).await.expect("pull");
        assert_eq!((report.counts.applied, report.counts.refused), (1, 0));

        // The old key does not sign what is dated after it was replaced.
        t.a.store
            .put(draft(
                ItemId::random(),
                t.vault,
                None,
                1,
                (now - 5_000) * 1000,
            ))
            .expect("put");
        let report = t.b.pull(&mut channel, a, t.vault).await.expect("pull");
        assert_eq!((report.counts.applied, report.counts.refused), (0, 1));
        assert_eq!(t.b.store.len(), 1);
    }

    #[tokio::test]
    async fn a_change_from_far_in_the_future_is_left_out_and_the_rest_still_sync() {
        let t = two().await;
        let ahead = crate::session::unix_now() * 1000 + 3_600_000;
        t.a.store
            .put(draft(ItemId::random(), t.vault, None, 1, 1_000))
            .expect("put");
        t.a.store
            .put(draft(ItemId::random(), t.vault, None, 1, ahead))
            .expect("put");
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let report =
            t.b.pull(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!((report.counts.applied, report.counts.refused), (1, 1));
        assert_eq!(t.b.store.len(), 1);
        // B's clock was not raised with it, so B's next write gets an ordinary time.
        let written =
            t.b.store
                .put(draft(ItemId::random(), t.vault, None, 1, 2_000))
                .expect("put");
        assert!(written.change.hlc.millis() < ahead);
    }

    /// Answers as a peer whose buckets each fill a whole answer.
    struct Crowded<'a>(Direct<'a, MemoryStore>);

    impl Channel for Crowded<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            if let Request::Leaves { buckets, .. } = request
                && buckets.len() > 1
            {
                return Ok(Response::error(code::REFUSED, TOO_MANY_LEAVES));
            }
            self.0.call(request).await
        }
    }

    #[tokio::test]
    async fn reconcile_asks_for_fewer_buckets_when_an_answer_would_not_fit() {
        let t = two().await;
        let ids: Vec<ItemId> = (0..4).map(|_| ItemId::random()).collect();
        for id in &ids {
            t.a.store
                .put(draft(*id, t.vault, None, 1, 1_000))
                .expect("put");
        }
        let mut channel = Crowded(Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        });
        let report =
            t.b.reconcile(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("reconcile");
        assert_eq!(report.fetched.applied, 4);
        assert!(ids.iter().all(|id| t.b.store.get(*id).is_some()));
    }

    #[tokio::test]
    async fn reconcile_finds_what_a_pull_missed() {
        let t = two().await;
        let id = ItemId::random();
        t.a.store
            .put(draft(id, t.vault, None, 1, 1_000))
            .expect("put");
        t.b.store
            .put(draft(ItemId::random(), t.vault, None, 1, 1_000))
            .expect("put");
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let report =
            t.b.reconcile(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("reconcile");
        assert!(!report.in_step);
        assert_eq!(report.fetched.applied, 1);
        assert_eq!(report.to_push.len(), 1, "B holds an item A lacks");
        assert!(t.b.store.get(id).is_some());
        // Once A has pulled B's item too, the roots match.
        let mut back = Direct {
            remote: &t.b,
            caller: t.a.server_id(),
        };
        t.a.pull(&mut back, t.b.server_id(), t.vault)
            .await
            .expect("pull");
        let report =
            t.b.reconcile(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("reconcile");
        assert!(report.in_step);
    }

    #[tokio::test]
    async fn a_nudge_asks_for_a_pull_when_behind_and_always_when_the_home_sends_it() {
        let t = two().await;
        // A, the home, has an item B doesn't; B has one A doesn't.
        for (server, at) in [(&t.a, 1_000), (&t.b, 2_000)] {
            server
                .store
                .put(draft(ItemId::random(), t.vault, None, 1, at))
                .expect("put");
        }
        let nudge = |latest| Request::Nudge {
            vault: t.vault,
            latest,
        };
        let from_replica = t.b.store.latest(t.vault).await.expect("latest");
        let served =
            t.a.serve(t.b.server_id(), &nudge(from_replica.clone()), NOW)
                .await;
        assert_eq!(served.response, Response::Ack);
        assert_eq!(served.pull, Some(t.vault));
        let mut channel = Direct {
            remote: &t.b,
            caller: t.a.server_id(),
        };
        t.a.pull(&mut channel, t.b.server_id(), t.vault)
            .await
            .expect("pull");
        let served = t.a.serve(t.b.server_id(), &nudge(from_replica), NOW).await;
        assert_eq!(served.pull, None);

        // The home nudges for its records too, which no vector shows: the replica comes.
        let served =
            t.b.serve(t.a.server_id(), &nudge(VersionVector::default()), NOW)
                .await;
        assert_eq!(served.pull, Some(t.vault));
    }

    #[tokio::test]
    async fn home_records_replicate_and_old_epochs_are_quarantined() {
        let t = two().await;
        // The home (A) writes a home record under epoch 1.
        let record = HomeRecord {
            vault: t.vault,
            index: home::home_index(1, 1),
            epoch: 1,
            kind: "member-added".to_owned(),
            payload: vec![1],
            signer: t.a.server_id(),
        };
        let signed = record.sign(&t.a.identity().signing).expect("sign").encode();
        t.a.store
            .put_home_record(&StoredHomeRecord {
                signed,
                record: record.clone(),
                status: HomeStatus::Applied,
            })
            .await
            .expect("put");
        let mut channel = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let sync =
            t.b.pull_home_records(&mut channel, t.a.server_id(), t.vault)
                .await
                .expect("sync");
        assert_eq!((sync.applied, sync.quarantined, sync.behind), (1, 0, false));

        // B is promoted (epoch 2) and tells A.
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        let mut to_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        // A is the home it would take the vault from: it holds the promotion for its admin.
        t.b.announce(&mut to_a, promotion)
            .await
            .expect_err("held, not applied");
        t.a.accept_demotion(t.vault)
            .await
            .expect("A's admin accepts");
        let at_a =
            t.a.store
                .get_vault(t.vault)
                .await
                .expect("get")
                .expect("vault");
        assert_eq!(at_a.home, t.b.server_id());
        assert_eq!(at_a.epoch, 2);
        // A late epoch-1 write by the old home, arriving at B, is quarantined, not applied.
        let late = HomeRecord {
            index: home::home_index(1, 2),
            payload: vec![2],
            ..record
        };
        let signed = late.sign(&t.a.identity().signing).expect("sign").encode();
        t.a.store
            .put_home_record(&StoredHomeRecord {
                signed,
                record: late,
                status: HomeStatus::Applied,
            })
            .await
            .expect("put");
        let sync =
            t.b.pull_home_records(
                &mut Direct {
                    remote: &t.a,
                    caller: t.b.server_id(),
                },
                t.a.server_id(),
                t.vault,
            )
            .await
            .expect("sync");
        assert_eq!((sync.applied, sync.quarantined), (0, 1));
        let held = t.b.store.quarantined(t.vault).await.expect("quarantined");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].record.index, home::home_index(1, 2));
    }

    #[tokio::test]
    async fn a_stale_change_is_kept_though_the_new_home_has_said_that_entity_again() {
        use crate::cbor::Value;
        let t = two().await;
        let of_entity = |index: u64, epoch: u64, signer: &Replica<MemoryStore>, value: u64| {
            let record = HomeRecord {
                vault: t.vault,
                index,
                epoch,
                kind: "member-added".to_owned(),
                payload: Value::map(vec![(1, Value::bytes(&[7; 16])), (2, Value::Uint(value))])
                    .encode(),
                signer: signer.server_id(),
            };
            StoredHomeRecord {
                signed: record
                    .sign(&signer.identity().signing)
                    .expect("sign")
                    .encode(),
                record,
                status: HomeStatus::Applied,
            }
        };
        t.a.store
            .put_home_record(&of_entity(home::home_index(1, 1), 1, &t.a, 1))
            .await
            .expect("put");
        t.b.pull_home_records(
            &mut Direct {
                remote: &t.a,
                caller: t.b.server_id(),
            },
            t.a.server_id(),
            t.vault,
        )
        .await
        .expect("sync");
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        t.b.announce(
            &mut Direct {
                remote: &t.a,
                caller: t.b.server_id(),
            },
            promotion,
        )
        .await
        .expect_err("held, not applied");
        t.a.accept_demotion(t.vault)
            .await
            .expect("A's admin accepts");
        // B, the home now, says the entity again; A had changed it while it was cut off.
        t.b.store
            .put_home_record(&of_entity(home::home_index(2, 1), 2, &t.b, 1))
            .await
            .expect("put");
        t.a.store
            .put_home_record(&of_entity(home::home_index(1, 2), 1, &t.a, 2))
            .await
            .expect("put");
        let sync =
            t.b.pull_home_records(
                &mut Direct {
                    remote: &t.a,
                    caller: t.b.server_id(),
                },
                t.a.server_id(),
                t.vault,
            )
            .await
            .expect("sync");
        assert_eq!((sync.applied, sync.quarantined), (0, 1));
    }

    #[tokio::test]
    async fn a_replica_that_promotes_itself_cant_take_the_vault_or_erase_the_homes_copy() {
        let t = two().await;
        let a_id = t.a.server_id();
        let b_id = t.b.server_id();
        // B signs a promotion that makes it the home, as a compromised replica could, unasked.
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        let mut to_a = Direct {
            remote: &t.a,
            caller: b_id,
        };
        let refused = t.b.announce(&mut to_a, promotion.clone()).await;
        assert!(
            matches!(&refused, Err(FedError::Remote(d)) if d.contains("admin must accept")),
            "{refused:?}"
        );
        // A is still the home, at epoch 1, and holds the record for its admin.
        let at_a =
            t.a.store
                .get_vault(t.vault)
                .await
                .expect("get")
                .expect("vault");
        assert_eq!((at_a.home, at_a.epoch), (a_id, 1));
        assert_eq!(at_a.held_demotion, vec![promotion.clone()]);
        // So B, not A's home, can't have A erase its copy.
        let answer = to_a
            .call(&Request::Erase { vault: t.vault })
            .await
            .expect("an answer");
        assert!(matches!(answer, Response::Error { .. }), "{answer:?}");
        assert!(
            t.a.store.get_vault(t.vault).await.expect("get").is_some(),
            "A's copy stays"
        );
        // The same record again changes nothing.
        let again = t.b.announce(&mut to_a, promotion).await;
        assert!(again.is_err());
        let at_a =
            t.a.store
                .get_vault(t.vault)
                .await
                .expect("get")
                .expect("vault");
        assert_eq!(at_a.home, a_id);
    }

    #[tokio::test]
    async fn accepting_a_demotion_needs_one_held_and_checks_it_again() {
        let t = two().await;
        // Nothing held: nothing to accept.
        assert!(t.a.accept_demotion(t.vault).await.is_err());
        // A held record that was tampered with fails its signature when accepted.
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        let mut to_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        t.b.announce(&mut to_a, promotion.clone())
            .await
            .expect_err("held");
        let mut tampered =
            t.a.store
                .get_vault(t.vault)
                .await
                .expect("get")
                .expect("vault");
        let mut bad = promotion.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        tampered.held_demotion = vec![bad];
        t.a.store.put_vault(&tampered).await.expect("put");
        assert!(t.a.accept_demotion(t.vault).await.is_err());
        let at_a =
            t.a.store
                .get_vault(t.vault)
                .await
                .expect("get")
                .expect("vault");
        assert_eq!(at_a.home, t.a.server_id(), "still the home");
    }

    #[tokio::test]
    async fn a_record_too_large_for_one_travels_in_parts() {
        use crate::cbor::Value;
        let t = two().await;
        let payload = Value::map(vec![
            (0, Value::Uint(1)),
            (1, Value::bytes(&[1; 16])),
            (2, Value::bytes(&vec![3; 300 * 1024])),
        ])
        .encode();
        // Published once, and read back as published.
        for expected in [true, false] {
            assert_eq!(
                t.a.publish_home_record(t.vault, "k", payload.clone())
                    .await
                    .expect("publish"),
                Some(expected)
            );
        }
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let sync =
            t.b.pull_home_records(&mut from_a, t.a.server_id(), t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 2);
        let records = t.b.held_home_records(t.vault).await.expect("records");
        let last = &records.last().expect("a part").record;
        let joined = t.b.joined_record(last).await.expect("whole");
        assert_eq!((joined.kind.as_str(), joined.payload), ("k", payload));
    }

    #[tokio::test]
    async fn a_server_that_missed_a_promotion_is_given_it_before_the_latest() {
        use crate::extra::PromotionMode;
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        c.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        c.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        let settings = VaultFederation::federated(vault, ia.server, vec![ib.server, ic.server]);
        for replica in [&a, &b, &c] {
            replica.store.put_vault(&settings).await.expect("put");
        }
        // B takes over and A takes it back, all while C is away.
        let first = b.promote(vault, NOW).await.expect("promote");
        let mut to_a = Direct {
            remote: &a,
            caller: ib.server,
        };
        b.announce(&mut to_a, first)
            .await
            .expect_err("held for A's admin");
        a.accept_demotion(vault).await.expect("accepted");
        let second = a.promote(vault, NOW).await.expect("promote");

        let mut to_c = Direct {
            remote: &c,
            caller: ia.server,
        };
        // C's admin decides: nothing is said to have taken hold.
        assert_eq!(a.announce_up_to(&mut to_c, vault, &second).await, Ok(false));
        c.store.set_promotion_mode(PromotionMode::Auto);
        assert_eq!(a.announce_up_to(&mut to_c, vault, &second).await, Ok(true));
        let at_c = c.store.get_vault(vault).await.expect("get").expect("vault");
        assert_eq!((at_c.home, at_c.epoch), (ia.server, 3));
        // Said again, a server that is already there just agrees.
        assert_eq!(a.announce_up_to(&mut to_c, vault, &second).await, Ok(true));
    }

    #[tokio::test]
    async fn a_page_of_home_records_is_held_to_its_bytes() {
        use crate::cbor::Value;
        let t = two().await;
        for n in 0..10 {
            let payload = Value::map(vec![
                (0, Value::Uint(1)),
                (1, Value::bytes(&[n; 16])),
                (2, Value::bytes(&vec![n; 200 * 1024])),
            ])
            .encode();
            t.a.publish_home_record(t.vault, "k", payload)
                .await
                .expect("publish");
        }
        let request = Request::HomeRecords {
            vault: t.vault,
            after: 0,
            limit: 500,
        };
        let served = t.a.serve(t.b.server_id(), &request, NOW).await;
        let Response::HomeRecords { records, more, .. } = served.response else {
            panic!("home records");
        };
        assert!(more && records.len() < 10, "{}", records.len());
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        let sync =
            t.b.pull_home_records(&mut from_a, t.a.server_id(), t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 10);
    }

    #[tokio::test]
    async fn a_new_home_says_again_what_the_old_one_said() {
        use crate::cbor::Value;
        let entity = Value::map(vec![(0, Value::Uint(1)), (1, Value::bytes(&[1; 16]))]).encode();
        let t = two().await;
        let a_id = t.a.server_id();
        t.a.publish_home_record(t.vault, "k", entity.clone())
            .await
            .expect("publish");
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        t.b.pull_home_records(&mut from_a, a_id, t.vault)
            .await
            .expect("sync");
        t.b.promote(t.vault, NOW).await.expect("promote");
        // The same payload is made once more, under the new epoch, and then no more.
        for expected in [true, false] {
            assert_eq!(
                t.b.publish_home_record(t.vault, "k", entity.clone())
                    .await
                    .expect("publish"),
                Some(expected)
            );
        }
    }

    #[tokio::test]
    async fn home_records_made_apart_in_two_epochs_do_not_collide() {
        use crate::cbor::Value;
        let entity =
            |n: u8| Value::map(vec![(0, Value::Uint(1)), (1, Value::bytes(&[n; 16]))]).encode();
        let t = two().await;
        let a_id = t.a.server_id();
        let b_id = t.b.server_id();
        // The home (A) makes a record, and B has it.
        assert_eq!(
            t.a.publish_home_record(t.vault, "k", entity(1))
                .await
                .expect("publish"),
            Some(true)
        );
        let mut from_a = Direct {
            remote: &t.a,
            caller: b_id,
        };
        let sync =
            t.b.pull_home_records(&mut from_a, a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 1);

        // B is promoted and A, cut off, still makes a record under epoch 1. B's first record of
        // epoch 2 would have had the same count as A's second one.
        let promotion = t.b.promote(t.vault, NOW).await.expect("promote");
        assert_eq!(
            t.a.publish_home_record(t.vault, "k", entity(2))
                .await
                .expect("publish"),
            Some(true)
        );
        assert_eq!(
            t.b.publish_home_record(t.vault, "k", entity(3))
                .await
                .expect("publish"),
            Some(true)
        );
        // A learns of the promotion and its admin accepts it. It can no longer make records.
        t.b.announce(&mut from_a, promotion)
            .await
            .expect_err("held for A's admin");
        t.a.accept_demotion(t.vault)
            .await
            .expect("A's admin accepts");
        assert_eq!(
            t.a.publish_home_record(t.vault, "k", entity(4))
                .await
                .expect("publish"),
            None
        );

        // B takes A's stale record into quarantine, and A takes B's new one.
        let sync =
            t.b.pull_home_records(&mut from_a, a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!((sync.applied, sync.quarantined), (0, 1));
        let mut from_b = Direct {
            remote: &t.b,
            caller: a_id,
        };
        let sync =
            t.a.pull_home_records(&mut from_b, b_id, t.vault)
                .await
                .expect("sync");
        assert_eq!((sync.applied, sync.quarantined), (1, 0));

        let held =
            t.b.store
                .home_records(t.vault, 0, 100)
                .await
                .expect("records");
        let mut indexes: Vec<u64> = held.iter().map(|r| r.record.index).collect();
        assert_eq!(indexes.len(), 3, "{indexes:?}");
        indexes.dedup();
        assert_eq!(indexes.len(), 3, "no two records share an index");
        let stale = t.b.store.quarantined(t.vault).await.expect("quarantined");
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].record.epoch, 1);
        assert_eq!(home::index_epoch(stale[0].record.index), 1);
        let at_a =
            t.a.store
                .home_records(t.vault, 0, 100)
                .await
                .expect("records");
        assert!(
            at_a.iter()
                .any(|r| r.record.epoch == 2 && r.status == HomeStatus::Applied),
            "A holds the new home's record"
        );
    }

    /// A home `a` and a replica `b` that both hold a vault at epoch 2 (who was the home of epoch 1
    /// is not known), with a third server `ic` in its set.
    async fn stale_world() -> (
        Replica<MemoryStore>,
        Replica<MemoryStore>,
        LocalIdentity,
        Owner,
    ) {
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        let settings = VaultFederation {
            epoch: 2,
            ..VaultFederation::federated(vault, ia.server, vec![ib.server, ic.server])
        };
        a.store.put_vault(&settings).await.expect("put");
        b.store.put_vault(&settings).await.expect("put");
        (a, b, ic, vault)
    }

    async fn keep(
        replica: &Replica<MemoryStore>,
        key: &LocalIdentity,
        record: &HomeRecord,
        status: HomeStatus,
    ) {
        let signed = record.sign(&key.signing).expect("sign").encode();
        replica
            .store
            .put_home_record(&StoredHomeRecord {
                signed,
                record: record.clone(),
                status,
            })
            .await
            .expect("put");
    }

    fn stale(vault: Owner, signer: ServerId, index: u64, epoch: u64) -> HomeRecord {
        HomeRecord {
            vault,
            index,
            epoch,
            kind: "k".to_owned(),
            payload: vec![index as u8],
            signer,
        }
    }

    #[tokio::test]
    async fn a_record_squatting_a_future_index_or_colliding_with_another_servers_is_refused() {
        let (a, b, ic, vault) = stale_world().await;
        let a_id = a.server_id();
        // A stale-epoch record that claims an index in epoch 7's range would sit where the home
        // of epoch 7 will put its first record.
        keep(
            &a,
            &a.identity(),
            &stale(vault, a_id, home::home_index(7, 1), 1),
            HomeStatus::Applied,
        )
        .await;
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!((sync.applied, sync.quarantined, sync.refused), (0, 0, 1));
        assert!(
            b.store
                .home_records(vault, 0, 10)
                .await
                .expect("held")
                .is_empty(),
            "the squatted index stays free"
        );

        // Another server's record already holds an index (epoch 1's history isn't known here):
        // a second one at that index is refused, not dropped without a word.
        let at = home::home_index(1, 1);
        keep(
            &b,
            &ic,
            &stale(vault, ic.server, at, 1),
            HomeStatus::Quarantined,
        )
        .await;
        keep(
            &a,
            &a.identity(),
            &stale(vault, a_id, at, 1),
            HomeStatus::Applied,
        )
        .await;
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!((sync.applied, sync.quarantined, sync.refused), (0, 0, 2));
        let held = b.store.home_records(vault, 0, 10).await.expect("held");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].record.signer, ic.server, "the first one stays");
    }

    #[tokio::test]
    async fn a_vault_keeps_no_more_home_records_than_its_bound() {
        let (a, b, _, vault) = stale_world().await;
        let b = b.with_home_record_cap(2);
        let a_id = a.server_id();
        for count in 1..=3 {
            keep(
                &a,
                &a.identity(),
                &stale(vault, a_id, home::home_index(2, count), 2),
                HomeStatus::Applied,
            )
            .await;
        }
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        // The third is refused out loud, as a failed visit, and not dropped without a word.
        let error = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect_err("the vault is full");
        assert!(matches!(error, FedError::Refused(_)), "{error:?}");
        assert_eq!(b.store.home_record_count(vault).await.expect("count"), 2);
        assert_eq!(
            b.store
                .last_home_index_of(vault, a_id, 2)
                .await
                .expect("index"),
            home::home_index(2, 2)
        );
    }

    fn of_entity(vault: Owner, signer: ServerId, count: u64, entity: u8, fill: u8) -> HomeRecord {
        use crate::cbor::Value;
        HomeRecord {
            vault,
            index: home::home_index(2, count),
            epoch: 2,
            kind: "k".to_owned(),
            payload: Value::map(vec![
                (0, Value::Uint(1)),
                (1, Value::bytes(&[entity; 16])),
                (2, Value::bytes(&[fill])),
            ])
            .encode(),
            signer,
        }
    }

    #[tokio::test]
    async fn a_record_of_an_entity_already_held_takes_no_room_at_the_bound() {
        let (a, b, _, vault) = stale_world().await;
        let b = b.with_home_record_cap(1);
        let a_id = a.server_id();
        for (count, fill) in [(1, 1), (2, 2)] {
            keep(
                &a,
                &a.identity(),
                &of_entity(vault, a_id, count, 7, fill),
                HomeStatus::Applied,
            )
            .await;
        }
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!(sync.applied, 2);
        // The next visit drops what the newest record of the entity replaced.
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!(sync.applied, 0);
        let held: Vec<u64> = b
            .held_home_records(vault)
            .await
            .expect("held")
            .iter()
            .map(|r| r.record.index)
            .collect();
        assert_eq!(held, vec![home::home_index(2, 2)]);
    }

    #[tokio::test]
    async fn a_vault_keeps_the_newest_home_record_of_each_entity() {
        use crate::cbor::Value;
        let record = |entity: u8, fill: u8| {
            Value::map(vec![
                (0, Value::Uint(1)),
                (1, Value::bytes(&[entity; 16])),
                (2, Value::bytes(&[fill])),
            ])
            .encode()
        };
        let t = two().await;
        let a_id = t.a.server_id();
        let b_id = t.b.server_id();
        let indexes = |records: Vec<StoredHomeRecord>| -> Vec<u64> {
            records.iter().map(|r| r.record.index).collect()
        };
        for (entity, fill) in [(1, 1), (1, 2), (1, 3), (2, 1)] {
            t.a.publish_home_record(t.vault, "k", record(entity, fill))
                .await
                .expect("publish");
        }
        // The home holds the newest record of each entity, and its own last record whatever it
        // replaced: the cursor of what it sent.
        assert_eq!(
            indexes(t.a.held_home_records(t.vault).await.expect("held")),
            vec![home::home_index(1, 3), home::home_index(1, 4)]
        );
        let mut from_a = Direct {
            remote: &t.a,
            caller: b_id,
        };
        let sync =
            t.b.pull_home_records(&mut from_a, a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 2);

        // The entity changes once more: the replica holds the old record until its next visit.
        t.a.publish_home_record(t.vault, "k", record(1, 4))
            .await
            .expect("publish");
        let sync =
            t.b.pull_home_records(&mut from_a, a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 1);
        let sync =
            t.b.pull_home_records(&mut from_a, a_id, t.vault)
                .await
                .expect("sync");
        assert_eq!(sync.applied, 0);
        assert_eq!(
            indexes(t.b.held_home_records(t.vault).await.expect("held")),
            vec![home::home_index(1, 4), home::home_index(1, 5)]
        );
    }

    #[tokio::test]
    async fn a_stale_record_must_come_from_the_server_that_was_the_home_of_its_epoch() {
        let (a, b, ic, vault) = stale_world().await;
        let a_id = a.server_id();
        // B now knows that A was the home of epoch 1.
        let mut settings = b.store.get_vault(vault).await.expect("get").expect("vault");
        settings.home_history = vec![(1, a_id)];
        b.store.put_vault(&settings).await.expect("put");
        a.store.put_vault(&settings).await.expect("put");
        // A relays a stale record that C signed: C was never the home of epoch 1.
        let forged = stale(vault, ic.server, home::home_index(1, 1), 1);
        let signed = forged.sign(&ic.signing).expect("sign").encode();
        a.store
            .put_home_record(&StoredHomeRecord {
                signed,
                record: forged,
                status: HomeStatus::Applied,
            })
            .await
            .expect("put");
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        // C's key isn't in B's directory, so the relayed record can't even be opened; give B the
        // key the way a pairing would.
        b.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!((sync.quarantined, sync.refused), (0, 1));
        assert!(b.store.quarantined(vault).await.expect("held").is_empty());
    }

    #[tokio::test]
    async fn one_signer_cannot_fill_the_quarantine_when_the_epochs_home_is_unknown() {
        let (a, b, _ic, vault) = stale_world().await;
        let a_id = a.server_id();
        // A already holds its share of stale records at B (B never saw who was home in epoch 1).
        for n in 1..=MAX_QUARANTINED_PER_SIGNER as u64 {
            keep(
                &b,
                &a.identity(),
                &stale(vault, a_id, home::home_index(1, n), 1),
                HomeStatus::Quarantined,
            )
            .await;
        }
        let over = MAX_QUARANTINED_PER_SIGNER as u64 + 1;
        keep(
            &a,
            &a.identity(),
            &stale(vault, a_id, home::home_index(1, over), 1),
            HomeStatus::Applied,
        )
        .await;
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!((sync.quarantined, sync.refused), (0, 1));
        assert_eq!(
            b.store.quarantined(vault).await.expect("held").len(),
            MAX_QUARANTINED_PER_SIGNER,
            "the room left is for the others"
        );
    }

    #[tokio::test]
    async fn a_vault_keeps_a_bounded_quarantine() {
        let (a, b, _ic, vault) = stale_world().await;
        let a_id = a.server_id();
        // Records of many members of the set, so the per-signer share isn't what stops this one.
        let signers: Vec<ServerId> = (0..MAX_QUARANTINED / MAX_QUARANTINED_PER_SIGNER)
            .map(|_| ServerId::random())
            .collect();
        for n in 1..=MAX_QUARANTINED as u64 {
            let signer = signers[(n as usize - 1) / MAX_QUARANTINED_PER_SIGNER];
            keep(
                &b,
                &a.identity(),
                &stale(vault, signer, home::home_index(1, n), 1),
                HomeStatus::Quarantined,
            )
            .await;
        }
        let over = MAX_QUARANTINED as u64 + 1;
        keep(
            &a,
            &a.identity(),
            &stale(vault, a_id, home::home_index(1, over), 1),
            HomeStatus::Applied,
        )
        .await;
        let mut channel = Direct {
            remote: &a,
            caller: b.server_id(),
        };
        let sync = b
            .pull_home_records(&mut channel, a_id, vault)
            .await
            .expect("sync");
        assert_eq!((sync.quarantined, sync.refused), (0, 1));
        assert_eq!(
            b.store.quarantined(vault).await.expect("held").len(),
            MAX_QUARANTINED
        );
    }

    #[tokio::test]
    async fn a_replica_holds_a_promotion_it_didnt_ask_for_unless_the_setting_is_auto() {
        use crate::extra::PromotionMode;
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        c.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        let make = || {
            let vault = Owner::User(UserId::random());
            VaultFederation::federated(vault, ia.server, vec![ib.server, ic.server])
        };
        let held_vault = make();
        let auto_vault = make();
        for settings in [&held_vault, &auto_vault] {
            b.store.put_vault(settings).await.expect("put");
            c.store.put_vault(settings).await.expect("put");
        }

        // B promotes itself and tells C. C holds the record for its admin.
        let promotion = b.promote(held_vault.owner, NOW).await.expect("promote");
        let mut to_c = Direct {
            remote: &c,
            caller: ib.server,
        };
        let refused = b.announce(&mut to_c, promotion.clone()).await;
        assert!(
            matches!(&refused, Err(FedError::Remote(d)) if d.contains("admin must accept")),
            "{refused:?}"
        );
        let at_c = c
            .store
            .get_vault(held_vault.owner)
            .await
            .expect("get")
            .expect("vault");
        assert_eq!(
            (at_c.home, at_c.epoch),
            (ia.server, 1),
            "the vault stays where it was"
        );
        assert_eq!(at_c.held_demotion, vec![promotion.clone()]);
        let held = c.held_promotions().await.expect("held");
        assert_eq!(held.len(), 1);
        assert_eq!(
            (held[0].0, held[0].1.new_home),
            (held_vault.owner, ib.server)
        );

        // The admin refuses it: gone, and nothing changed.
        c.refuse_demotion(held_vault.owner).await.expect("refused");
        assert!(c.held_promotions().await.expect("held").is_empty());
        assert!(
            c.refuse_demotion(held_vault.owner).await.is_err(),
            "nothing left to refuse"
        );
        let at_c = c
            .store
            .get_vault(held_vault.owner)
            .await
            .expect("get")
            .expect("vault");
        assert_eq!((at_c.home, at_c.epoch), (ia.server, 1));

        // Announced again and accepted this time.
        b.announce(&mut to_c, promotion)
            .await
            .expect_err("held again");
        let next = c.accept_demotion(held_vault.owner).await.expect("accepted");
        assert_eq!((next.home, next.epoch), (ib.server, 2));
        assert!(next.held_demotion.is_empty());

        // With the setting on auto, the same announcement applies at once.
        c.store.set_promotion_mode(PromotionMode::Auto);
        let promotion = b.promote(auto_vault.owner, NOW).await.expect("promote");
        b.announce(&mut to_c, promotion).await.expect("applied");
        let at_c = c
            .store
            .get_vault(auto_vault.owner)
            .await
            .expect("get")
            .expect("vault");
        assert_eq!((at_c.home, at_c.epoch), (ib.server, 2));
        assert!(at_c.held_demotion.is_empty());
    }

    #[tokio::test]
    async fn a_vault_holds_one_promotion_for_each_server_that_announced_one() {
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let id = identity(4, NOW, &crate::suite::Suite::IMPLEMENTED);
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        let d = Replica::new(MemoryStore::new(id.server), Arc::new(id.clone()));
        d.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        d.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        let settings =
            VaultFederation::federated(vault, ia.server, vec![ib.server, ic.server, id.server]);
        for replica in [&b, &c, &d] {
            replica.store.put_vault(&settings).await.expect("put");
        }
        // Two replicas each sign a promotion for themselves, and a replica announces them.
        let by_b = b.promote(vault, NOW).await.expect("promote");
        let by_c = c.promote(vault, NOW).await.expect("promote");
        let mut from_b = Direct {
            remote: &d,
            caller: ib.server,
        };
        let mut from_c = Direct {
            remote: &d,
            caller: ic.server,
        };
        b.announce(&mut from_b, by_b.clone())
            .await
            .expect_err("held");
        c.announce(&mut from_c, by_c.clone())
            .await
            .expect_err("held");
        // The same one again, and again: it can't push the other out, or pile up.
        for _ in 0..3 {
            b.announce(&mut from_b, by_b.clone())
                .await
                .expect_err("held");
        }
        let held = d.store.get_vault(vault).await.expect("get").expect("vault");
        assert_eq!(held.held_demotion.len(), 2, "one for each server");
        assert!(held.held_demotion.contains(&by_b) && held.held_demotion.contains(&by_c));
        assert_eq!(d.held_promotions().await.expect("list").len(), 2);

        // Naming none is ambiguous; naming one picks it.
        assert!(d.refuse_demotion(vault).await.is_err());
        assert!(d.accept_demotion(vault).await.is_err());
        d.refuse_promotion_of(vault, Some(ib.server))
            .await
            .expect("refused");
        let left = d.store.get_vault(vault).await.expect("get").expect("vault");
        assert_eq!(left.held_demotion, vec![by_c]);
        let next = d
            .accept_promotion_of(vault, Some(ic.server))
            .await
            .expect("accepted");
        assert_eq!((next.home, next.epoch), (ic.server, 2));
        assert!(next.held_demotion.is_empty());
    }

    #[tokio::test]
    async fn two_homes_at_one_epoch_are_kept_for_the_admin_of_each() {
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        b.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        c.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        let settings = VaultFederation::federated(vault, ia.server, vec![ib.server, ic.server]);
        for replica in [&b, &c] {
            replica.store.put_vault(&settings).await.expect("put");
        }
        // Each admin promotes before the two servers have seen each other.
        let by_b = b.promote(vault, NOW).await.expect("promote");
        let by_c = c.promote(vault, NOW).await.expect("promote");
        let mut to_c = Direct {
            remote: &c,
            caller: ib.server,
        };
        let mut to_b = Direct {
            remote: &b,
            caller: ic.server,
        };
        // Said once, as for any peer that is at this epoch: the other side keeps it.
        assert!(
            b.announce_up_to(&mut to_c, vault, &by_b)
                .await
                .expect("said")
        );
        assert!(
            c.announce_up_to(&mut to_b, vault, &by_c)
                .await
                .expect("said")
        );
        let at_b = b.store.get_vault(vault).await.expect("get").expect("vault");
        let at_c = c.store.get_vault(vault).await.expect("get").expect("vault");
        assert_eq!((at_b.home, at_b.epoch), (ib.server, 2));
        assert_eq!((at_c.home, at_c.epoch), (ic.server, 2));
        assert_eq!(at_b.held_demotion, vec![by_c]);
        assert_eq!(at_c.held_demotion, vec![by_b.clone()]);
        assert!(c.accept_demotion(vault).await.is_err());

        // Unpairing the other home is one way out, and it takes its claim along: on a third
        // server too, which is home of neither.
        let third = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        third.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        let mut kept = at_c.clone();
        kept.held_demotion = vec![by_b.clone()];
        third.store.put_vault(&kept).await.expect("put");
        third.store.remove_peer(ib.server).await.expect("unpaired");
        let at_third = third
            .store
            .get_vault(vault)
            .await
            .expect("get")
            .expect("vault");
        assert!(at_third.held_demotion.is_empty());
        c.store.remove_peer(ib.server).await.expect("unpaired");
        let at_c = c.store.get_vault(vault).await.expect("get").expect("vault");
        assert!(at_c.held_demotion.is_empty());
    }

    #[tokio::test]
    async fn a_revoked_peer_is_refused() {
        let t = two().await;
        t.a.store
            .set_peer_state(t.b.server_id(), PeerState::Revoked)
            .await
            .expect("revoke");
        let served =
            t.a.serve(t.b.server_id(), &Request::Summary { vault: t.vault }, NOW)
                .await;
        assert!(matches!(served.response, Response::Error { .. }));
    }

    #[tokio::test]
    async fn pairing_with_oneself_is_refused() {
        let t = two().await;
        assert!(t.a.pin_peer(&t.a.identity().descriptor, NOW).await.is_err());
        assert!(
            t.b.accept_vault(t.vault, ServerId::random(), vec![ServerId::random()])
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn home_records_verified_only_by_a_learned_key_are_held_for_the_admin() {
        // Chain A - B - C: B is paired with both A and C, while C is paired only with B.
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        c.pin_peer(&ib.descriptor, NOW).await.expect("pin");

        // Vault 1 has A as home (key only learned at C); vault 2 has B as home (key pinned at C).
        let learned_vault = Owner::User(UserId::random());
        let pinned_vault = Owner::User(UserId::random());
        a.federate(learned_vault, vec![ib.server, ic.server])
            .await
            .expect("federate");
        for replica in [&b, &c] {
            replica
                .accept_vault(learned_vault, ia.server, vec![ib.server, ic.server])
                .await
                .expect("accept");
        }
        b.federate(pinned_vault, vec![ic.server])
            .await
            .expect("federate");
        c.accept_vault(pinned_vault, ib.server, vec![ic.server])
            .await
            .expect("accept");

        // C learns A's key from B's attestation, without pairing with A.
        let mut c_from_b = Direct {
            remote: &b,
            caller: ic.server,
        };
        assert_eq!(
            c.learn_origin_keys(&mut c_from_b, ib.server, learned_vault)
                .await,
            Ok(1)
        );

        // A publishes a home record (turning on signed-only writes). B is directly paired with A,
        // so B applies it normally.
        a.store.set_signed_only(learned_vault, true);
        assert_eq!(
            a.publish_signed_writes(learned_vault).await,
            Ok(true),
            "home publishes"
        );
        let mut b_from_a = Direct {
            remote: &a,
            caller: ib.server,
        };
        let at_b = b
            .pull_home_records(&mut b_from_a, ia.server, learned_vault)
            .await
            .expect("b pulls");
        assert_eq!((at_b.applied, at_b.quarantined), (1, 0));
        assert_eq!(b.store.owner_signed_only(learned_vault).await, Ok(true));

        // C pulls A's home record through B: because A's key is only learned at C, the record is
        // quarantined for the admin and never applied automatically or relayed as applied.
        let at_c = c
            .pull_home_records(&mut c_from_b, ib.server, learned_vault)
            .await
            .expect("c pulls");
        assert_eq!((at_c.applied, at_c.quarantined, at_c.refused), (0, 1, 0));
        assert_eq!(c.store.owner_signed_only(learned_vault).await, Ok(false));
        let held = c
            .store
            .quarantined(learned_vault)
            .await
            .expect("quarantined");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].status, HomeStatus::Quarantined);
        assert_eq!(held[0].record.signer, ia.server);
        let served = c
            .serve(
                ib.server,
                &Request::HomeRecords {
                    vault: learned_vault,
                    after: 0,
                    limit: 10,
                },
                NOW,
            )
            .await
            .response;
        assert!(
            matches!(served, Response::HomeRecords { ref records, .. } if records.is_empty()),
            "a quarantined record is not relayed as applied: {served:?}"
        );

        // Pulling the same page again is idempotent.
        let again = c
            .pull_home_records(&mut c_from_b, ib.server, learned_vault)
            .await
            .expect("c pulls again");
        assert_eq!((again.applied, again.quarantined, again.refused), (0, 0, 0));

        // In contrast, a home record signed by B (directly pinned at C) applies normally.
        b.store.set_signed_only(pinned_vault, true);
        assert_eq!(b.publish_signed_writes(pinned_vault).await, Ok(true));
        let pinned_sync = c
            .pull_home_records(&mut c_from_b, ib.server, pinned_vault)
            .await
            .expect("c pulls pinned");
        assert_eq!((pinned_sync.applied, pinned_sync.quarantined), (1, 0));
        assert_eq!(c.store.owner_signed_only(pinned_vault).await, Ok(true));

        // Once C directly pairs with A, the very record it held applies: C asks for it again.
        c.pin_peer(&ia.descriptor, NOW).await.expect("pin A");
        a.pin_peer(&ic.descriptor, NOW).await.expect("pin C");
        let mut c_from_a = Direct {
            remote: &a,
            caller: ic.server,
        };
        let released = c
            .pull_home_records(&mut c_from_a, ia.server, learned_vault)
            .await
            .expect("c pulls the held record");
        assert_eq!(
            (released.applied, released.quarantined, released.refused),
            (1, 0, 0)
        );
        assert_eq!(c.store.owner_signed_only(learned_vault).await, Ok(true));
        assert!(
            c.store
                .quarantined(learned_vault)
                .await
                .expect("quarantined")
                .is_empty()
        );

        // Subsequent home records signed by A apply normally too.
        a.store.set_signed_only(learned_vault, false);
        assert_eq!(a.publish_signed_writes(learned_vault).await, Ok(true));
        a.store.set_signed_only(learned_vault, true);
        assert_eq!(a.publish_signed_writes(learned_vault).await, Ok(true));
        b.pull_home_records(&mut b_from_a, ia.server, learned_vault)
            .await
            .expect("b pulls updates");
        let after_pin = c
            .pull_home_records(&mut c_from_b, ib.server, learned_vault)
            .await
            .expect("c pulls after pinning");
        assert_eq!((after_pin.applied, after_pin.quarantined), (2, 0));
        assert_eq!(c.store.owner_signed_only(learned_vault).await, Ok(true));
    }

    #[tokio::test]
    async fn a_promotion_verified_only_by_a_learned_key_is_held_even_in_auto_mode() {
        use crate::extra::PromotionMode;
        // Chain A - B - C: B is the home, paired with A and C; C is paired only with B.
        let ia = identity(1, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &crate::suite::Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &crate::suite::Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        let c = Replica::new(MemoryStore::new(ic.server), Arc::new(ic.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ic.descriptor, NOW).await.expect("pin");
        c.pin_peer(&ib.descriptor, NOW).await.expect("pin");

        let vault = Owner::User(UserId::random());
        b.federate(vault, vec![ia.server, ic.server])
            .await
            .expect("federate");
        for replica in [&a, &c] {
            replica
                .accept_vault(vault, ib.server, vec![ia.server, ic.server])
                .await
                .expect("accept");
        }

        // C turns on automatic promotions and learns A's key from B.
        c.store.set_promotion_mode(PromotionMode::Auto);
        let mut c_from_b = Direct {
            remote: &b,
            caller: ic.server,
        };
        assert_eq!(
            c.learn_origin_keys(&mut c_from_b, ib.server, vault).await,
            Ok(1)
        );

        // A promotes itself and B relays the announcement to C: even in auto mode, C holds it
        // because A's key is only learned, not pinned.
        let promotion = a.promote(vault, NOW).await.expect("promote A");
        let mut b_to_c = Direct {
            remote: &c,
            caller: ib.server,
        };
        let refused = b.announce(&mut b_to_c, promotion.clone()).await;
        assert!(
            matches!(&refused, Err(FedError::Remote(d)) if d.contains("admin must accept")),
            "{refused:?}"
        );
        let at_c = c.store.get_vault(vault).await.expect("get").expect("vault");
        assert_eq!((at_c.home, at_c.epoch), (ib.server, 1));
        assert_eq!(at_c.held_demotion, vec![promotion]);

        // Once C's admin explicitly accepts it, the promotion applies.
        let next = c.accept_demotion(vault).await.expect("admin accepts");
        assert_eq!((next.home, next.epoch), (ia.server, 2));
        assert!(next.held_demotion.is_empty());
    }

    /// The job's visit and an unpairing take back at once: the hour's share holds for both.
    #[test]
    fn the_hours_share_is_reserved_before_anything_is_fetched() {
        let id = crate::testing::identity(1, 1_800_000_000, &crate::suite::Suite::IMPLEMENTED);
        let replica =
            Replica::new(MemoryStore::new(id.server), Arc::new(id)).with_take_back_budget(300);
        let peer = ServerId::random();
        assert!(replica.reserve_taken(peer, 200));
        assert!(
            !replica.reserve_taken(peer, 200),
            "the first is still on its way"
        );
        // It broke off after 50 bytes.
        replica.refund_taken(peer, 150);
        assert!(replica.reserve_taken(peer, 200));
        assert!(!replica.reserve_taken(peer, 51));
        assert!(replica.reserve_taken(peer, 50));
    }
}
