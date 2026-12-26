//! Signed identity-key rotation and revocation records.
//!
//! "A new identity key is accepted only through a rotation signed by the old key, or by pairing
//! again with a new code", and "a stolen identity key: a signed revocation goes to every peer from
//! the admin console". Both are envelopes with a body of deterministic CBOR:
//!
//! | Key | Field |
//! | --- | --- |
//! | 0 | version `1` |
//! | 1 | kind: `1` rotation, `2` revocation |
//! | 2 | server id |
//! | 3 | the key being replaced (rotation) or revoked (revocation), 1984 bytes |
//! | 4 | issued at, Unix seconds |
//! | 5 | rotation only: the new descriptor, the envelope bytes, self-signed by the new key |
//!
//! A **rotation** is signed with `sig1("federation-key-rotation", body)` by the *old* key. The
//! receiver accepts it only when the old key is the one it holds for that server, and the new
//! descriptor is for the same server, verifies under its own key and carries another key; it then
//! pins the new key. A **revocation** is signed with `sig1("federation-key-revocation", body)` by
//! the key it revokes (a thief can sign it too, which only revokes a key that is stolen anyway);
//! the receiver that holds that key stops trusting the server until it is paired again.
//!
//! Records are delivered over plain HTTP (`POST /fed/v1/keys`), not a session: after a rotation the
//! sessions of the new key are refused until the record is applied. Each server keeps the newest
//! record of each kind for each server and passes them on to its other peers, so a revocation
//! reaches peers the revoked server isn't paired with. Records are idempotent: applying one twice,
//! or one about a key that was already replaced, does nothing.

use crate::cbor::Value;
use crate::descriptor::SignedDescriptor;
use crate::error::{FedError, Result};
use crate::extra::PromotionMode;
use crate::identity::LocalIdentity;
use crate::ports::PeerState;
use crate::relay::LearnedKey;
use crate::replicate::{FedStore, Replica};
use crate::signed::Signed;
use crate::wire::server_id;
use kemlock_app::ports::StoreError;
use kemlock_crypto::sig::{self, SigPublicKey, SignerKey};
use kemlock_domain::ServerId;
use std::future::{Future, ready};

type R<T> = std::result::Result<T, StoreError>;

/// The record format version.
pub const VERSION: u64 = 1;
/// The `sig1` context of a rotation.
pub const ROTATION_CONTEXT: &str = "federation-key-rotation";
/// The `sig1` context of a revocation.
pub const REVOCATION_CONTEXT: &str = "federation-key-revocation";
/// The largest record accepted.
pub const MAX_RECORD: usize = 32 * 1024;

/// A rotation or a revocation of one server's identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRecord {
    Rotation {
        server: ServerId,
        /// The key that is replaced.
        old_key: Vec<u8>,
        /// The new descriptor, self-signed by the new key.
        new_descriptor: Vec<u8>,
        issued_at: u64,
    },
    Revocation {
        server: ServerId,
        /// The key that is revoked.
        key: Vec<u8>,
        issued_at: u64,
    },
}

impl KeyRecord {
    pub fn server(&self) -> ServerId {
        match self {
            KeyRecord::Rotation { server, .. } | KeyRecord::Revocation { server, .. } => *server,
        }
    }

    pub fn issued_at(&self) -> u64 {
        match self {
            KeyRecord::Rotation { issued_at, .. } | KeyRecord::Revocation { issued_at, .. } => {
                *issued_at
            }
        }
    }

    /// `"rotation"` or `"revocation"`.
    pub fn kind(&self) -> &'static str {
        match self {
            KeyRecord::Rotation { .. } => "rotation",
            KeyRecord::Revocation { .. } => "revocation",
        }
    }

    fn context(&self) -> &'static str {
        match self {
            KeyRecord::Rotation { .. } => ROTATION_CONTEXT,
            KeyRecord::Revocation { .. } => REVOCATION_CONTEXT,
        }
    }

    pub fn to_body(&self) -> Vec<u8> {
        let entries = match self {
            KeyRecord::Rotation {
                server,
                old_key,
                new_descriptor,
                issued_at,
            } => vec![
                (0, Value::Uint(VERSION)),
                (1, Value::Uint(1)),
                (2, Value::bytes(server.as_bytes())),
                (3, Value::bytes(old_key)),
                (4, Value::Uint(*issued_at)),
                (5, Value::bytes(new_descriptor)),
            ],
            KeyRecord::Revocation {
                server,
                key,
                issued_at,
            } => vec![
                (0, Value::Uint(VERSION)),
                (1, Value::Uint(2)),
                (2, Value::bytes(server.as_bytes())),
                (3, Value::bytes(key)),
                (4, Value::Uint(*issued_at)),
            ],
        };
        Value::map(entries).encode()
    }

    pub fn from_body(body: &[u8]) -> Result<KeyRecord> {
        let value = Value::decode(body)?;
        let f = value.as_fields()?;
        f.only(&[0, 1, 2, 3, 4, 5])?;
        if f.uint(0)? != VERSION {
            return Err(FedError::Malformed("unknown key record version"));
        }
        let key = f.bytes(3)?;
        if !sig::is_public_key_len(key.len()) {
            return Err(FedError::Malformed("an identity key has the wrong length"));
        }
        let server = server_id(f.fixed::<16>(2)?);
        let issued_at = f.uint(4)?;
        match f.uint(1)? {
            1 => Ok(KeyRecord::Rotation {
                server,
                old_key: key.to_vec(),
                new_descriptor: f.bytes(5)?.to_vec(),
                issued_at,
            }),
            2 => {
                if f.get(5).is_some() {
                    return Err(FedError::Malformed("a revocation carries no descriptor"));
                }
                Ok(KeyRecord::Revocation {
                    server,
                    key: key.to_vec(),
                    issued_at,
                })
            }
            _ => Err(FedError::Malformed("an unknown key record kind")),
        }
    }

    /// Signs the record: a rotation with the old key, a revocation with the revoked key.
    pub fn sign<K: SignerKey>(&self, key: &K) -> Result<Signed> {
        Signed::sign(key, self.context(), self.to_body())
    }
}

/// How long after a server's key was replaced a revocation signed by that old key still counts, in
/// seconds. A thief who rotates a stolen key away from its owner is answered by the owner's
/// revocation of that key; after this time the old key is forgotten, so a copy of it that leaks
/// much later can't revoke the server.
pub const PAST_KEY_REVOKES_SECS: u64 = 30 * 86_400;

/// An identity key a peer used before its current one, with when this server replaced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PastKey {
    pub key: Vec<u8>,
    /// Unix seconds.
    pub replaced_at: u64,
}

/// The addresses, operator and suites a peer's rotation brought, kept until this server's admin
/// approves them: a rotation is signed by a key that may be stolen, and the addresses decide where
/// this server connects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingAddresses {
    pub peer: ServerId,
    pub operator: String,
    pub addresses: Vec<String>,
    pub suites: Vec<String>,
    /// Unix seconds the rotation was applied.
    pub received_at: u64,
}

/// The most rotations held for one server. More are refused: a thief can't push the owner's out,
/// and an admin who sees several clears them and asks the owner to rotate again.
pub const MAX_HELD_ROTATIONS: usize = 8;

/// A rotation a peer signed that this server's admin has not confirmed. A rotation is signed by the
/// key it replaces, which may be stolen, so it pins nothing until the admin says it is the owner's
/// (unless this server is set to `auto`, as for promotions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRotation {
    pub server: ServerId,
    /// SHA-256 of the new identity key, in hex: what the admin compares with the peer's admin.
    pub fingerprint: String,
    /// Unix seconds the record says.
    pub issued_at: u64,
    /// Unix seconds this server received it.
    pub received_at: u64,
    /// The signed envelope.
    pub envelope: Vec<u8>,
}

/// What the console shows of a held rotation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldRotationView {
    pub server: ServerId,
    pub fingerprint: String,
    pub issued_at: u64,
    pub received_at: u64,
    pub operator: String,
    /// The addresses the new descriptor lists.
    pub addresses: Vec<String>,
}

/// The most records of one kind held for one server.
pub const MAX_KEPT_RECORDS: usize = 32;

/// Whether a record issued at `issued_at` is still kept beside one of the same server and kind
/// issued at `newest`: for as long as a rotation may be taken.
pub fn still_kept(issued_at: u64, newest: u64) -> bool {
    issued_at.saturating_add(crate::descriptor::VALIDITY_SECS) >= newest
}

/// A key record as stored, to pass on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredKeyRecord {
    pub server: ServerId,
    /// `"rotation"` or `"revocation"`.
    pub kind: String,
    /// Unix seconds.
    pub issued_at: u64,
    /// The signed envelope.
    pub envelope: Vec<u8>,
}

/// What federation needs from storage for key records. The defaults answer "nothing", so a store
/// that keeps none needs only an empty `impl`.
pub trait KeyStore: Send + Sync {
    /// Keeps the record unless a record of the same server and kind that is as new or newer is
    /// held. True when it was kept. The records it follows are kept too, while
    /// [`still_kept`] and at most [`MAX_KEPT_RECORDS`] of them: a peer that missed one rotation
    /// needs it before the next.
    fn put_key_record(&self, _record: &StoredKeyRecord) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Every record held.
    fn key_records(&self) -> impl Future<Output = R<Vec<StoredKeyRecord>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Replaces the identity key pinned for a peer. `NotFound` for an unknown peer.
    fn set_peer_identity(
        &self,
        _peer: ServerId,
        _key: &[u8],
    ) -> impl Future<Output = R<()>> + Send {
        ready(Err(StoreError::NotFound))
    }

    /// The keys a peer used before its current one, oldest first. Forgotten with the peer.
    fn past_keys(&self, _peer: ServerId) -> impl Future<Output = R<Vec<PastKey>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Adds a key the peer no longer uses.
    fn push_past_key(
        &self,
        _peer: ServerId,
        _key: &[u8],
        _replaced_at: u64,
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// Keeps (or replaces) the address change a rotation of `peer` brought, for its admin.
    fn put_pending_addresses(
        &self,
        _pending: &PendingAddresses,
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn pending_addresses(
        &self,
        _peer: ServerId,
    ) -> impl Future<Output = R<Option<PendingAddresses>>> + Send {
        ready(Ok(None))
    }

    /// Every address change waiting for the admin.
    fn list_pending_addresses(&self) -> impl Future<Output = R<Vec<PendingAddresses>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Drops the address change waiting for `peer`, if any.
    fn clear_pending_addresses(&self, _peer: ServerId) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    /// Follows the peer to the addresses the admin read in `pending`: its description is updated,
    /// the addresses are trusted and the waiting change is dropped, all in one, and only while
    /// `pending` is still what waits. False when it isn't.
    fn approve_pending_addresses(
        &self,
        pending: &PendingAddresses,
    ) -> impl Future<Output = R<bool>> + Send
    where
        Self: crate::extra::FedAdminRepo,
    {
        async move {
            if self.pending_addresses(pending.peer).await?.as_ref() != Some(pending) {
                return Ok(false);
            }
            self.update_peer_descriptor(
                pending.peer,
                &pending.operator,
                &pending.addresses,
                &pending.suites,
            )
            .await?;
            self.trust_addresses(pending.peer, &pending.addresses)
                .await?;
            self.clear_pending_addresses(pending.peer).await?;
            Ok(true)
        }
    }

    /// Keeps a rotation for the admin. True when it is held (a repeat of one already held is), false
    /// when [`MAX_HELD_ROTATIONS`] of that server already wait.
    fn put_held_rotation(&self, _held: &HeldRotation) -> impl Future<Output = R<bool>> + Send {
        ready(Ok(false))
    }

    /// Every rotation waiting for the admin, oldest first.
    fn held_rotations(&self) -> impl Future<Output = R<Vec<HeldRotation>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Drops every rotation held for `server`.
    fn drop_held_rotations(&self, _server: ServerId) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }
}

/// The next identity of this server: its new signing key is set aside and is not the one kept
/// until [`keep`](Self::keep), which comes after the record that announces it is stored.
pub struct Rotation {
    pub identity: LocalIdentity,
    keep: Box<dyn FnOnce() -> Result<()> + Send>,
    /// The name and the bytes of the file that keeps it, for the copy every replica takes.
    file: Option<(&'static str, Vec<u8>)>,
}

impl std::fmt::Debug for Rotation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rotation").finish_non_exhaustive()
    }
}

impl Rotation {
    pub fn new(
        identity: LocalIdentity,
        keep: impl FnOnce() -> Result<()> + Send + 'static,
    ) -> Rotation {
        Rotation {
            identity,
            keep: Box::new(keep),
            file: None,
        }
    }

    /// Names the sealed file the new key is kept in, so its shared copy is written with it.
    #[must_use]
    pub fn with_file(mut self, name: &'static str, bytes: Vec<u8>) -> Rotation {
        self.file = Some((name, bytes));
        self
    }

    /// Makes the new key the one kept, and hands the identity over.
    pub fn keep(self) -> Result<LocalIdentity> {
        (self.keep)()?;
        Ok(self.identity)
    }
}

/// Makes this server's next identity key and keeps it where the identity is kept. The server id and
/// the identity's addresses and operator stay; the signing key and the KEM keys are new.
pub trait IdentityRotator: Send + Sync {
    fn rotate(&self, current: &LocalIdentity, now: u64) -> Result<Rotation>;

    /// Makes a new KEM key and keeps it where the identity is kept. The identity key, the server id,
    /// the addresses and the operator stay, and the descriptor is signed afresh; the previous KEM
    /// key stays for the overlap so a hello addressed to it still opens.
    fn rotate_kem(&self, _current: &LocalIdentity, _now: u64) -> Result<LocalIdentity> {
        Err(FedError::Refused("this server can't replace its KEM key"))
    }

    /// Signs the descriptor afresh with `suites` (most preferred first) and keeps the choice where
    /// the identity is kept, so a restart doesn't undo it. Keys stay.
    fn set_suites(
        &self,
        _current: &LocalIdentity,
        _suites: &[crate::suite::Suite],
        _now: u64,
    ) -> Result<LocalIdentity> {
        Err(FedError::Refused("this server can't change its suites"))
    }

    /// When the current KEM key was made, Unix seconds, if the keeper knows.
    fn kem_made_at(&self) -> Option<u64> {
        None
    }
}

/// What accepting a record did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRecordOutcome {
    /// The record changed what this server trusts.
    Applied,
    /// It was already applied, or is about a key this server no longer holds.
    Known,
    /// A rotation: kept for the admin to confirm, and nothing is trusted that wasn't.
    Held,
}

/// Whether two address lists name the same places: ignoring order, case and a trailing slash.
fn same_addresses(a: &[String], b: &[String]) -> bool {
    let normal = |list: &[String]| {
        let mut out: Vec<String> = list
            .iter()
            .map(|s| s.trim().trim_end_matches('/').to_ascii_lowercase())
            .collect();
        out.sort();
        out.dedup();
        out
    };
    normal(a) == normal(b)
}

/// SHA-256 of an identity key, in lower-case hex.
pub fn fingerprint_of(key: &[u8]) -> String {
    use std::fmt::Write as _;
    crate::crypto::sha256(key)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

fn public_key(bytes: &[u8]) -> Result<SigPublicKey> {
    SigPublicKey::from_any_bytes(bytes)
        .map_err(|_| FedError::Malformed("an identity key is not valid"))
}

impl<S: FedStore> Replica<S> {
    /// Takes a signed key record, from a peer or relayed, and applies it. A record about a server
    /// this server holds no key for, about this server itself, from the future, or signed by a key
    /// other than the one held (or, for a revocation, one it replaced lately) is refused.
    ///
    /// - A **rotation** pins the new key and remembers the old one. The addresses, operator and
    ///   suites of the new descriptor take effect at once only when the addresses are the ones
    ///   already known; otherwise they wait for the admin ([`PendingAddresses`]), because a thief
    ///   holding the old key could otherwise send this server wherever it likes.
    /// - A **revocation** of the held key revokes the peer. So does one signed by a key this server
    ///   replaced in the last [`PAST_KEY_REVOKES_SECS`]: that is how the owner of a stolen key
    ///   answers a thief's rotation, and a rotation signed by a key that turned out stolen can't be
    ///   told from the thief's. The peer must be paired again.
    pub async fn accept_key_record(&self, envelope: &[u8], now: u64) -> Result<KeyRecordOutcome> {
        self.take_key_record(envelope, now, false).await
    }

    /// [`accept_key_record`](Self::accept_key_record); `confirmed` says the admin confirmed this
    /// rotation, so it is not held again.
    async fn take_key_record(
        &self,
        envelope: &[u8],
        now: u64,
        confirmed: bool,
    ) -> Result<KeyRecordOutcome> {
        if envelope.len() > MAX_RECORD {
            return Err(FedError::Malformed("a key record is too large"));
        }
        let signed = Signed::decode(envelope)?;
        let record = KeyRecord::from_body(&signed.body)?;
        if record.to_body() != signed.body {
            return Err(FedError::Invalid("the key record body is not canonical"));
        }
        // A record is as old as the key change it describes. A rotation older than a descriptor
        // lives carries a descriptor that has expired anyway.
        if record.issued_at() > now.saturating_add(crate::descriptor::SKEW_SECS) {
            return Err(FedError::Refused("a key record from the future"));
        }
        if matches!(record, KeyRecord::Rotation { .. })
            && record
                .issued_at()
                .saturating_add(crate::descriptor::VALIDITY_SECS)
                < now
        {
            return Err(FedError::Refused("a rotation too old to take"));
        }
        let server = record.server();
        if server == self.server_id() {
            return Err(FedError::Refused("a key record about this server"));
        }
        let peer = self.store.get_peer(server).await?;
        // A server we aren't paired with may be one whose key a peer vouched for (see `relay`).
        // It may be held for several vaults, as each vault's peers vouched for it.
        let learned: Vec<LearnedKey> = if peer.is_none() {
            self.store
                .learned_keys()
                .await?
                .into_iter()
                .filter(|l| l.server == server)
                .collect()
        } else {
            Vec::new()
        };
        // The keys held for the server: the pinned one for a peer, and for any other server each
        // distinct key some vault's peers vouched for (the vaults need not agree).
        let mut held_keys: Vec<Vec<u8>> = match &peer {
            Some(p) => vec![p.identity_key.clone()],
            None => Vec::new(),
        };
        for l in &learned {
            if !held_keys.contains(&l.key) {
                held_keys.push(l.key.clone());
            }
        }
        // The one the record is about, when we hold it: a record is checked against that key, so
        // a key another vault was told of can neither block it nor take its effect.
        let named = match &record {
            KeyRecord::Rotation { old_key, .. } => old_key,
            KeyRecord::Revocation { key, .. } => key,
        };
        let Some(held) = held_keys
            .iter()
            .find(|key| *key == named)
            .or_else(|| held_keys.first())
            .cloned()
        else {
            return Err(FedError::Refused(
                "a key record for a server we hold no key for",
            ));
        };
        let outcome = match &record {
            KeyRecord::Rotation {
                old_key,
                new_descriptor,
                ..
            } => {
                let new = SignedDescriptor::parse(new_descriptor)?;
                if *old_key != held {
                    // Already applied: a held key is the one the record introduces, or that key
                    // has been replaced since.
                    let replaced = peer.is_some()
                        && self.store.past_keys(server).await?.iter().any(|past| {
                            past.key.as_slice() == new.descriptor.identity_key.as_bytes()
                        });
                    return if replaced
                        || held_keys
                            .iter()
                            .any(|key| key.as_slice() == new.descriptor.identity_key.as_bytes())
                    {
                        Ok(KeyRecordOutcome::Known)
                    } else {
                        Err(FedError::Refused(
                            "the rotation is not from the key we hold",
                        ))
                    };
                }
                signed.verify(&public_key(&held)?, ROTATION_CONTEXT)?;
                let revoked = self.revoked_keys(server).await?;
                if revoked.iter().any(|key| {
                    *key == held || key.as_slice() == new.descriptor.identity_key.as_bytes()
                }) {
                    return Err(FedError::Refused(
                        "a rotation of a key that has been revoked",
                    ));
                }
                if new.descriptor.server != server {
                    return Err(FedError::Refused(
                        "the new descriptor is for another server",
                    ));
                }
                // Self-signed by the new key, and valid now.
                let new_key = new.descriptor.identity_key.clone();
                new.verify(now, Some(&new_key))?;
                if new.descriptor.identity_key.as_bytes() == held.as_slice() {
                    return Err(FedError::Refused("a rotation to the same key"));
                }
                // The old key signed it, and the old key may be stolen: a thief can make a new key
                // and sign both. Nothing is pinned until the admin says it is the owner's, unless
                // this server takes promotions at once too.
                if !confirmed && self.store.promotion_mode().await? == PromotionMode::Hold {
                    let kept = self
                        .store
                        .put_held_rotation(&HeldRotation {
                            server,
                            fingerprint: fingerprint_of(new.descriptor.identity_key.as_bytes()),
                            issued_at: record.issued_at(),
                            received_at: now,
                            envelope: envelope.to_vec(),
                        })
                        .await?;
                    if !kept {
                        return Err(FedError::Refused(
                            "too many rotations of this server wait for the admin",
                        ));
                    }
                    tracing::warn!(%server, "a peer rotated its identity key: held for the admin");
                    return Ok(KeyRecordOutcome::Held);
                }
                if let Some(known) = &peer {
                    self.store
                        .set_peer_identity(server, new.descriptor.identity_key.as_bytes())
                        .await?;
                    self.store.push_past_key(server, &held, now).await?;
                    let d = &new.descriptor;
                    if same_addresses(&d.addresses, &known.addresses) {
                        self.store
                            .update_peer_descriptor(server, &d.operator, &d.addresses, &d.suites)
                            .await?;
                        self.store.clear_pending_addresses(server).await?;
                    } else {
                        // The rotation moves the server: its admin decides whether to follow.
                        self.store
                            .put_pending_addresses(&PendingAddresses {
                                peer: server,
                                operator: d.operator.clone(),
                                addresses: d.addresses.clone(),
                                suites: d.suites.clone(),
                                received_at: now,
                            })
                            .await?;
                        tracing::warn!(%server, "a rotation brought other addresses: held for the admin");
                    }
                } else {
                    // Each vault's copy of the old key moves to the new one.
                    for vouched in learned.iter().filter(|l| l.key == held) {
                        self.store
                            .put_learned_key(&LearnedKey {
                                vault: vouched.vault,
                                server,
                                key: new.descriptor.identity_key.as_bytes().to_vec(),
                                via: vouched.via,
                                learned_at: now,
                            })
                            .await?;
                    }
                }
                tracing::info!(%server, "a server rotated its identity key");
                KeyRecordOutcome::Applied
            }
            KeyRecord::Revocation { key, .. } => {
                // The key that revokes: the held one, or a paired peer's earlier one, lately.
                let revoker = if *key == held {
                    Some(held.clone())
                } else if peer.is_some() {
                    self.store
                        .past_keys(server)
                        .await?
                        .into_iter()
                        .find(|past| {
                            past.key == *key
                                && now <= past.replaced_at.saturating_add(PAST_KEY_REVOKES_SECS)
                        })
                        .map(|past| past.key)
                } else {
                    None
                };
                let paired = peer.as_ref().is_some_and(|p| p.state == PeerState::Paired);
                let (revoker, waiting) = match revoker {
                    Some(revoker) => (revoker, false),
                    None => {
                        let replaced = peer.is_some()
                            && self
                                .store
                                .past_keys(server)
                                .await?
                                .iter()
                                .any(|past| past.key == *key);
                        if replaced || self.revoked_keys(server).await?.contains(key) {
                            return Ok(KeyRecordOutcome::Known);
                        }
                        // A key a rotation waiting here would pin: it may be stolen already. Any
                        // other key is refused rather than taken as known, so the sender offers
                        // the record again, after the rotation that brings the key.
                        if !self.held_new_keys(server).await?.contains(key) {
                            return Err(FedError::Refused(
                                "a revocation of a key this server does not hold",
                            ));
                        }
                        (key.clone(), true)
                    }
                };
                signed.verify(&public_key(&revoker)?, REVOCATION_CONTEXT)?;
                if waiting {
                    self.store.drop_held_rotations(server).await?;
                    if paired {
                        self.store
                            .set_peer_state(server, PeerState::Revoked)
                            .await?;
                        self.store.clear_pending_addresses(server).await?;
                    } else if !learned.is_empty() {
                        self.store.remove_learned_key(server, &held).await?;
                    }
                    tracing::warn!(%server, "a server revoked the key a waiting rotation would pin");
                    KeyRecordOutcome::Applied
                } else if paired && *key == held {
                    self.store
                        .set_peer_state(server, PeerState::Revoked)
                        .await?;
                    self.store.clear_pending_addresses(server).await?;
                    tracing::warn!(%server, "a peer revoked its identity key: it is no longer trusted");
                    KeyRecordOutcome::Applied
                } else if paired {
                    // Signed by a key this server replaced for the peer: the owner of a stolen
                    // key, or someone with a leaked old one. Nothing is deleted and nothing
                    // syncs until the admin decides.
                    self.store
                        .set_peer_state(server, PeerState::Contested)
                        .await?;
                    tracing::warn!(%server, "a key this server replaced for a peer says it was stolen: the peer is contested");
                    KeyRecordOutcome::Applied
                } else if !learned.is_empty() && *key == held {
                    // Only the copies of the revoked key: another vault's key for the server is
                    // not this record's to remove.
                    self.store.remove_learned_key(server, &held).await?;
                    tracing::warn!(%server, "a server revoked its identity key: its learned key was dropped");
                    KeyRecordOutcome::Applied
                } else {
                    KeyRecordOutcome::Known
                }
            }
        };
        self.store
            .put_key_record(&StoredKeyRecord {
                server,
                kind: record.kind().to_owned(),
                issued_at: record.issued_at(),
                envelope: envelope.to_vec(),
            })
            .await?;
        Ok(outcome)
    }

    /// The identity keys this server replaced by a rotation, each with when, as the rotation
    /// records it keeps say (the newest, and those before it for 37 days).
    pub(crate) async fn rotated_own_keys(&self) -> Result<Vec<(Vec<u8>, u64)>> {
        let me = self.server_id();
        Ok(self
            .store
            .key_records()
            .await?
            .into_iter()
            .filter(|r| r.server == me)
            .filter_map(|r| Signed::decode(&r.envelope).ok())
            .filter_map(|signed| match KeyRecord::from_body(&signed.body) {
                Ok(KeyRecord::Rotation {
                    old_key, issued_at, ..
                }) => Some((old_key, issued_at)),
                _ => None,
            })
            .collect())
    }

    /// The keys of `server` whose revocation this server holds.
    pub(crate) async fn revoked_keys(&self, server: ServerId) -> Result<Vec<Vec<u8>>> {
        Ok(self
            .store
            .key_records()
            .await?
            .into_iter()
            .filter(|r| r.server == server)
            .filter_map(|r| Signed::decode(&r.envelope).ok())
            .filter_map(|signed| match KeyRecord::from_body(&signed.body) {
                Ok(KeyRecord::Revocation { key, .. }) => Some(key),
                _ => None,
            })
            .collect())
    }

    /// The new keys of the rotations of `server` that wait for the admin.
    async fn held_new_keys(&self, server: ServerId) -> Result<Vec<Vec<u8>>> {
        Ok(self
            .store
            .held_rotations()
            .await?
            .into_iter()
            .filter(|held| held.server == server)
            .filter_map(|held| Signed::decode(&held.envelope).ok())
            .filter_map(|signed| match KeyRecord::from_body(&signed.body) {
                Ok(KeyRecord::Rotation { new_descriptor, .. }) => {
                    SignedDescriptor::parse(&new_descriptor).ok()
                }
                _ => None,
            })
            .map(|new| new.descriptor.identity_key.as_bytes().to_vec())
            .collect())
    }

    /// The rotations that wait for the admin to confirm.
    pub async fn held_rotations(&self) -> Result<Vec<HeldRotationView>> {
        let mut out = Vec::new();
        for held in self.store.held_rotations().await? {
            let Ok(signed) = Signed::decode(&held.envelope) else {
                continue;
            };
            let Ok(KeyRecord::Rotation { new_descriptor, .. }) = KeyRecord::from_body(&signed.body)
            else {
                continue;
            };
            let Ok(new) = SignedDescriptor::parse(&new_descriptor) else {
                continue;
            };
            out.push(HeldRotationView {
                server: held.server,
                fingerprint: held.fingerprint,
                issued_at: held.issued_at,
                received_at: held.received_at,
                operator: new.descriptor.operator.clone(),
                addresses: new.descriptor.addresses.clone(),
            });
        }
        Ok(out)
    }

    /// The admin confirms the rotation held for `server` (the one whose new key has `fingerprint`,
    /// or the only one that waits): the new key is pinned now, and the other rotations held for the
    /// server are dropped. `Refused` when none waits, or several do and none is named.
    pub async fn accept_held_rotation(
        &self,
        server: ServerId,
        fingerprint: Option<&str>,
        now: u64,
    ) -> Result<KeyRecordOutcome> {
        let mut waiting: Vec<HeldRotation> = self
            .store
            .held_rotations()
            .await?
            .into_iter()
            .filter(|h| h.server == server)
            .filter(|h| fingerprint.is_none_or(|f| h.fingerprint.eq_ignore_ascii_case(f)))
            .collect();
        if waiting.len() > 1 {
            return Err(FedError::Refused(
                "several rotations wait for this server: name the key",
            ));
        }
        let held = waiting
            .pop()
            .ok_or(FedError::Refused("no rotation waits for this server"))?;
        let outcome = self.take_key_record(&held.envelope, now, true).await?;
        self.store.drop_held_rotations(server).await?;
        Ok(outcome)
    }

    /// The admin refuses the rotations held for `server`: they are dropped and the key stays.
    pub async fn refuse_held_rotations(&self, server: ServerId) -> Result<()> {
        self.store.drop_held_rotations(server).await?;
        Ok(())
    }

    /// The address changes that came with rotations and wait for the admin.
    pub async fn pending_address_changes(&self) -> Result<Vec<PendingAddresses>> {
        Ok(self.store.list_pending_addresses().await?)
    }

    /// The admin accepts the address change that came with `peer`'s rotation: it takes effect now.
    /// `seen` is the addresses the admin was shown. `Refused` when none waits, or others do by now.
    pub async fn approve_address_change(&self, peer: ServerId, seen: &[String]) -> Result<()> {
        let pending = self
            .store
            .pending_addresses(peer)
            .await?
            .ok_or(FedError::Refused("no address change waits for this peer"))?;
        // A later rotation replaces what waits: only what the admin read is approved.
        if pending.addresses != seen || !self.store.approve_pending_addresses(&pending).await? {
            return Err(FedError::Refused(
                "other addresses wait now than the ones shown: look again",
            ));
        }
        Ok(())
    }

    /// The admin trusts a contested peer again (see [`PeerState::Contested`]): it syncs from the
    /// next visit. `Refused` when the peer isn't contested.
    pub async fn clear_contest(&self, peer: ServerId) -> Result<()> {
        let held = self
            .store
            .get_peer(peer)
            .await?
            .ok_or(FedError::UnknownPeer)?;
        if held.state != PeerState::Contested {
            return Err(FedError::Refused("this peer is not contested"));
        }
        self.store.set_peer_state(peer, PeerState::Paired).await?;
        Ok(())
    }

    /// The admin refuses the address change that came with `peer`'s rotation: the addresses this
    /// server knows stay. `Refused` when none waits.
    pub async fn refuse_address_change(&self, peer: ServerId) -> Result<()> {
        self.store
            .pending_addresses(peer)
            .await?
            .ok_or(FedError::Refused("no address change waits for this peer"))?;
        self.store.clear_pending_addresses(peer).await?;
        Ok(())
    }

    /// Replaces this server's identity with that of `rotation`, which has a new signing key, and
    /// makes the signed `record` (made with the old key) ready to deliver to the peers. The server
    /// id must not change. The record is stored before the new key is kept: a key no record
    /// announces is one no peer can accept.
    pub async fn install_rotated_identity(
        &self,
        rotation: Rotation,
        record: &KeyRecord,
        signed: Vec<u8>,
    ) -> Result<()> {
        if rotation.identity.server != self.server_id() || record.server() != self.server_id() {
            return Err(FedError::Invalid("a rotation keeps the server id"));
        }
        let stored = self
            .store
            .put_key_record(&StoredKeyRecord {
                server: record.server(),
                kind: record.kind().to_owned(),
                issued_at: record.issued_at(),
                envelope: signed,
            })
            .await?;
        if !stored {
            return Err(FedError::Refused(
                "a key record as new is kept already: was the server's clock set back?",
            ));
        }
        // Before the file, which a server stopped here takes from this copy at its next start: the
        // record that announces the key is stored, so the key must not be lost.
        if let Some((name, bytes)) = &rotation.file
            && let Err(error) = self.store.share_file(name, bytes).await
        {
            tracing::warn!(%error, "couldn't store the shared copy of the new identity key");
        }
        let identity = rotation.keep()?;
        self.set_identity(std::sync::Arc::new(identity));
        Ok(())
    }
}

/// The rotation record of a server whose identity `old` is replaced by `new`: the key it replaces,
/// the new descriptor, signed with the old key.
pub fn rotation_record(
    old: &LocalIdentity,
    new: &LocalIdentity,
    now: u64,
) -> Result<(KeyRecord, Signed)> {
    let record = KeyRecord::Rotation {
        server: old.server,
        old_key: old.public.as_bytes().to_vec(),
        new_descriptor: new.descriptor.to_bytes(),
        issued_at: now,
    };
    let signed = record.sign(&old.signing)?;
    Ok((record, signed))
}

/// The revocation record of the identity `old`, signed with its own key.
pub fn revocation_record(old: &LocalIdentity, now: u64) -> Result<(KeyRecord, Signed)> {
    let record = KeyRecord::Revocation {
        server: old.server,
        key: old.public.as_bytes().to_vec(),
        issued_at: now,
    };
    let signed = record.sign(&old.signing)?;
    Ok((record, signed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::SKEW_SECS;
    use crate::memory::MemoryStore;
    use crate::ports::PeerRepo;
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_domain::{Owner, UserId};
    use std::sync::Arc;

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn records_round_trip_and_refuse_nonsense() {
        let old = identity(1, NOW, &Suite::IMPLEMENTED);
        let new = identity(2, NOW, &Suite::IMPLEMENTED);
        let rotation = KeyRecord::Rotation {
            server: old.server,
            old_key: old.public.as_bytes().to_vec(),
            new_descriptor: new.descriptor.to_bytes(),
            issued_at: NOW,
        };
        let revocation = KeyRecord::Revocation {
            server: old.server,
            key: old.public.as_bytes().to_vec(),
            issued_at: NOW,
        };
        for record in [rotation.clone(), revocation.clone()] {
            assert_eq!(KeyRecord::from_body(&record.to_body()), Ok(record));
        }
        let mut longer = rotation.to_body();
        longer.push(0);
        assert!(KeyRecord::from_body(&longer).is_err());
        // A revocation that carries a descriptor, and a key of the wrong length.
        let mut value = Value::decode(&revocation.to_body()).expect("decode");
        if let Value::Map(entries) = &mut value {
            entries.push((5, Value::bytes(&[1])));
        }
        assert!(KeyRecord::from_body(&value.encode()).is_err());
        let short = KeyRecord::Revocation {
            server: old.server,
            key: vec![1; 10],
            issued_at: NOW,
        };
        assert!(KeyRecord::from_body(&short.to_body()).is_err());
    }

    struct Pair {
        /// The server whose key rotates, and the peer that pinned it.
        a: Replica<MemoryStore>,
        b: Replica<MemoryStore>,
        old: LocalIdentity,
    }

    async fn pair() -> Pair {
        let old = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(old.server), Arc::new(old.clone()));
        let b = Replica::new(MemoryStore::new(ib.server), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&old.descriptor, NOW).await.expect("pin");
        // Most of these tests are about what a rotation does once it is taken; a server that holds
        // rotations for its admin is the one `held_*` tests make.
        b.store.set_promotion_mode(PromotionMode::Auto);
        Pair { a, b, old }
    }

    async fn pair_that_holds() -> Pair {
        let p = pair().await;
        p.b.store.set_promotion_mode(PromotionMode::Hold);
        p
    }

    /// A new identity for the same server, with another signing key.
    fn next(old: &LocalIdentity, seed: u8) -> LocalIdentity {
        let fresh = identity(seed, NOW, &Suite::IMPLEMENTED);
        LocalIdentity::new(
            old.server,
            fresh.signing.clone(),
            fresh.kems.clone(),
            crate::identity::DescriptorParams {
                suites: Suite::IMPLEMENTED.to_vec(),
                addresses: old.descriptor.descriptor.addresses.clone(),
                operator: old.descriptor.descriptor.operator.clone(),
                not_before: NOW,
                not_after: NOW + crate::descriptor::VALIDITY_SECS,
            },
        )
        .expect("an identity")
    }

    #[tokio::test]
    async fn a_peer_takes_a_new_key_only_through_a_rotation_signed_by_the_old_one() {
        let p = pair().await;
        let new = next(&p.old, 5);
        assert_ne!(new.public, p.old.public);
        let (record, signed) = rotation_record(&p.old, &new, NOW).expect("a record");
        let envelope = signed.encode();

        // Signed by the new key (a thief that learned nothing), or by a third key: refused.
        let forged = record.sign(&new.signing).expect("sign").encode();
        assert!(p.b.accept_key_record(&forged, NOW).await.is_err());
        let stranger = identity(9, NOW, &Suite::IMPLEMENTED);
        let forged = record.sign(&stranger.signing).expect("sign").encode();
        assert!(p.b.accept_key_record(&forged, NOW).await.is_err());
        let held =
            p.b.store
                .get_peer(p.old.server)
                .await
                .expect("get")
                .expect("peer");
        assert_eq!(
            held.identity_key,
            p.old.public.as_bytes().to_vec(),
            "nothing changed"
        );

        // The real one is applied, once; a second time is a no-op.
        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        let held =
            p.b.store
                .get_peer(p.old.server)
                .await
                .expect("get")
                .expect("peer");
        assert_eq!(held.identity_key, new.public.as_bytes().to_vec());
        assert_eq!(held.state, PeerState::Paired);
        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Known)
        );
        // B keeps the record to pass on.
        let kept = p.b.store.key_records().await.expect("records");
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].kind, "rotation");
    }

    /// A new identity for the same server, with another signing key and these addresses.
    fn moved(old: &LocalIdentity, seed: u8, addresses: &[&str]) -> LocalIdentity {
        let fresh = identity(seed, NOW, &Suite::IMPLEMENTED);
        LocalIdentity::new(
            old.server,
            fresh.signing.clone(),
            fresh.kems.clone(),
            crate::identity::DescriptorParams {
                suites: Suite::IMPLEMENTED.to_vec(),
                addresses: addresses.iter().map(|a| (*a).to_owned()).collect(),
                operator: old.descriptor.descriptor.operator.clone(),
                not_before: NOW,
                not_after: NOW + crate::descriptor::VALIDITY_SECS,
            },
        )
        .expect("an identity")
    }

    async fn peer_of(p: &Pair) -> crate::ports::Peer {
        p.b.store
            .get_peer(p.old.server)
            .await
            .expect("get")
            .expect("peer")
    }

    #[tokio::test]
    async fn a_rotation_is_held_for_the_admin_and_pins_nothing_until_confirmed() {
        let p = pair_that_holds().await;
        let new = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        let envelope = rotation.encode();

        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Held)
        );
        // The old key is still the one pinned, and nothing is passed on.
        let kept = peer_of(&p).await;
        assert_eq!(kept.identity_key, p.old.public.as_bytes().to_vec());
        assert!(p.b.store.key_records().await.expect("records").is_empty());
        // The admin sees it, with the new key's fingerprint, and a repeat is not a second one.
        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Held)
        );
        let waiting = p.b.held_rotations().await.expect("list");
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].server, p.old.server);
        assert_eq!(
            waiting[0].fingerprint,
            fingerprint_of(new.public.as_bytes())
        );

        // Confirmed, it takes effect like any rotation, and the old key is remembered.
        assert_eq!(
            p.b.accept_held_rotation(p.old.server, None, NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert_eq!(
            peer_of(&p).await.identity_key,
            new.public.as_bytes().to_vec()
        );
        assert!(p.b.held_rotations().await.expect("list").is_empty());
        assert_eq!(
            p.b.store.past_keys(p.old.server).await.expect("past").len(),
            1
        );
        assert_eq!(p.b.store.key_records().await.expect("records").len(), 1);
    }

    #[tokio::test]
    async fn the_admin_names_which_of_several_held_rotations_is_the_owners() {
        let p = pair_that_holds().await;
        let owners = next(&p.old, 5);
        let thiefs = next(&p.old, 6);
        for new in [&thiefs, &owners] {
            let (_, rotation) = rotation_record(&p.old, new, NOW).expect("a record");
            assert_eq!(
                p.b.accept_key_record(&rotation.encode(), NOW).await,
                Ok(KeyRecordOutcome::Held)
            );
        }
        // Two wait: the admin has to say which.
        assert!(
            p.b.accept_held_rotation(p.old.server, None, NOW)
                .await
                .is_err()
        );
        assert_eq!(
            peer_of(&p).await.identity_key,
            p.old.public.as_bytes().to_vec()
        );
        let fingerprint = fingerprint_of(owners.public.as_bytes());
        assert_eq!(
            p.b.accept_held_rotation(p.old.server, Some(&fingerprint), NOW)
                .await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert_eq!(
            peer_of(&p).await.identity_key,
            owners.public.as_bytes().to_vec()
        );
        // The thief's is gone with it: it was signed by a key that was replaced.
        assert!(p.b.held_rotations().await.expect("list").is_empty());
    }

    #[tokio::test]
    async fn a_refused_rotation_is_dropped_and_a_revocation_still_counts_at_once() {
        let p = pair_that_holds().await;
        let thief = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &thief, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("held");
        p.b.refuse_held_rotations(p.old.server)
            .await
            .expect("refused");
        assert!(p.b.held_rotations().await.expect("list").is_empty());
        assert!(
            p.b.accept_held_rotation(p.old.server, None, NOW)
                .await
                .is_err()
        );
        assert_eq!(
            peer_of(&p).await.identity_key,
            p.old.public.as_bytes().to_vec()
        );
        // The owner's revocation of the stolen key was never in the way: the held key revokes.
        let (_, revocation) = revocation_record(&p.old, NOW).expect("a record");
        assert_eq!(
            p.b.accept_key_record(&revocation.encode(), NOW + 60).await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert_eq!(peer_of(&p).await.state, PeerState::Revoked);
    }

    /// A promotion that made `signer`'s server the home at `issued_at`, signed with its key.
    fn promoted(vault: Owner, signer: &LocalIdentity, from: ServerId, issued_at: u64) -> Vec<u8> {
        let record = crate::home::PromotionRecord {
            vault,
            epoch: 2,
            new_home: signer.server,
            previous_home: from,
            issued_at,
            replicas: vec![from],
        };
        record.sign(&signer.signing).expect("sign").encode()
    }

    /// The key each server of the pair gives for `record`, a promotion of `p.a`.
    async fn keys_given(p: &Pair, vault: Owner, record: &[u8]) -> [Option<Vec<u8>>; 2] {
        let mut keys = [None, None];
        for (server, given) in [&p.a, &p.b].into_iter().zip(&mut keys) {
            let (home, key) = server.promotion_signer(vault, record).await.expect("read");
            assert_eq!(home, p.old.server);
            *given = key;
        }
        keys
    }

    #[tokio::test]
    async fn a_key_rotated_before_a_move_was_confirmed_still_verifies_what_it_had_signed() {
        let p = pair().await;
        let vault = Owner::User(UserId::random());
        let from = p.b.server_id();
        let new = next(&p.old, 5);
        let (record, signed) = rotation_record(&p.old, &new, NOW + 1000).expect("a record");
        p.b.accept_key_record(&signed.encode(), NOW + 1000)
            .await
            .expect("the peer takes it");
        let keep = Rotation::new(new.clone(), || Ok(()));
        p.a.install_rotated_identity(keep, &record, signed.encode())
            .await
            .expect("the server takes it");

        let old = Some(p.old.public.as_bytes().to_vec());
        for issued_at in [NOW, NOW + 1000 + SKEW_SECS] {
            let before = promoted(vault, &p.old, from, issued_at);
            assert_eq!(
                keys_given(&p, vault, &before).await,
                [old.clone(), old.clone()]
            );
        }
        // Dated after the replacement, the old key signed nothing anyone takes.
        let late = promoted(vault, &p.old, from, NOW + 1001 + SKEW_SECS);
        assert_eq!(keys_given(&p, vault, &late).await, [None, None]);
        // The key in use verifies what it signs, whenever.
        let current = Some(new.public.as_bytes().to_vec());
        let now = promoted(vault, &new, from, NOW + 5000);
        assert_eq!(
            keys_given(&p, vault, &now).await,
            [current.clone(), current]
        );

        // The peer is then told the replaced key was stolen: nothing of this server's is given
        // while it is contested, and that key never again once the admin trusts the server.
        let before = promoted(vault, &p.old, from, NOW);
        let (_, revocation) = revocation_record(&p.old, NOW + 1100).expect("a record");
        p.b.accept_key_record(&revocation.encode(), NOW + 1100)
            .await
            .expect("taken");
        assert_eq!(peer_of(&p).await.state, PeerState::Contested);
        assert_eq!(keys_given(&p, vault, &before).await[1], None);
        assert_eq!(keys_given(&p, vault, &now).await[1], None);
        p.b.clear_contest(p.old.server)
            .await
            .expect("trusted again");
        assert_eq!(keys_given(&p, vault, &before).await[1], None);
        assert!(keys_given(&p, vault, &now).await[1].is_some());

        // A key the server revokes itself is given no more: it was revoked, not rotated.
        let next_key = next(&p.old, 6);
        let (record, signed) = revocation_record(&new, NOW + 6000).expect("a record");
        let keep = Rotation::new(next_key, || Ok(()));
        p.a.install_rotated_identity(keep, &record, signed.encode())
            .await
            .expect("revoked");
        assert_eq!(keys_given(&p, vault, &now).await[0], None);
    }

    #[tokio::test]
    async fn only_a_few_rotations_wait_for_one_server() {
        let p = pair_that_holds().await;
        for seed in 0..MAX_HELD_ROTATIONS {
            let new = next(&p.old, 20 + u8::try_from(seed).expect("small"));
            let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
            assert_eq!(
                p.b.accept_key_record(&rotation.encode(), NOW).await,
                Ok(KeyRecordOutcome::Held)
            );
        }
        let one_more = next(&p.old, 99);
        let (_, rotation) = rotation_record(&p.old, &one_more, NOW).expect("a record");
        assert!(
            p.b.accept_key_record(&rotation.encode(), NOW)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn a_rotation_that_moves_the_server_waits_for_the_admin_before_the_addresses_change() {
        let p = pair().await;
        let before = peer_of(&p).await;
        // A thief holding the old key rotates it to its own, and says it lives elsewhere.
        let thief = moved(&p.old, 5, &["https://thief.example.net"]);
        let (_, rotation) = rotation_record(&p.old, &thief, NOW).expect("a record");
        assert_eq!(
            p.b.accept_key_record(&rotation.encode(), NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        // The key is pinned (the rotation is signed by the held one), but this server still dials
        // the addresses it knew.
        let after = peer_of(&p).await;
        assert_eq!(after.identity_key, thief.public.as_bytes().to_vec());
        assert_eq!(after.addresses, before.addresses);
        let waiting = p.b.pending_address_changes().await.expect("list");
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].peer, p.old.server);
        assert_eq!(waiting[0].addresses, vec!["https://thief.example.net"]);

        // The admin refuses it: the addresses stay, nothing waits.
        p.b.refuse_address_change(p.old.server)
            .await
            .expect("refused");
        assert!(
            p.b.pending_address_changes()
                .await
                .expect("list")
                .is_empty()
        );
        assert_eq!(peer_of(&p).await.addresses, before.addresses);
        assert!(p.b.refuse_address_change(p.old.server).await.is_err());
        assert!(p.b.approve_address_change(p.old.server, &[]).await.is_err());
    }

    #[tokio::test]
    async fn a_new_key_is_not_kept_when_its_record_is_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let p = pair().await;
        let kept = Arc::new(AtomicUsize::new(0));
        let rotation = |identity: LocalIdentity| {
            let kept = kept.clone();
            Rotation::new(identity, move || {
                kept.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        };
        let first = next(&p.old, 5);
        let (record, signed) = rotation_record(&p.old, &first, NOW).expect("a record");
        p.a.install_rotated_identity(rotation(first.clone()), &record, signed.encode())
            .await
            .expect("installed");
        // A second change no newer than the one kept, as when the clock was set back.
        let second = next(&p.old, 6);
        let (record, signed) = rotation_record(&first, &second, NOW).expect("a record");
        assert!(matches!(
            p.a.install_rotated_identity(rotation(second), &record, signed.encode())
                .await,
            Err(FedError::Refused(_))
        ));
        assert_eq!(kept.load(Ordering::SeqCst), 1);
        assert_eq!(p.a.identity().public, first.public);
    }

    #[tokio::test]
    async fn the_shared_copy_of_a_new_key_is_written_before_the_key_is_kept() {
        let p = pair().await;
        let next = next(&p.old, 5);
        let (record, signed) = rotation_record(&p.old, &next, NOW).expect("a record");
        let store = p.a.store().clone();
        let rotation = Rotation::new(next, move || {
            // The copy is there already: a server stopped now takes it at its next start.
            assert_eq!(store.shared_file_of("identity"), Some(b"sealed".to_vec()));
            Ok(())
        })
        .with_file("identity", b"sealed".to_vec());
        p.a.install_rotated_identity(rotation, &record, signed.encode())
            .await
            .expect("installed");
    }

    #[tokio::test]
    async fn the_admin_can_follow_a_server_that_moved() {
        let p = pair().await;
        let moved_to = moved(&p.old, 5, &["https://new-home.example.org"]);
        let (_, rotation) = rotation_record(&p.old, &moved_to, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("rotated");
        assert_ne!(
            peer_of(&p).await.addresses,
            vec!["https://new-home.example.org".to_owned()]
        );
        // Not what was shown: nothing moves.
        let shown = vec!["https://new-home.example.org".to_owned()];
        assert!(
            p.b.approve_address_change(p.old.server, &["https://other.example.org".to_owned()])
                .await
                .is_err()
        );
        assert_ne!(peer_of(&p).await.addresses, shown);
        p.b.approve_address_change(p.old.server, &shown)
            .await
            .expect("approved");
        assert_eq!(
            peer_of(&p).await.addresses,
            vec!["https://new-home.example.org".to_owned()]
        );
        assert!(
            p.b.pending_address_changes()
                .await
                .expect("list")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn the_owners_revocation_of_a_stolen_key_still_counts_after_a_thief_rotated_it_away() {
        let p = pair().await;
        let thief = moved(&p.old, 5, &["https://thief.example.net"]);
        let (_, rotation) = rotation_record(&p.old, &thief, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("rotated");
        // The real operator, who still holds the old key, revokes it.
        let (_, revocation) = revocation_record(&p.old, NOW + 60).expect("a record");
        assert_eq!(
            p.b.accept_key_record(&revocation.encode(), NOW + 60).await,
            Ok(KeyRecordOutcome::Applied)
        );
        // Not revoked outright: the old key can't be told from a thief's, so the peer is contested,
        // with nothing deleted and nothing syncing, until the admin settles it.
        assert_eq!(peer_of(&p).await.state, PeerState::Contested);
        assert!(
            !p.b.peer_keys()
                .await
                .expect("keys")
                .contains_key(&p.old.server)
        );
        assert_eq!(
            p.b.pending_address_changes().await.expect("list").len(),
            1,
            "the thief's addresses still wait, unapplied"
        );
        assert!(p.b.clear_contest(p.old.server).await.is_ok());
        assert_eq!(peer_of(&p).await.state, PeerState::Paired);
        assert!(
            p.b.clear_contest(p.old.server).await.is_err(),
            "no longer contested"
        );

        // Someone who never held a key of the server can't revoke it this way.
        let p = pair().await;
        let thief = moved(&p.old, 5, &["https://thief.example.net"]);
        let (_, rotation) = rotation_record(&p.old, &thief, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("rotated");
        let stranger = identity(9, NOW, &Suite::IMPLEMENTED);
        let forged = KeyRecord::Revocation {
            server: p.old.server,
            key: p.old.public.as_bytes().to_vec(),
            issued_at: NOW + 60,
        }
        .sign(&stranger.signing)
        .expect("sign")
        .encode();
        assert!(p.b.accept_key_record(&forged, NOW + 60).await.is_err());
        assert_eq!(peer_of(&p).await.state, PeerState::Paired);
    }

    #[tokio::test]
    async fn an_old_key_revokes_nothing_once_the_window_has_passed() {
        let p = pair().await;
        let new = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("rotated");
        let later = NOW + PAST_KEY_REVOKES_SECS + 10;
        let (_, revocation) = revocation_record(&p.old, later).expect("a record");
        assert_eq!(
            p.b.accept_key_record(&revocation.encode(), later).await,
            Ok(KeyRecordOutcome::Known)
        );
        assert_eq!(peer_of(&p).await.state, PeerState::Paired);
        // A key this server never held, however it signs, revokes nothing.
        let stranger = identity(9, NOW, &Suite::IMPLEMENTED);
        let about_it = KeyRecord::Revocation {
            server: p.old.server,
            key: stranger.public.as_bytes().to_vec(),
            issued_at: NOW,
        }
        .sign(&stranger.signing)
        .expect("sign")
        .encode();
        // Not taken as known either: the sender keeps offering it.
        assert!(matches!(
            p.b.accept_key_record(&about_it, NOW).await,
            Err(FedError::Refused(_))
        ));
        assert_eq!(peer_of(&p).await.state, PeerState::Paired);
    }

    #[tokio::test]
    async fn a_revocation_of_the_key_a_waiting_rotation_brings_is_kept() {
        let p = pair_that_holds().await;
        let new = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        let (_, revocation) = revocation_record(&new, NOW + 1).expect("a record");
        // Before the rotation that brings the key, the sender has to come back.
        assert!(
            p.b.accept_key_record(&revocation.encode(), NOW + 1)
                .await
                .is_err()
        );
        assert_eq!(
            p.b.accept_key_record(&rotation.encode(), NOW + 1).await,
            Ok(KeyRecordOutcome::Held)
        );
        assert_eq!(
            p.b.accept_key_record(&revocation.encode(), NOW + 2).await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert!(p.b.held_rotations().await.expect("list").is_empty());
        assert_eq!(peer_of(&p).await.state, PeerState::Revoked);
        // The stolen key can't be brought back.
        assert!(
            p.b.accept_key_record(&rotation.encode(), NOW + 3)
                .await
                .is_err()
        );
        assert_eq!(
            peer_of(&p).await.identity_key,
            p.old.public.as_bytes().to_vec()
        );
    }

    #[tokio::test]
    async fn a_record_from_the_future_or_a_rotation_gone_stale_is_refused() {
        let p = pair().await;
        let new = next(&p.old, 5);
        let future = NOW + crate::descriptor::SKEW_SECS + 1;
        let (_, rotation) = rotation_record(&p.old, &new, future).expect("a record");
        assert!(matches!(
            p.b.accept_key_record(&rotation.encode(), NOW).await,
            Err(FedError::Refused(_))
        ));
        let (_, revocation) = revocation_record(&p.old, future).expect("a record");
        assert!(matches!(
            p.b.accept_key_record(&revocation.encode(), NOW).await,
            Err(FedError::Refused(_))
        ));
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        let stale = NOW + crate::descriptor::VALIDITY_SECS + 1;
        assert!(matches!(
            p.b.accept_key_record(&rotation.encode(), stale).await,
            Err(FedError::Refused(_))
        ));
        assert_eq!(
            peer_of(&p).await.identity_key,
            p.old.public.as_bytes().to_vec()
        );
    }

    #[tokio::test]
    async fn a_rotation_to_another_servers_descriptor_or_the_same_key_is_refused() {
        let p = pair().await;
        // A descriptor of another server.
        let other = identity(7, NOW, &Suite::IMPLEMENTED);
        let (_, signed) = rotation_record(&p.old, &other, NOW).expect("a record");
        assert!(p.b.accept_key_record(&signed.encode(), NOW).await.is_err());
        // The same key again.
        let (_, signed) = rotation_record(&p.old, &p.old, NOW).expect("a record");
        assert!(p.b.accept_key_record(&signed.encode(), NOW).await.is_err());
        // About this server itself, or a server nobody pinned.
        let new = next(&p.old, 5);
        let (_, signed) = rotation_record(&p.old, &new, NOW).expect("a record");
        assert!(p.a.accept_key_record(&signed.encode(), NOW).await.is_err());
        let c = Replica::new(
            MemoryStore::new(ServerId::random()),
            Arc::new(identity(3, NOW, &Suite::IMPLEMENTED)),
        );
        assert!(c.accept_key_record(&signed.encode(), NOW).await.is_err());
    }

    #[tokio::test]
    async fn a_revocation_stops_trusting_the_server_and_a_stale_one_does_nothing() {
        let p = pair().await;
        let (_, revocation) = revocation_record(&p.old, NOW).expect("a record");
        let envelope = revocation.encode();
        // A revocation signed by another key is refused.
        let stranger = identity(9, NOW, &Suite::IMPLEMENTED);
        let forged = KeyRecord::Revocation {
            server: p.old.server,
            key: p.old.public.as_bytes().to_vec(),
            issued_at: NOW,
        }
        .sign(&stranger.signing)
        .expect("sign")
        .encode();
        assert!(p.b.accept_key_record(&forged, NOW).await.is_err());
        assert_eq!(
            p.b.store
                .get_peer(p.old.server)
                .await
                .expect("get")
                .expect("peer")
                .state,
            PeerState::Paired
        );

        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert_eq!(
            p.b.store
                .get_peer(p.old.server)
                .await
                .expect("get")
                .expect("peer")
                .state,
            PeerState::Revoked
        );
        // No session is accepted from it now.
        assert!(
            !p.b.peer_keys()
                .await
                .expect("keys")
                .contains_key(&p.old.server)
        );
        assert_eq!(
            p.b.accept_key_record(&envelope, NOW).await,
            Ok(KeyRecordOutcome::Known)
        );
    }

    #[tokio::test]
    async fn a_revocation_by_the_replaced_key_counts_for_a_while() {
        let p = pair().await;
        let new = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        p.b.accept_key_record(&rotation.encode(), NOW)
            .await
            .expect("rotated");
        let (_, revocation) = revocation_record(&p.old, NOW + 1).expect("a record");
        assert_eq!(
            p.b.accept_key_record(&revocation.encode(), NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        assert_eq!(peer_of(&p).await.state, PeerState::Contested);
    }

    #[tokio::test]
    async fn a_learned_key_is_rotated_and_revoked_by_the_record_that_names_it() {
        use crate::relay::OriginKeys;
        use kemlock_domain::{Owner, UserId};
        let p = pair().await;
        let identity_c = identity(3, NOW, &Suite::IMPLEMENTED);
        let c = Replica::new(
            MemoryStore::new(identity_c.server),
            Arc::new(identity_c.clone()),
        );
        // This is about what a rotation does to the learned keys once it is taken; a server that
        // holds rotations for its admin (the default) keeps them aside and moves nothing.
        c.store.set_promotion_mode(PromotionMode::Auto);
        let (v1, v2) = (Owner::User(UserId::random()), Owner::User(UserId::random()));
        let bad = identity(8, NOW, &Suite::IMPLEMENTED)
            .public
            .as_bytes()
            .to_vec();
        let real = p.old.public.as_bytes().to_vec();
        let learn = |vault: Owner, key: &[u8]| LearnedKey {
            vault,
            server: p.old.server,
            key: key.to_vec(),
            via: p.b.server_id(),
            learned_at: NOW,
        };
        // One vault's peers vouched for a key that is not the server's own, and it is held first;
        // another vault's vouched for the real one.
        c.store
            .put_learned_key(&learn(v1, &bad))
            .await
            .expect("kept");
        c.store
            .put_learned_key(&learn(v2, &real))
            .await
            .expect("kept");

        // The server's rotation is checked against its own key: the first vault's key neither
        // blocks it nor moves with it.
        let new = next(&p.old, 5);
        let (_, rotation) = rotation_record(&p.old, &new, NOW).expect("a record");
        assert_eq!(
            c.accept_key_record(&rotation.encode(), NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        let held = c.store.learned_keys().await.expect("keys");
        assert_eq!(held.len(), 2);
        assert_eq!(held.iter().find(|l| l.vault == v1).expect("v1").key, bad);
        assert_eq!(
            held.iter().find(|l| l.vault == v2).expect("v2").key,
            new.public.as_bytes().to_vec()
        );

        // Its revocation by the new key removes that key's copies and no other vault's key.
        let (_, revocation) = revocation_record(&new, NOW).expect("a record");
        assert_eq!(
            c.accept_key_record(&revocation.encode(), NOW).await,
            Ok(KeyRecordOutcome::Applied)
        );
        let held = c.store.learned_keys().await.expect("keys");
        assert_eq!(held.len(), 1);
        assert_eq!(held[0].vault, v1);
        assert_eq!(held[0].key, bad);
    }

    #[tokio::test]
    async fn a_revocation_by_the_current_key_still_revokes_outright() {
        let p = pair().await;
        let (_, revocation) = revocation_record(&p.old, NOW).expect("a record");
        p.b.accept_key_record(&revocation.encode(), NOW)
            .await
            .expect("revoked");
        assert_eq!(peer_of(&p).await.state, PeerState::Revoked);
        assert!(p.b.clear_contest(p.old.server).await.is_err());
    }
}
