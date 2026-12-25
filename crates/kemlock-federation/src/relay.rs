//! Relaying changes across a chain of pairings.
//!
//! "A vault's home and replicas only need to form a connected chain of pairings, because each
//! change carries its origin id and servers pass on the changes of vaults they hold." A server
//! that is paired only with the next one in the chain still has to check the origin signature of a
//! change made by a server it never paired with, so it needs that server's identity key.
//!
//! It learns it from a peer that holds the vault. [`Request::OriginKeys`] asks a peer for the
//! identity keys of the other servers in a vault's set; the peer answers with one **attestation**
//! for each key it holds (pinned at pairing, or learned itself): an envelope signed with
//! `sig1("federation-key-attestation", body)` by the peer's identity key.
//!
//! | Key | Field |
//! | --- | --- |
//! | 0 | version `1` |
//! | 1 | vault (an owner, 17 bytes) |
//! | 2 | server id: the server whose key it is |
//! | 3 | its identity key, 1984 bytes |
//! | 4 | attester: the server that signs, the peer that answers |
//! | 5 | issued at, Unix seconds |
//!
//! The receiver trusts the attester as it trusts the chain's pairings: it checks the signature
//! under the key it pinned for the attester, that the attester is the peer that answered, that the
//! record is for this vault and names a server in the vault's set, and that it isn't about this
//! server. A key learned this way is kept (`learned_keys`, one for each vault and server) and used
//! only to verify records of that vault from servers it isn't directly paired with: a key from
//! pairing always wins, a key learned for a vault is never replaced by a later attestation (from
//! the attester or any other), and only a revocation or rotation of the server's own key (see
//! [`crate::keyrecs`]) updates or drops it. A change from an origin that is neither paired nor
//! in the vault's set is refused whatever key signed it.

use crate::cbor::Value;
use crate::descriptor::SKEW_SECS;
use crate::error::{FedError, Result};
use crate::home::{MAX_HOME_HISTORY, MAX_REPLICAS};
use crate::message::{Request, Response};
use crate::ports::PeerState;
use crate::replicate::{Channel, FedStore, Replica};
use crate::session::unix_now;
use crate::signed::Signed;
use crate::wire::{owner, server_id};
use kemlock_app::ports::StoreError;
use kemlock_crypto::sig::{self, SigPublicKey, SignerKey};
#[cfg(test)]
use kemlock_crypto::sig1;
use kemlock_domain::{Owner, ServerId};
use std::collections::{HashMap, HashSet};
use std::future::{Future, ready};

type R<T> = std::result::Result<T, StoreError>;

/// The attestation format version.
pub const VERSION: u64 = 1;
/// The `sig1` context of an attestation.
pub const CONTEXT: &str = "federation-key-attestation";

/// The identity key of a server this server isn't paired with, as a peer vouched for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LearnedKey {
    /// The vault whose peer vouched for it: the key is used for this vault's changes only.
    pub vault: Owner,
    pub server: ServerId,
    /// A `sig1` public key.
    pub key: Vec<u8>,
    /// The peer that vouched for it.
    pub via: ServerId,
    /// Unix seconds.
    pub learned_at: u64,
}

/// What federation needs from storage to keep learned keys. The defaults keep nothing.
pub trait OriginKeys: Send + Sync {
    /// Keeps the key, replacing one held for the same vault and server.
    fn put_learned_key(&self, _key: &LearnedKey) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }

    fn learned_keys(&self) -> impl Future<Output = R<Vec<LearnedKey>>> + Send {
        ready(Ok(Vec::new()))
    }

    /// Drops the copies of `key` held for `server`, in every vault; its other keys stay.
    fn remove_learned_key(
        &self,
        _server: ServerId,
        _key: &[u8],
    ) -> impl Future<Output = R<()>> + Send {
        ready(Ok(()))
    }
}

/// One server's key, as an attester signs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub vault: Owner,
    pub server: ServerId,
    pub key: Vec<u8>,
    pub attester: ServerId,
    pub issued_at: u64,
}

impl Attestation {
    pub fn to_body(&self) -> Vec<u8> {
        Value::map(vec![
            (0, Value::Uint(VERSION)),
            (1, Value::bytes(&self.vault.to_bytes())),
            (2, Value::bytes(self.server.as_bytes())),
            (3, Value::bytes(&self.key)),
            (4, Value::bytes(self.attester.as_bytes())),
            (5, Value::Uint(self.issued_at)),
        ])
        .encode()
    }

    pub fn from_body(body: &[u8]) -> Result<Attestation> {
        let value = Value::decode(body)?;
        let f = value.as_fields()?;
        f.only(&[0, 1, 2, 3, 4, 5])?;
        if f.uint(0)? != VERSION {
            return Err(FedError::Malformed("unknown attestation version"));
        }
        let key = f.bytes(3)?;
        if !sig::is_public_key_len(key.len()) {
            return Err(FedError::Malformed("an identity key has the wrong length"));
        }
        Ok(Attestation {
            vault: owner(f.fixed::<17>(1)?)?,
            server: server_id(f.fixed::<16>(2)?),
            key: key.to_vec(),
            attester: server_id(f.fixed::<16>(4)?),
            issued_at: f.uint(5)?,
        })
    }

    pub fn sign<K: SignerKey>(&self, key: &K) -> Result<Signed> {
        Signed::sign(key, CONTEXT, self.to_body())
    }
}

impl<S: FedStore> Replica<S> {
    /// The identity key this server holds for `server`: pinned at pairing, or else learned for
    /// `vault`.
    pub(crate) async fn known_key(
        &self,
        vault: Owner,
        server: ServerId,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(peer) = self.store.get_peer(server).await? {
            return Ok(Some(peer.identity_key));
        }
        Ok(self
            .store
            .learned_keys()
            .await?
            .into_iter()
            .find(|l| l.vault == vault && l.server == server)
            .map(|l| l.key))
    }

    /// Before a paired server is forgotten: keeps its key for the vaults it served, so what it
    /// wrote there can still be checked and vouched for. A revoked or contested one leaves none:
    /// its key may sign anything, and an attestation has no way to say "only what was written
    /// before". A server added later leaves its items out and tells its admin how many.
    pub(crate) async fn keep_former_key(&self, server: ServerId) -> Result<()> {
        let Some(held) = self.store.get_peer(server).await? else {
            return Ok(());
        };
        if held.state != PeerState::Paired {
            return Ok(());
        }
        let via = self.server_id();
        let learned_at = unix_now();
        for vault in self.store.list_vaults().await? {
            if vault.holds(server) || vault.home_history.iter().any(|(_, s)| *s == server) {
                self.store
                    .put_learned_key(&LearnedKey {
                        vault: vault.owner,
                        server,
                        key: held.identity_key.clone(),
                        via,
                        learned_at,
                    })
                    .await?;
            }
        }
        Ok(())
    }

    /// Answers a request for the keys of a vault's set: one attestation for each server of it, other
    /// than the requester and this server, whose key this server holds. The vault's home also
    /// vouches for the servers that have left the set (its former homes and the origins of the
    /// items it holds), so a replica added later can check what they wrote.
    pub(crate) async fn serve_origin_keys(&self, peer: ServerId, vault: Owner) -> Result<Response> {
        let settings = self.authorize(peer, vault).await?;
        let me = self.server_id();
        let now = unix_now();
        let mut records = Vec::new();
        let mut servers = settings.order();
        if settings.home == me {
            let former = settings.home_history.iter().map(|(_, server)| *server);
            let origins = self.store.latest(vault).await?;
            for server in former.chain(origins.iter().map(|(origin, _)| origin)) {
                if !servers.contains(&server) {
                    servers.push(server);
                }
            }
        }
        for server in servers {
            // A requester reads no more than this many.
            if records.len() >= MAX_REPLICAS {
                break;
            }
            if server == me || server == peer {
                continue;
            }
            // A server that was paired and then revoked is not vouched for.
            if let Some(held) = self.store.get_peer(server).await?
                && held.state != PeerState::Paired
            {
                continue;
            }
            let Some(key) = self.known_key(vault, server).await? else {
                continue;
            };
            let attestation = Attestation {
                vault,
                server,
                key,
                attester: me,
                issued_at: now,
            };
            records.push(attestation.sign(&self.identity().signing)?.encode());
        }
        Ok(Response::OriginKeys { vault, records })
    }

    /// Asks `peer` for the keys of the other servers that hold `vault` and keeps those this server
    /// doesn't hold already. Returns how many were new.
    pub async fn learn_origin_keys<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<usize> {
        let settings = self.authorize(peer, vault).await?;
        let response = channel.call(&Request::OriginKeys { vault }).await?;
        let records = match response {
            Response::OriginKeys { vault: v, records } if v == vault => records,
            Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
            _ => return Err(FedError::Malformed("an unexpected response to origin keys")),
        };
        let keys = self.peer_keys().await?;
        let attester_key = keys.get(&peer).ok_or(FedError::UnknownPeer)?;
        let me = self.server_id();
        let now = unix_now();
        let learned = self.store.learned_keys().await?;
        let mut new = 0;
        // Servers the home vouches for that have left the set.
        let mut former = Vec::new();
        for envelope in records {
            let signed = Signed::decode(&envelope)?;
            let a = Attestation::from_body(&signed.body)?;
            if a.to_body() != signed.body {
                return Err(FedError::Invalid("an attestation is not canonical"));
            }
            signed.verify(attester_key, CONTEXT)?;
            if a.attester != peer || a.vault != vault {
                return Err(FedError::Invalid(
                    "an attestation is not from this peer for this vault",
                ));
            }
            if a.server == me {
                continue;
            }
            if !settings.holds(a.server) {
                // Only the home says who wrote here before.
                if peer != settings.home {
                    continue;
                }
                if !settings.home_history.iter().any(|(_, s)| *s == a.server) {
                    former.push(a.server);
                }
            }
            // A key from pairing always wins.
            if let Some(direct) = self.store.get_peer(a.server).await? {
                if direct.identity_key != a.key {
                    tracing::warn!(
                        server = %a.server,
                        via = %peer,
                        "a peer vouched for a key other than the one pinned at pairing: ignored"
                    );
                }
                continue;
            }
            if SigPublicKey::from_any_bytes(&a.key).is_err() {
                return Err(FedError::Malformed("an attested key is not valid"));
            }
            // A key learned for this vault stays: a peer, the one that vouched for it or another,
            // can't replace it by vouching again. A rotation or revocation signed by the server's
            // own key does (see `keyrecs`).
            if let Some(held) = learned
                .iter()
                .find(|l| l.vault == vault && l.server == a.server)
            {
                if held.key != a.key {
                    tracing::warn!(
                        server = %a.server,
                        via = %peer,
                        "a peer vouched for another key than the one learned for this vault: the first is kept"
                    );
                }
                continue;
            }
            self.store
                .put_learned_key(&LearnedKey {
                    vault,
                    server: a.server,
                    key: a.key,
                    via: peer,
                    learned_at: now,
                })
                .await?;
            new += 1;
        }
        // Written over what is there, again when something else wrote between: these former
        // servers are not learned a second time.
        for _ in 0..3 {
            if former.is_empty() {
                break;
            }
            let Some(read) = self.store.get_vault(vault).await? else {
                break;
            };
            // Under epoch 0, which no server was the home of.
            let mut held = read.clone();
            for server in &former {
                if held.home_history.len() < MAX_HOME_HISTORY {
                    held.home_history.insert(0, (0, *server));
                }
            }
            if self.store.replace_vault(Some(&read), &held).await? {
                break;
            }
        }
        Ok(new)
    }

    /// The server a promotion made `vault`'s home, and the identity key that verifies the record
    /// when this server holds one: the one in use (its own, a paired peer's, or one it learned for
    /// this vault), or one replaced by a rotation on record here, for a record dated up to the
    /// replacement plus the clock skew, as for changes. A key whose revocation is held is never
    /// given, nor any key of a revoked or contested peer. A client is given no other key to check
    /// the record with.
    pub async fn promotion_signer(
        &self,
        vault: Owner,
        record: &[u8],
    ) -> Result<(ServerId, Option<Vec<u8>>)> {
        let promotion = crate::home::peek_promotion(record)?;
        let new_home = promotion.new_home;
        // The keys that may have signed it, each with when it was replaced: `None` for one in use.
        let mut held: Vec<(Vec<u8>, Option<u64>)> = Vec::new();
        if new_home == self.server_id() {
            held.push((self.identity().public.as_bytes().to_vec(), None));
            let rotated = self.rotated_own_keys().await?;
            held.extend(rotated.into_iter().map(|(key, at)| (key, Some(at))));
        } else if let Some(peer) = self.store.get_peer(new_home).await? {
            if peer.state == PeerState::Paired {
                held.push((peer.identity_key, None));
                let past = self.store.past_keys(new_home).await?;
                held.extend(past.into_iter().map(|p| (p.key, Some(p.replaced_at))));
            }
        } else {
            let learned = self.store.learned_keys().await?;
            held.extend(
                learned
                    .into_iter()
                    .filter(|l| l.vault == vault && l.server == new_home)
                    .map(|l| (l.key, None)),
            );
        }
        let revoked = self.revoked_keys(new_home).await?;
        let verifies = |bytes: &[u8]| {
            SigPublicKey::from_any_bytes(bytes).is_ok_and(|key| {
                crate::home::open_promotion(record, &HashMap::from([(new_home, key)])).is_ok()
            })
        };
        let verified = held.into_iter().find(|(key, replaced_at)| {
            replaced_at.is_none_or(|at| promotion.issued_at <= at.saturating_add(SKEW_SECS))
                && !revoked.contains(key)
                && verifies(key)
        });
        Ok((new_home, verified.map(|(key, _)| key)))
    }

    /// The keys that may sign the changes this server accepts for `vault`: those of the peers it is
    /// paired with, those it learned for this vault for servers it isn't paired with, and its own,
    /// since its own changes come back through relays. A peer that was revoked, or that is known at
    /// all, is not replaced by a learned key.
    pub(crate) async fn directory(&self, vault: Owner) -> Result<HashMap<ServerId, SigPublicKey>> {
        Ok(self.directory_with_pinned(vault).await?.0)
    }

    /// Like [`Self::directory`], and also the set of servers whose keys are directly trusted
    /// (pinned at pairing, or this server's own) rather than learned from a peer's attestation.
    pub(crate) async fn directory_with_pinned(
        &self,
        vault: Owner,
    ) -> Result<(HashMap<ServerId, SigPublicKey>, HashSet<ServerId>)> {
        let mut keys = HashMap::new();
        let mut pinned = HashSet::new();
        let peers = self.store.list_peers().await?;
        for learned in self.store.learned_keys().await? {
            if learned.vault == vault
                && peers.iter().all(|p| p.id != learned.server)
                && let Ok(key) = SigPublicKey::from_any_bytes(&learned.key)
            {
                keys.insert(learned.server, key);
            }
        }
        for peer in peers {
            if peer.state == PeerState::Paired {
                keys.insert(peer.id, peer.key()?);
                pinned.insert(peer.id);
            }
        }
        let me = self.server_id();
        keys.insert(me, self.identity().public.clone());
        pinned.insert(me);
        Ok((keys, pinned))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryStore;
    use crate::ports::{PeerRepo, ReplicaStore, VaultRepo};
    use crate::suite::Suite;
    use crate::testing::{draft, identity};
    use kemlock_domain::{ItemId, UserId};
    use std::sync::Arc;

    const NOW: u64 = 1_800_000_000;

    struct Direct<'a> {
        remote: &'a Replica<MemoryStore>,
        caller: ServerId,
    }

    impl Channel for Direct<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            Ok(self
                .remote
                .serve(self.caller, request, unix_now())
                .await
                .response)
        }
    }

    /// A chain a - b - c: b is the home, paired with both; a and c never paired.
    struct Chain {
        a: Replica<MemoryStore>,
        b: Replica<MemoryStore>,
        c: Replica<MemoryStore>,
        vault: Owner,
    }

    async fn chain() -> Chain {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let ic = identity(3, NOW, &Suite::IMPLEMENTED);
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
        Chain { a, b, c, vault }
    }

    #[tokio::test]
    async fn a_promotion_is_given_with_the_key_that_verifies_it_while_that_key_is_held() {
        let t = chain().await;
        let a = t.a.server_id();
        let record = crate::home::PromotionRecord {
            vault: t.vault,
            epoch: 2,
            new_home: a,
            previous_home: t.b.server_id(),
            issued_at: NOW,
            replicas: vec![t.b.server_id()],
        };
        let envelope = record.sign(&t.a.identity().signing).expect("sign").encode();
        let key = t.a.identity().public.as_bytes().to_vec();
        // Its own, and a peer's.
        for server in [&t.a, &t.b] {
            assert_eq!(
                server.promotion_signer(t.vault, &envelope).await,
                Ok((a, Some(key.clone())))
            );
        }
        // C never paired with A.
        assert_eq!(
            t.c.promotion_signer(t.vault, &envelope).await,
            Ok((a, None))
        );
        // A key that doesn't verify the record is not given for it.
        let forged = record.sign(&t.b.identity().signing).expect("sign").encode();
        assert_eq!(t.b.promotion_signer(t.vault, &forged).await, Ok((a, None)));
        // A peer that is revoked or contested keeps its row and key, which check nothing, as they
        // check no change. Trusted again, the key is given again; a removed peer leaves neither.
        for state in [PeerState::Revoked, PeerState::Contested] {
            t.b.store.set_peer_state(a, state).await.expect("state");
            assert_eq!(
                t.b.promotion_signer(t.vault, &envelope).await,
                Ok((a, None))
            );
        }
        t.b.store
            .set_peer_state(a, PeerState::Paired)
            .await
            .expect("paired");
        assert_eq!(
            t.b.promotion_signer(t.vault, &envelope).await,
            Ok((a, Some(key)))
        );
        t.b.store.remove_peer(a).await.expect("removed");
        assert_eq!(
            t.b.promotion_signer(t.vault, &envelope).await,
            Ok((a, None))
        );
    }

    #[test]
    fn an_attestation_round_trips_signed() {
        let a = Attestation {
            vault: Owner::User(UserId::random()),
            server: ServerId::random(),
            key: vec![7; sig1::PUBLIC_KEY_LEN],
            attester: ServerId::random(),
            issued_at: NOW,
        };
        assert_eq!(Attestation::from_body(&a.to_body()), Ok(a.clone()));
        let key = sig1::SigningKey::from_bytes(&[4; 64]);
        let public = crate::crypto::sign_public(&key).expect("public");
        a.sign(&key)
            .expect("sign")
            .verify(&public, CONTEXT)
            .expect("verifies");
        let mut short = a.clone();
        short.key = vec![1; 10];
        assert!(Attestation::from_body(&short.to_body()).is_err());
    }

    #[tokio::test]
    async fn a_change_from_a_server_never_paired_arrives_through_the_peer_between() {
        let t = chain().await;
        let item = ItemId::random();
        t.a.store
            .put(draft(item, t.vault, None, 1, 1_000))
            .expect("a write at A");
        // B takes A's change: it is paired with A.
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        t.b.pull(&mut from_a, t.a.server_id(), t.vault)
            .await
            .expect("pull");
        assert!(t.b.store.get(item).is_some());

        // C has no key for A, so it can't take A's change from B. The record is left out and
        // counted (and asked for again, since A's key may still arrive), and the pull goes on:
        // one record nobody can check must not hold the cursor.
        let mut from_b = Direct {
            remote: &t.b,
            caller: t.c.server_id(),
        };
        let first =
            t.c.pull(&mut from_b, t.b.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!(
            (
                first.counts.applied,
                first.counts.refused,
                first.counts.retry
            ),
            (0, 1, 1)
        );
        assert_eq!(first.counts.unverified, 1);
        assert!(t.c.store.get(item).is_none());

        // It learns A's key from B, which vouches for it, and then it can.
        assert_eq!(
            t.c.learn_origin_keys(&mut from_b, t.b.server_id(), t.vault)
                .await,
            Ok(1)
        );
        assert_eq!(
            t.c.learn_origin_keys(&mut from_b, t.b.server_id(), t.vault)
                .await,
            Ok(0),
            "once"
        );
        // The first pull moved the cursor past the record, so the comparison (which a pull that
        // asked for a retry triggers at once) fetches it again.
        let report =
            t.c.reconcile(&mut from_b, t.b.server_id(), t.vault)
                .await
                .expect("reconcile");
        assert_eq!(report.fetched.applied, 1);
        assert!(t.c.store.get(item).is_some());
        // The change is still A's: signed by A, with A as its origin.
        assert_eq!(
            t.c.store.get(item).expect("the item").change.origin,
            t.a.server_id()
        );
        // A key learned is not a pairing: C still has one peer.
        assert_eq!(t.c.store.list_peers().await.expect("peers").len(), 1);
    }

    #[tokio::test]
    async fn a_forged_change_in_the_name_of_a_learned_origin_is_still_refused() {
        let t = chain().await;
        let mut from_b = Direct {
            remote: &t.b,
            caller: t.c.server_id(),
        };
        t.c.learn_origin_keys(&mut from_b, t.b.server_id(), t.vault)
            .await
            .expect("learned");
        // B holds a change that claims A as its origin but is signed with B's own key.
        let item = ItemId::random();
        t.b.store
            .put(draft(item, t.vault, None, 1, 1_000))
            .expect("a write at B");
        let stored =
            t.b.store
                .export_since(t.vault, &kemlock_domain::VersionVector::new(), 10)
                .await
                .expect("export");
        let mut record = crate::change::ChangeRecord::from_item(&stored.entries[0].item, vec![]);
        record.change.origin = t.a.server_id();
        let forged = record.sign(&t.b.identity().signing).expect("sign").encode();
        assert!(
            crate::change::open(&forged, &t.c.directory(t.vault).await.expect("keys")).is_err()
        );
    }

    #[tokio::test]
    async fn an_origin_outside_the_vaults_set_is_refused_even_with_a_key_someone_vouched_for() {
        let t = chain().await;
        let outsider = identity(5, NOW, &Suite::IMPLEMENTED);
        let stranger = Replica::new(
            MemoryStore::new(outsider.server),
            Arc::new(outsider.clone()),
        );
        let item = ItemId::random();
        stranger
            .store
            .put(draft(item, t.vault, None, 1, 1_000))
            .expect("a write");
        let stored = stranger
            .store
            .export_since(t.vault, &kemlock_domain::VersionVector::new(), 10)
            .await
            .expect("export");
        let record = crate::change::ChangeRecord::from_item(&stored.entries[0].item, vec![]);
        let envelope = record.sign(&outsider.signing).expect("sign").encode();
        t.c.store
            .put_learned_key(&LearnedKey {
                vault: t.vault,
                server: outsider.server,
                key: outsider.public.as_bytes().to_vec(),
                via: t.b.server_id(),
                learned_at: NOW,
            })
            .await
            .expect("kept");
        // Left out and counted: the records around it still apply.
        let counts =
            t.c.apply_envelopes(t.b.server_id(), t.vault, &[envelope])
                .await
                .expect("the batch goes on");
        assert_eq!((counts.applied, counts.refused), (0, 1));
        assert!(t.c.store.get(item).is_none());
    }

    #[tokio::test]
    async fn a_server_added_after_the_home_left_learns_what_the_old_one_wrote() {
        let t = chain().await;
        // A writes, and B, the home, takes it.
        let item = ItemId::random();
        t.a.store
            .put(draft(item, t.vault, None, 1, 1_000))
            .expect("a write at A");
        let mut from_a = Direct {
            remote: &t.a,
            caller: t.b.server_id(),
        };
        t.b.pull(&mut from_a, t.a.server_id(), t.vault)
            .await
            .expect("pull");
        // A unpairs B: B keeps A's key for the vault as it forgets the peer.
        let notice = crate::forget::ForgetNotice {
            from: t.a.server_id(),
            to: t.b.server_id(),
            issued_at: NOW,
        }
        .sign(&t.a.identity().signing)
        .expect("signed")
        .encode();
        t.b.receive_forget(t.a.server_id(), &notice, NOW)
            .await
            .expect("forgotten");
        for server in [&t.b, &t.c] {
            let mut vault = server
                .store
                .get_vault(t.vault)
                .await
                .expect("read")
                .expect("federated");
            vault.replicas.retain(|r| *r != t.a.server_id());
            server.store.put_vault(&vault).await.expect("written");
        }
        assert_eq!(t.b.store.get_peer(t.a.server_id()).await, Ok(None));

        let mut from_b = Direct {
            remote: &t.b,
            caller: t.c.server_id(),
        };
        assert_eq!(
            t.c.learn_origin_keys(&mut from_b, t.b.server_id(), t.vault)
                .await,
            Ok(1),
            "the home vouches for the server that left"
        );
        let report =
            t.c.pull(&mut from_b, t.b.server_id(), t.vault)
                .await
                .expect("pull");
        assert_eq!(report.counts.applied, 1);
        assert!(t.c.store.get(item).is_some());
    }

    /// Answers every call with the one response it holds.
    struct Canned(Option<Response>);

    impl Channel for Canned {
        async fn call(&mut self, _request: &Request) -> Result<Response> {
            Ok(self.0.take().expect("one call"))
        }
    }

    #[tokio::test]
    async fn a_learned_key_is_kept_for_its_vault_and_its_voucher_cannot_replace_it() {
        let t = chain().await;
        let mut from_b = Direct {
            remote: &t.b,
            caller: t.c.server_id(),
        };
        assert_eq!(
            t.c.learn_origin_keys(&mut from_b, t.b.server_id(), t.vault)
                .await,
            Ok(1)
        );
        let learned = t.c.store.learned_keys().await.expect("keys");
        assert_eq!(learned.len(), 1);
        assert_eq!(learned[0].vault, t.vault);

        // The key checks the changes of the vault it was vouched for in, and no other vault's.
        let other = Owner::User(UserId::random());
        let a = t.a.server_id();
        assert!(t.c.directory(t.vault).await.expect("keys").contains_key(&a));
        assert!(!t.c.directory(other).await.expect("keys").contains_key(&a));
        assert_eq!(t.c.known_key(other, a).await, Ok(None));

        // The peer that vouched for it says later that A has another key: the first is kept.
        let other_key = identity(9, NOW, &Suite::IMPLEMENTED)
            .public
            .as_bytes()
            .to_vec();
        let again = Attestation {
            vault: t.vault,
            server: a,
            key: other_key,
            attester: t.b.server_id(),
            issued_at: NOW,
        };
        let mut canned = Canned(Some(Response::OriginKeys {
            vault: t.vault,
            records: vec![again.sign(&t.b.identity().signing).expect("sign").encode()],
        }));
        assert_eq!(
            t.c.learn_origin_keys(&mut canned, t.b.server_id(), t.vault)
                .await,
            Ok(0)
        );
        assert_eq!(t.c.store.learned_keys().await.expect("keys"), learned);
    }
}
