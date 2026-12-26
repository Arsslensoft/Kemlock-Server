//! Pairing as two admin consoles drive it.
//!
//! One admin shows a one-time code ([`Pairings::new_code`]); the other types it
//! ([`Pairings::start`]). The CPace messages of `docs/federation.md` travel over plain HTTP between
//! the two servers (`POST /fed/v1/pair/start` and `/pair/finish`, [`PairingLink`] on the typing
//! side, [`Pairings::respond`] and [`Pairings::finish`] on the showing side): the code is the
//! authentication, so nothing else is needed, and a wrong code leaves the other side learning
//! nothing. When the exchange succeeds each side holds the other's verified descriptor and a
//! six-word fingerprint, **not yet pinned**: the admin compares the words with the other admin's
//! and confirms ([`Pairings::confirm`]), which pins the identity key and records what they
//! acknowledged. Until then the peer is not a peer.
//!
//! The state is in memory: a restart forgets a code and a pairing in progress, and the admins
//! start again, which costs a minute and can't leave a half-paired peer.

use crate::addr::Trust;
use crate::descriptor::{SignedDescriptor, other_organisation};
use crate::error::{FedError, Result};
use crate::extra::Acknowledgement;
use crate::net::Http;
use crate::pairing::{
    CODE_LIFETIME_SECS, Fingerprint, PairingCode, PairingInitiator, PendingPairing,
    check_first_message, respond_keeping,
};
use crate::ports::{Peer, PeerState};
use crate::replicate::{FedStore, Replica};
use kemlock_app::federation_view::BoxFut;
use kemlock_domain::ServerId;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// The most pairings in progress at once, per side.
const MAX_PENDING: usize = 8;

/// How the typing side reaches the showing side. The network implementation is [`HttpLink`]; the
/// gate test hands the messages straight to the other server.
pub trait PairingLink: Send + Sync {
    /// Sends message 1 to the server at `address`; returns message 2.
    fn start(&self, address: &str, message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>>>;
    /// Sends message 3 for the pairing `initiator` started.
    fn finish(
        &self,
        address: &str,
        initiator: ServerId,
        message: Vec<u8>,
    ) -> BoxFut<'_, Result<()>>;
}

/// [`PairingLink`] over HTTP.
#[derive(Clone, Debug)]
pub struct HttpLink(pub Http);

impl PairingLink for HttpLink {
    fn start(&self, address: &str, message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>>> {
        // The admin typed this address: it may be `http` and on a private network.
        let address = address.to_owned();
        Box::pin(async move {
            self.0
                .post(&address, "/fed/v1/pair/start", message, Trust::Admin)
                .await
        })
    }

    fn finish(
        &self,
        address: &str,
        initiator: ServerId,
        message: Vec<u8>,
    ) -> BoxFut<'_, Result<()>> {
        let address = address.to_owned();
        let path = format!("/fed/v1/pair/finish?initiator={initiator}");
        Box::pin(async move {
            self.0
                .post(&address, &path, message, Trust::Admin)
                .await
                .map(|_| ())
        })
    }
}

/// The other server answered, and refused what was sent: the code is wrong, used or out of time.
/// That is a failed pairing, not a server that can't be used.
fn not_this_code(error: FedError) -> FedError {
    match error {
        FedError::Remote(why) if why == crate::job::TURNED_DOWN => FedError::Pairing,
        other => other,
    }
}

/// Which side of the pairing this server was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    /// The admin here typed the code.
    Typed,
    /// The admin here showed the code.
    Showed,
}

/// A pairing whose exchange succeeded and that waits for the admin to compare the fingerprint.
#[derive(Clone, Debug)]
pub struct AwaitingPeer {
    pub descriptor: SignedDescriptor,
    pub fingerprint: Fingerprint,
    pub side: Side,
    /// The address the admin typed, if this side typed the code.
    pub address: Option<String>,
    /// Unix seconds.
    pub since: u64,
}

impl AwaitingPeer {
    pub fn server(&self) -> ServerId {
        self.descriptor.descriptor.server
    }

    pub fn words(&self) -> Vec<String> {
        self.fingerprint.words()
    }
}

/// What the admin confirms.
#[derive(Clone, Debug)]
pub struct Confirmation {
    /// The admin compared the six words with the other admin's and they match.
    pub fingerprint_matches: bool,
    /// Needed when the peer isn't known to be this operator's: the three acknowledgements.
    pub acknowledgement: Option<Acknowledgement>,
}

#[derive(Default)]
struct HubState {
    code: Option<(PairingCode, u64)>,
    responding: HashMap<ServerId, (PendingPairing, u64)>,
    awaiting: HashMap<ServerId, AwaitingPeer>,
}

/// The pairing state of one server.
pub struct Pairings<S> {
    replica: Arc<Replica<S>>,
    link: Arc<dyn PairingLink>,
    state: Mutex<HubState>,
}

impl<S> std::fmt::Debug for Pairings<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pairings").finish_non_exhaustive()
    }
}

impl<S: FedStore> Pairings<S> {
    pub fn new(replica: Arc<Replica<S>>, link: Arc<dyn PairingLink>) -> Pairings<S> {
        Pairings {
            replica,
            link,
            state: Mutex::new(HubState::default()),
        }
    }

    fn state(&self) -> MutexGuard<'_, HubState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Makes a one-time code, replacing any earlier one. Returns it as shown (`XXXX-XXXX-XXXX`)
    /// and when it expires.
    pub fn new_code(&self, now: u64) -> (String, u64) {
        let code = PairingCode::generate();
        let shown = code.display();
        let expires = now + CODE_LIFETIME_SECS;
        self.state().code = Some((code, expires));
        (shown, expires)
    }

    /// Whether a code is waiting to be typed on the other side.
    pub fn code_waiting(&self, now: u64) -> bool {
        self.state()
            .code
            .as_ref()
            .is_some_and(|(_, expires)| *expires > now)
    }

    /// Message 1 from the typing side: uses up the code (right or wrong, it is good for one
    /// attempt) and answers with message 2.
    pub fn respond(&self, message: &[u8], now: u64) -> Result<Vec<u8>> {
        // A message that couldn't be an attempt at the code is refused before the code is touched:
        // anyone can send one, and the code is good for a single attempt.
        check_first_message(message, self.replica.server_id())?;
        let initiator = initiator_of(message)?;
        let (code, expires) = {
            let mut state = self.state();
            match state.code.take() {
                Some((code, expires)) if expires > now => (code, expires),
                _ => return Err(FedError::Pairing),
            }
        };
        let identity = self.replica.identity();
        // A message the code can't be told apart on (it can't be read at all) gets the code back:
        // otherwise anyone who can send a request could use up the code before the admin types it.
        let (pending, reply) = match respond_keeping(&code, &identity, message) {
            Ok(answered) => answered,
            Err(e) => {
                self.state().code.get_or_insert((code, expires));
                return Err(e);
            }
        };
        let mut state = self.state();
        state.responding.retain(|_, (_, expires)| *expires > now);
        if state.responding.len() >= MAX_PENDING {
            return Err(FedError::Pairing);
        }
        state
            .responding
            .insert(initiator, (pending, now + CODE_LIFETIME_SECS));
        Ok(reply)
    }

    /// Message 3 from the typing side: if it opens, the exchange succeeded and the peer waits for
    /// the admin's confirmation.
    pub fn finish(&self, initiator: ServerId, message: &[u8], now: u64) -> Result<()> {
        // The pairing stays until a message 3 opens: the initiator's id is no secret, and a junk
        // message in its name must not cancel the pairing its admin is in the middle of.
        let paired = {
            let state = self.state();
            match state.responding.get(&initiator) {
                Some((pending, expires)) if *expires > now => pending.finish(message, now)?,
                _ => return Err(FedError::Pairing),
            }
        };
        self.state().responding.remove(&initiator);
        self.hold(AwaitingPeer {
            descriptor: paired.descriptor,
            fingerprint: paired.fingerprint,
            side: Side::Showed,
            address: None,
            since: now,
        })
    }

    fn hold(&self, awaiting: AwaitingPeer) -> Result<()> {
        let mut state = self.state();
        if state.awaiting.len() >= MAX_PENDING {
            return Err(FedError::Pairing);
        }
        state.awaiting.insert(awaiting.server(), awaiting);
        Ok(())
    }

    /// The admin here typed `typed` (the code as the other admin showed it) for the server at
    /// `address`. Runs the exchange. Returns the pairing that now waits for the confirmation.
    pub async fn start(&self, address: &str, typed: &str, now: u64) -> Result<AwaitingPeer> {
        let code = PairingCode::parse(typed)?;
        let identity = self.replica.identity();
        let (initiator, first) = PairingInitiator::start(&code, &identity)?;
        let second = self
            .link
            .start(address, first)
            .await
            .map_err(not_this_code)?;
        let (paired, third) = initiator.finish(&second, now)?;
        if paired.descriptor.descriptor.server == identity.server {
            return Err(FedError::Refused("a server can't pair with itself"));
        }
        self.link
            .finish(address, identity.server, third)
            .await
            .map_err(not_this_code)?;
        let awaiting = AwaitingPeer {
            descriptor: paired.descriptor,
            fingerprint: paired.fingerprint,
            side: Side::Typed,
            address: Some(address.trim_end_matches('/').to_owned()),
            since: now,
        };
        self.hold(awaiting.clone())?;
        Ok(awaiting)
    }

    /// The pairings that wait for the admin.
    pub fn awaiting(&self, now: u64) -> Vec<AwaitingPeer> {
        let mut state = self.state();
        state
            .awaiting
            .retain(|_, a| a.since.saturating_add(CODE_LIFETIME_SECS) > now);
        let mut out: Vec<AwaitingPeer> = state.awaiting.values().cloned().collect();
        out.sort_by_key(|a| a.since);
        out
    }

    /// The admin walked away from a pairing.
    pub fn cancel(&self, peer: ServerId) -> bool {
        self.state().awaiting.remove(&peer).is_some()
    }

    /// The admin compared the words and confirms: pins the peer's identity key and records the
    /// acknowledgements. A peer run by another operator needs all three.
    pub async fn confirm(
        &self,
        peer: ServerId,
        confirmation: Confirmation,
        now: u64,
    ) -> Result<Peer> {
        let awaiting = self
            .state()
            .awaiting
            .get(&peer)
            .cloned()
            .ok_or(FedError::Pairing)?;
        if !confirmation.fingerprint_matches {
            self.cancel(peer);
            return Err(FedError::Refused(
                "the fingerprints differ: someone is between the two servers",
            ));
        }
        let ours = self
            .replica
            .identity()
            .descriptor
            .descriptor
            .operator
            .clone();
        let foreign = other_organisation(&ours, &awaiting.descriptor.descriptor.operator);
        if foreign
            && !confirmation
                .acknowledgement
                .as_ref()
                .is_some_and(Acknowledgement::complete)
        {
            return Err(FedError::Refused(
                "a server that isn't known to be yours needs the three acknowledgements",
            ));
        }
        let mut pinned = self.replica.peer_of(&awaiting.descriptor, now)?;
        // A server pairs again over its own row: the same key, or one this server no longer
        // trusts. A live peer's id under another key is refused, so that pairing with one server
        // can never hand it what another one holds here.
        if let Some(held) = self.replica.store().get_peer(pinned.id).await?
            && held.state == PeerState::Paired
            && held.identity_key != pinned.identity_key
        {
            return Err(FedError::Refused(
                "a paired server has this id under another key: revoke it, then pair again",
            ));
        }
        if let Some(address) = &awaiting.address
            && !pinned.addresses.contains(address)
        {
            // The admin typed an address the descriptor doesn't list (a name on the private
            // network): keep it first, so the runner tries it.
            pinned.addresses.insert(0, address.clone());
        }
        // Only what the admin typed may be dialled as the admin chose: over `http`, on a private
        // network. The addresses the peer's descriptor lists are the peer's say; one that isn't
        // public https waits in the admin's list of address changes, the first time it is refused.
        self.replica
            .store()
            .pin_pairing(
                &pinned,
                awaiting.address.as_deref(),
                confirmation.acknowledgement.as_ref(),
            )
            .await?;
        self.state().awaiting.remove(&peer);
        Ok(pinned)
    }
}

/// The initiator's server id in message 1.
fn initiator_of(message: &[u8]) -> Result<ServerId> {
    let value = crate::cbor::Value::decode(message).map_err(|_| FedError::Pairing)?;
    let fields = value.as_fields().map_err(|_| FedError::Pairing)?;
    let id = fields.fixed::<16>(3).map_err(|_| FedError::Pairing)?;
    Ok(crate::wire::server_id(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extra::FedAdminRepo as _;
    use crate::memory::MemoryStore;
    use crate::ports::PeerRepo as _;
    use crate::suite::Suite;
    use crate::testing::identity;

    const NOW: u64 = 1_800_000_000;

    /// A link that hands the messages straight to the other server's hub.
    struct Loop(Arc<Pairings<MemoryStore>>);

    impl PairingLink for Loop {
        fn start(&self, _address: &str, message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>>> {
            Box::pin(async move { self.0.respond(&message, NOW) })
        }

        fn finish(
            &self,
            _address: &str,
            initiator: ServerId,
            message: Vec<u8>,
        ) -> BoxFut<'_, Result<()>> {
            Box::pin(async move { self.0.finish(initiator, &message, NOW) })
        }
    }

    /// A link with nobody at the other end, for the side that only shows the code.
    struct Nobody;

    impl PairingLink for Nobody {
        fn start(&self, _address: &str, _message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>>> {
            Box::pin(async { Err(FedError::Pairing) })
        }

        fn finish(
            &self,
            _address: &str,
            _initiator: ServerId,
            _message: Vec<u8>,
        ) -> BoxFut<'_, Result<()>> {
            Box::pin(async { Err(FedError::Pairing) })
        }
    }

    /// A server that answers every message the same way.
    struct Says(&'static str);

    impl PairingLink for Says {
        fn start(&self, _address: &str, _message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>>> {
            Box::pin(async { Err(FedError::Remote(self.0.to_owned())) })
        }

        fn finish(
            &self,
            _address: &str,
            _initiator: ServerId,
            _message: Vec<u8>,
        ) -> BoxFut<'_, Result<()>> {
            Box::pin(async { Err(FedError::Remote(self.0.to_owned())) })
        }
    }

    #[tokio::test]
    async fn a_refused_code_is_told_from_a_server_that_cannot_be_used() {
        for (answer, refused) in [
            (crate::job::TURNED_DOWN, true),
            (crate::job::ANSWERED_WITH_ERROR, false),
            ("the peer could not be reached", false),
        ] {
            let me = identity(1, NOW, &Suite::IMPLEMENTED);
            let store = MemoryStore::new(me.server);
            let typer = Pairings::new(
                Arc::new(Replica::new(store, Arc::new(me))),
                Arc::new(Says(answer)),
            );
            let code = PairingCode::generate().display();
            let got = typer.start("http://b.example.org", &code, NOW).await;
            assert_eq!(matches!(got, Err(FedError::Pairing)), refused, "{got:?}");
        }
    }

    fn confirmation() -> Confirmation {
        Confirmation {
            fingerprint_matches: true,
            acknowledgement: Some(Acknowledgement {
                metadata: true,
                deletion: true,
                cross_border: true,
                by: "an admin".to_owned(),
                at: NOW,
            }),
        }
    }

    #[tokio::test]
    async fn junk_cannot_use_up_the_code_or_cancel_a_pairing_in_progress() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Arc::new(Replica::new(MemoryStore::new(a_id), Arc::new(ia)));
        let b = Arc::new(Replica::new(MemoryStore::new(b_id), Arc::new(ib)));
        let shower = Arc::new(Pairings::new(b.clone(), Arc::new(Nobody)));
        let typer = Pairings::new(a.clone(), Arc::new(Loop(shower.clone())));

        let (code, _) = shower.new_code(NOW);
        // A message 1 that has the right fields but no point on the curve is not an attempt at
        // the code: it is refused and the code is still waiting.
        let junk = {
            use crate::cbor::Value;
            Value::map(vec![
                (0, Value::Uint(1)),
                (1, Value::bytes(&[7; 16])),
                (2, Value::bytes(&[1; 3])),
                (3, Value::bytes(a_id.as_bytes())),
            ])
            .encode()
        };
        assert!(shower.respond(&junk, NOW).is_err());
        assert!(shower.code_waiting(NOW), "the code survived the junk");

        // The real exchange still goes through with it.
        let awaiting = typer.start("http://b.example.org", &code, NOW).await;
        assert!(awaiting.is_ok(), "{awaiting:?}");

        // A message 3 in the initiator's name that doesn't open can't be told from a real one, and
        // must not cancel the pairing: run it again from a fresh code and put junk in the middle.
        let (code, _) = shower.new_code(NOW);
        let (initiator, first) = crate::pairing::PairingInitiator::start(
            &crate::pairing::PairingCode::parse(&code).expect("a code"),
            &a.identity(),
        )
        .expect("message 1");
        let second = shower.respond(&first, NOW).expect("message 2");
        assert!(shower.finish(a_id, &[0xff; 20], NOW).is_err());
        assert!(shower.finish(a_id, &[], NOW).is_err());
        let (_, third) = initiator.finish(&second, NOW).expect("message 3");
        assert_eq!(shower.finish(a_id, &third, NOW), Ok(()));
    }

    #[tokio::test]
    async fn the_addresses_the_admin_typed_and_confirmed_are_the_ones_that_may_be_private() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Arc::new(Replica::new(MemoryStore::new(a_id), Arc::new(ia)));
        let b = Arc::new(Replica::new(MemoryStore::new(b_id), Arc::new(ib)));
        let shower = Arc::new(Pairings::new(b.clone(), Arc::new(Nobody)));
        let typer = Pairings::new(a.clone(), Arc::new(Loop(shower.clone())));

        let (code, _) = shower.new_code(NOW);
        // The admin of A types a private address that B's descriptor doesn't list.
        let typed = "http://192.168.1.5:8080";
        let awaiting = typer.start(typed, &code, NOW).await.expect("paired");
        assert_eq!(awaiting.server(), b_id);
        typer
            .confirm(b_id, confirmation(), NOW)
            .await
            .expect("confirmed");
        let trusted = a.store().trusted_addresses(b_id).await.expect("trusted");
        assert!(trusted.iter().any(|t| t == typed), "{trusted:?}");
        assert_eq!(
            trusted.len(),
            1,
            "only the typed one, not what the descriptor listed: {trusted:?}"
        );

        // B only showed the code: it typed no address, so nothing is trusted for A.
        shower
            .confirm(a_id, confirmation(), NOW)
            .await
            .expect("confirmed");
        let trusted = b.store().trusted_addresses(a_id).await.expect("trusted");
        assert!(trusted.is_empty(), "{trusted:?}");
        // A server nobody paired has nothing trusted.
        assert!(
            a.store()
                .trusted_addresses(ServerId::random())
                .await
                .expect("trusted")
                .is_empty()
        );
    }
    #[tokio::test]
    async fn a_revoked_server_pairs_again_and_a_paired_one_keeps_its_key() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let b_id = ib.server;
        let a = Arc::new(Replica::new(MemoryStore::new(ia.server), Arc::new(ia)));
        let b = Arc::new(Replica::new(MemoryStore::new(b_id), Arc::new(ib)));
        let shower = Arc::new(Pairings::new(b.clone(), Arc::new(Nobody)));
        let typer = Pairings::new(a.clone(), Arc::new(Loop(shower.clone())));
        let typed = "https://s2.example.org";

        for round in 0..2 {
            let (code, _) = shower.new_code(NOW);
            typer.start(typed, &code, NOW).await.expect("exchanged");
            typer
                .confirm(b_id, confirmation(), NOW)
                .await
                .unwrap_or_else(|e| panic!("round {round}: {e}"));
            a.store()
                .set_peer_state(b_id, PeerState::Revoked)
                .await
                .expect("revoked");
        }

        // A live peer under another key is not written over.
        let mut held = a
            .store()
            .get_peer(b_id)
            .await
            .expect("read")
            .expect("a row");
        held.state = PeerState::Paired;
        held.identity_key = vec![9; 16];
        a.store()
            .pin_pairing(&held, None, None)
            .await
            .expect("rewritten");
        let (code, _) = shower.new_code(NOW);
        typer.start(typed, &code, NOW).await.expect("exchanged");
        let refused = typer.confirm(b_id, confirmation(), NOW).await;
        assert!(matches!(refused, Err(FedError::Refused(_))), "{refused:?}");
        let after = a
            .store()
            .get_peer(b_id)
            .await
            .expect("read")
            .expect("a row");
        assert_eq!(after.identity_key, vec![9; 16]);
    }

    #[tokio::test]
    async fn a_message_that_could_not_be_an_attempt_leaves_the_code_waiting() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Arc::new(Replica::new(MemoryStore::new(a_id), Arc::new(ia)));
        let b = Arc::new(Replica::new(MemoryStore::new(b_id), Arc::new(ib)));
        let shower = Arc::new(Pairings::new(b.clone(), Arc::new(Nobody)));
        let typer = Pairings::new(a.clone(), Arc::new(Loop(shower.clone())));
        let (code, _) = shower.new_code(NOW);

        // Junk, an empty map, and a message 1 that names this server as the initiator: all
        // refused, and none of them uses the code up.
        assert!(shower.respond(b"junk", NOW).is_err());
        assert!(shower.respond(&[0xa0], NOW).is_err());
        let own = crate::cbor::Value::map(vec![
            (0, crate::cbor::Value::Uint(1)),
            (1, crate::cbor::Value::bytes(&[7; 16])),
            (2, crate::cbor::Value::bytes(&[8; 32])),
            (3, crate::cbor::Value::bytes(b_id.as_bytes())),
        ])
        .encode();
        assert!(shower.respond(&own, NOW).is_err());
        assert!(shower.code_waiting(NOW), "the code is still good");

        // The admin who has the code can still pair with it.
        let awaiting = typer
            .start("https://b.example.org", &code, NOW)
            .await
            .expect("the code was not used up");
        assert_eq!(awaiting.server(), b_id);
        assert!(!shower.code_waiting(NOW), "a real attempt uses it");
    }
}
