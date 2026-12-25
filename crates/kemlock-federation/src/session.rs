//! Sessions over a transport: the requester's end ([`SecureChannel`]) and the responder's end
//! ([`SessionServer`]).
//!
//! A [`Transport`] moves one message and brings back one: first the hello and the reply, then a
//! sealed frame and the frame answering it. The HTTP layer's WebSocket is one transport; the
//! tests use a function call.

use crate::descriptor::SignedDescriptor;
use crate::error::{FedError, Result};
use crate::frame::MAX_PAYLOAD;
use crate::handshake::{self, Initiator, NonceCache, Session};
use crate::message::{Request, Response, code};
#[cfg(test)]
use crate::ports::PeerRepo;
use crate::ports::PeerState;
use crate::replicate::{Channel, FedStore, Replica};
use kemlock_domain::{Owner, ServerId};
use std::collections::VecDeque;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::time::Instant;

/// The wall clock in Unix seconds, for callers that have no better source.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Sends one message to the peer and waits for its one answer.
pub trait Transport: Send {
    fn exchange(&mut self, message: Vec<u8>) -> impl Future<Output = Result<Vec<u8>>> + Send;
}

/// The requester's end of an established session: requests go out as sealed frames, responses
/// come back as sealed frames.
/// The most frames a client sends in any [`PACE_WINDOW`]: a server drops a session that sends it
/// more than 1,000 in a minute, so a long visit waits instead.
const PACE_FRAMES: usize = 900;
/// What a transport says when the other end closed the session.
pub(crate) const CLOSED: &str = "the session was closed";
/// What a session fails with when the server closed it without answering the hello.
pub(crate) const HUNG_UP: &str = "the peer answered, then closed the session";
const PACE_WINDOW: Duration = Duration::from_secs(61);

#[derive(Debug)]
pub struct SecureChannel<T> {
    session: Session,
    transport: T,
    clock: fn() -> u64,
    /// When each of the last [`PACE_FRAMES`] frames was sent, oldest first.
    sent: VecDeque<Instant>,
}

impl<T: Transport> SecureChannel<T> {
    pub fn new(session: Session, transport: T) -> SecureChannel<T> {
        SecureChannel {
            session,
            transport,
            clock: unix_now,
            sent: VecDeque::new(),
        }
    }

    /// Uses `clock` (Unix seconds) for the hourly rekey instead of the system's.
    pub fn with_clock(mut self, clock: fn() -> u64) -> SecureChannel<T> {
        self.clock = clock;
        self
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The transport under the session, for tests that play frames into it directly.
    #[doc(hidden)]
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Waits until one more frame keeps within the server's limit.
    async fn pace(&mut self) {
        if self.sent.len() >= PACE_FRAMES
            && let Some(oldest) = self.sent.pop_front()
        {
            let waited = oldest.elapsed();
            if waited < PACE_WINDOW {
                tokio::time::sleep(PACE_WINDOW - waited).await;
            }
        }
        self.sent.push_back(Instant::now());
    }

    async fn round_trip(&mut self, request: &Request, last: bool) -> Result<Response> {
        self.pace().await;
        let now = (self.clock)();
        let frame = self.session.writer.seal(&request.encode(), last, now)?;
        let reply = self.transport.exchange(frame).await?;
        let opened = self.session.reader.open(&reply)?;
        if opened.last != last {
            return Err(FedError::Frame(
                "the answer did not end the stream as asked",
            ));
        }
        Response::decode(&opened.payload)
    }

    /// Ends the session: sends the last frame and checks the answer ended the stream too, so a
    /// stream cut short is noticed.
    pub async fn close(mut self) -> Result<()> {
        match self.round_trip(&Request::Bye, true).await? {
            Response::Ack => self.session.reader.finish(),
            _ => Err(FedError::Malformed("an unexpected answer to the goodbye")),
        }
    }
}

impl<T: Transport> Channel for SecureChannel<T> {
    async fn call(&mut self, request: &Request) -> Result<Response> {
        self.round_trip(request, false).await
    }
}

/// What the responder did with one frame.
#[derive(Debug)]
pub struct Handled {
    /// The sealed frame to send back.
    pub reply: Vec<u8>,
    /// A vault the peer showed it has more of: schedule a pull.
    pub pull: Option<Owner>,
    /// The peer ended the session.
    pub closed: bool,
}

/// The responder's end of an established session.
#[derive(Debug)]
pub struct SessionServer<S> {
    replica: Arc<Replica<S>>,
    session: Session,
}

impl<S: FedStore> SessionServer<S> {
    pub fn new(replica: Arc<Replica<S>>, session: Session) -> SessionServer<S> {
        SessionServer { replica, session }
    }

    /// The paired peer on the other end.
    pub fn peer(&self) -> ServerId {
        self.session.peer
    }

    /// Opens one request frame, answers it and seals the answer. Any frame that isn't the next
    /// one, unchanged, is an error and the session should be dropped.
    pub async fn on_frame(&mut self, frame: &[u8], now: u64) -> Result<Handled> {
        let opened = self.session.reader.open(frame)?;
        let request = Request::decode(&opened.payload)?;
        let served = self.replica.serve(self.session.peer, &request, now).await;
        let mut payload = served.response.encode();
        if payload.len() > MAX_PAYLOAD {
            // One answer too large to carry fails that request, not the session and every
            // vault after it.
            tracing::warn!(bytes = payload.len(), "an answer is too large for a frame");
            payload = Response::error(code::INTERNAL, "the answer is too large").encode();
        }
        let reply = self.session.writer.seal(&payload, opened.last, now)?;
        Ok(Handled {
            reply,
            pull: served.pull,
            closed: opened.last,
        })
    }
}

impl<S: FedStore> Replica<S> {
    /// Opens a session to a paired peer: checks its descriptor against the pinned key, sends the
    /// hello through `transport` and finishes the handshake with the reply.
    pub async fn connect<T: Transport>(
        &self,
        peer: ServerId,
        descriptor: &SignedDescriptor,
        mut transport: T,
        now: u64,
    ) -> Result<SecureChannel<T>> {
        let stored = self
            .store
            .get_peer(peer)
            .await?
            .filter(|p| p.state == PeerState::Paired)
            .ok_or(FedError::UnknownPeer)?;
        let pinned = stored.key()?;
        let (initiator, hello) = Initiator::start(&self.identity(), descriptor, &pinned, now)?;
        // A server that read the hello and closed without a reply turns this one away: it ended
        // or revoked the pairing, or refuses the hello (clocks far apart, too many sessions).
        let reply = transport.exchange(hello).await.map_err(|e| match e {
            FedError::Frame(why) if why == CLOSED => FedError::Remote(HUNG_UP.to_owned()),
            other => other,
        })?;
        let session = initiator.finish(&reply, now, self.padding)?;
        Ok(SecureChannel::new(session, transport))
    }

    /// [`accept`](Self::accept) with the nonce cache behind a lock that is held only for the one
    /// insert of the hello's nonce and the count of the server's hellos: the keys of the paired
    /// peers are read, and the hello's signatures and key exchange are checked, before it is taken,
    /// and the reply is made and the peer's last-seen time written after it is let go. Neither a
    /// slow database nor the signature checks of other hellos can make a hello wait on the lock.
    /// A hello counts against a server only once its signatures held and its nonce was fresh, so
    /// nobody but that server, and nobody who replays its hello, uses up the server's count. One
    /// refused by the count takes no place in the cache, which every peer shares.
    pub async fn accept_shared(
        &self,
        cache: &tokio::sync::Mutex<NonceCache>,
        hello: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Session)> {
        let keys = self.peer_keys().await?;
        let identity = self.identity();
        let opened = handshake::respond_open(&identity, &keys, hello, now)?;
        let (nonce, timestamp) = opened.nonce();
        {
            let mut cache = cache.lock().await;
            if cache.seen(&nonce) {
                return Err(FedError::Replay);
            }
            if !cache.admit_hello(opened.initiator(), now) {
                return Err(FedError::Refused("too many handshakes from this server"));
            }
            cache.insert(nonce, timestamp, now)?;
        }
        let accepted = handshake::respond_finish(&identity, opened, hello, now, self.padding)?;
        self.store.touch_peer(accepted.session.peer, now).await?;
        Ok((accepted.reply, accepted.session))
    }

    /// Answers a hello from a peer. Only a paired peer gets past it. Returns the reply to send
    /// and the responder's end of the session.
    pub async fn accept(
        &self,
        cache: &mut NonceCache,
        hello: &[u8],
        now: u64,
    ) -> Result<(Vec<u8>, Session)> {
        let keys = self.peer_keys().await?;
        let accepted =
            handshake::respond(&self.identity(), &keys, cache, hello, now, self.padding)?;
        self.store.touch_peer(accepted.session.peer, now).await?;
        Ok((accepted.reply, accepted.session))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryStore;
    use crate::suite::Suite;
    use crate::testing::{draft, identity};
    use kemlock_domain::{ItemId, UserId};
    use std::sync::Mutex;

    /// A transport that hands every message to the other replica in this process. The first
    /// message is the hello; the rest are frames.
    struct InProcess {
        remote: Arc<Replica<MemoryStore>>,
        cache: NonceCache,
        server: Option<SessionServer<MemoryStore>>,
        now: u64,
        /// Frames seen on the wire, for the replay and tamper tests.
        wire: Arc<Mutex<Vec<Vec<u8>>>>,
        /// Alters the next frame sent, if set.
        tamper: Arc<Mutex<bool>>,
    }

    impl Transport for InProcess {
        async fn exchange(&mut self, message: Vec<u8>) -> Result<Vec<u8>> {
            let mut message = message;
            if self.server.is_none() {
                let (reply, session) = self
                    .remote
                    .accept(&mut self.cache, &message, self.now)
                    .await?;
                self.server = Some(SessionServer::new(self.remote.clone(), session));
                return Ok(reply);
            }
            if std::mem::take(&mut *self.tamper.lock().expect("tamper")) {
                let n = message.len();
                message[n - 1] ^= 1;
            }
            self.wire.lock().expect("wire").push(message.clone());
            let handled = match self.server.as_mut() {
                Some(server) => server.on_frame(&message, self.now).await?,
                None => return Err(FedError::Frame("no session")),
            };
            Ok(handled.reply)
        }
    }

    const NOW: u64 = 1_800_000_000;

    fn now() -> u64 {
        NOW
    }

    struct World {
        a: Arc<Replica<MemoryStore>>,
        b: Arc<Replica<MemoryStore>>,
        vault: Owner,
    }

    async fn world() -> World {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let a = Arc::new(Replica::new(
            MemoryStore::new(ia.server),
            Arc::new(ia.clone()),
        ));
        let b = Arc::new(Replica::new(
            MemoryStore::new(ib.server),
            Arc::new(ib.clone()),
        ));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        a.federate(vault, vec![ib.server]).await.expect("federate");
        b.accept_vault(vault, ia.server, vec![ib.server])
            .await
            .expect("accept");
        World { a, b, vault }
    }

    fn transport(remote: &Arc<Replica<MemoryStore>>) -> InProcess {
        InProcess {
            remote: remote.clone(),
            cache: NonceCache::new(),
            server: None,
            now: NOW,
            wire: Arc::new(Mutex::new(Vec::new())),
            tamper: Arc::new(Mutex::new(false)),
        }
    }

    #[tokio::test]
    async fn a_session_carries_a_pull_and_closes_cleanly() {
        let w = world().await;
        w.a.store
            .put(draft(ItemId::random(), w.vault, None, 1, 1_000))
            .expect("put");
        let mut channel =
            w.b.connect(
                w.a.server_id(),
                &w.a.identity().descriptor,
                transport(&w.a),
                NOW,
            )
            .await
            .expect("connect")
            .with_clock(now);
        let report =
            w.b.pull(&mut channel, w.a.server_id(), w.vault)
                .await
                .expect("pull");
        assert_eq!(report.counts.applied, 1);
        w.b.nudge(&mut channel, w.vault).await.expect("nudge");
        channel.close().await.expect("close");
        // The responder saw the peer: last_seen is set.
        let peer =
            w.a.store
                .get_peer(w.b.server_id())
                .await
                .expect("get")
                .expect("peer");
        assert_eq!(peer.last_seen, Some(NOW));
    }

    #[tokio::test]
    async fn a_replayed_frame_is_refused_by_the_session() {
        let w = world().await;
        let t = transport(&w.a);
        let wire = t.wire.clone();
        let mut channel =
            w.b.connect(w.a.server_id(), &w.a.identity().descriptor, t, NOW)
                .await
                .expect("connect")
                .with_clock(now);
        w.b.nudge(&mut channel, w.vault).await.expect("nudge");
        let recorded = wire.lock().expect("wire")[0].clone();
        // An attacker plays the recorded frame again into the same session.
        let again = channel.transport.exchange(recorded).await;
        assert!(again.is_err());
    }

    #[tokio::test]
    async fn a_hello_over_the_limit_takes_no_place_among_the_nonces() {
        let w = world().await;
        let cache = tokio::sync::Mutex::new(NonceCache::new());
        for _ in 0..NonceCache::HELLOS_PER_MINUTE {
            assert!(cache.lock().await.admit_hello(w.b.server_id(), NOW));
        }
        let (_, hello) = Initiator::start(
            &w.b.identity(),
            &w.a.identity().descriptor,
            &w.a.identity().public,
            NOW,
        )
        .expect("start");
        let refused = w.a.accept_shared(&cache, &hello, NOW).await;
        assert!(matches!(refused, Err(FedError::Refused(_))));
        // The next minute the same hello is still fresh, so it left nothing behind.
        w.a.accept_shared(&cache, &hello, NOW + 60)
            .await
            .expect("taken");
        let again = w.a.accept_shared(&cache, &hello, NOW + 61).await;
        assert!(matches!(again, Err(FedError::Replay)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_waits_rather_than_pass_the_servers_frame_limit() {
        let w = world().await;
        let mut channel =
            w.b.connect(
                w.a.server_id(),
                &w.a.identity().descriptor,
                transport(&w.a),
                NOW,
            )
            .await
            .expect("connect")
            .with_clock(now);
        let started = Instant::now();
        for _ in 0..PACE_FRAMES {
            w.b.nudge(&mut channel, w.vault).await.expect("nudge");
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        w.b.nudge(&mut channel, w.vault).await.expect("nudge");
        assert!(started.elapsed() >= Duration::from_secs(60));
    }

    #[tokio::test]
    async fn a_tampered_frame_is_refused_and_does_not_change_the_store() {
        let w = world().await;
        w.a.store
            .put(draft(ItemId::random(), w.vault, None, 1, 1_000))
            .expect("put");
        let t = transport(&w.a);
        let tamper = t.tamper.clone();
        let mut channel =
            w.b.connect(w.a.server_id(), &w.a.identity().descriptor, t, NOW)
                .await
                .expect("connect")
                .with_clock(now);
        *tamper.lock().expect("tamper") = true;
        assert!(
            w.b.pull(&mut channel, w.a.server_id(), w.vault)
                .await
                .is_err()
        );
        assert_eq!(w.b.store.len(), 0);
    }

    #[tokio::test]
    async fn a_stranger_cannot_open_a_session() {
        let w = world().await;
        let stranger = identity(7, NOW, &Suite::IMPLEMENTED);
        let outsider = Arc::new(Replica::new(
            MemoryStore::new(stranger.server),
            Arc::new(stranger.clone()),
        ));
        // The stranger pins A (it can read A's public descriptor) but A never paired with it.
        outsider
            .pin_peer(&w.a.identity().descriptor, NOW)
            .await
            .expect("pin");
        let result = outsider
            .connect(
                w.a.server_id(),
                &w.a.identity().descriptor,
                transport(&w.a),
                NOW,
            )
            .await;
        assert!(matches!(result, Err(FedError::UnknownPeer)));
    }

    #[tokio::test]
    async fn a_revoked_peer_cannot_connect() {
        let w = world().await;
        w.a.store
            .set_peer_state(w.b.server_id(), PeerState::Revoked)
            .await
            .expect("revoke");
        let result =
            w.b.connect(
                w.a.server_id(),
                &w.a.identity().descriptor,
                transport(&w.a),
                NOW,
            )
            .await;
        assert!(result.is_err());
    }

    #[test]
    fn the_clock_reads_a_plausible_time() {
        assert!(unix_now() > 1_700_000_000);
    }

    /// A server that closes on the hello, as one does for a peer it ended the pairing with.
    struct HangsUp;

    impl Transport for HangsUp {
        async fn exchange(&mut self, _message: Vec<u8>) -> Result<Vec<u8>> {
            Err(FedError::Frame(CLOSED))
        }
    }

    #[tokio::test]
    async fn a_server_that_closes_on_the_hello_is_told_apart_from_one_that_is_down() {
        let (ia, ib) = (
            identity(1, unix_now(), &Suite::IMPLEMENTED),
            identity(2, unix_now(), &Suite::IMPLEMENTED),
        );
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        a.pin_peer(&ib.descriptor, unix_now()).await.expect("pin");
        let refused = a
            .connect(ib.server, &ib.descriptor, HangsUp, unix_now())
            .await
            .map(|_| ());
        assert!(
            matches!(&refused, Err(FedError::Remote(why)) if why == HUNG_UP),
            "{refused:?}"
        );
    }
}
