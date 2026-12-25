//! `GET /kem/v1/live`: a WebSocket that sends `{"type":"sync"}` when one of the account's items
//! changed, so open web vaults and desktop apps sync at once instead of at the next schedule.
//!
//! A nudge carries only its type, never what changed. By default the hub keeps nudges in memory,
//! which serves one server process. `kemlock-notify` replaces that: [`LiveHub::with_outbound`]
//! hands every commit's nudge to the cross-replica fan-out and push relay, which in turn calls
//! [`LiveHub::nudge`] on each replica to reach that replica's sockets. The hub also carries the
//! [`Notices`] the API's use cases email through.

use axum::extract::Request;
use axum::extract::ws::{Message, WebSocket};
use axum::http::header::{AUTHORIZATION, SEC_WEBSOCKET_PROTOCOL};
use axum::http::{HeaderMap, HeaderValue};
use axum::middleware::Next;
use axum::response::Response;
use kemlock_app::notices::Notices;
use kemlock_app::ports::Notifier;
use kemlock_app::push::Nudge;
use kemlock_domain::{ChangeId, Owner, UserId};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::broadcast::{self, error::RecvError};
use tokio::time::Instant;
use uuid::Uuid;

/// The text frame sent for a nudge.
pub const SYNC_FRAME: &str = r#"{"type":"sync"}"#;

/// The subprotocol a web page opens the socket with, and the one the server answers.
pub const PAGE_PROTOCOL: &str = "kemlock-live";

/// What a page puts before its access token and its DPoP proof, each offered as a subprotocol.
const PAGE_ACCESS: &str = "kemlock-access.";
const PAGE_PROOF: &str = "kemlock-proof.";

/// The credentials a page offered among its subprotocols, as the headers every other client sends.
fn page_headers(headers: &HeaderMap) -> Option<(HeaderValue, HeaderValue)> {
    let mut access = None;
    let mut proof = None;
    for value in headers.get_all(SEC_WEBSOCKET_PROTOCOL) {
        for offered in value.to_str().ok()?.split(',').map(str::trim) {
            if let Some(token) = offered.strip_prefix(PAGE_ACCESS) {
                access = Some(HeaderValue::from_str(&format!("DPoP {token}")).ok()?);
            } else if let Some(token) = offered.strip_prefix(PAGE_PROOF) {
                proof = Some(HeaderValue::from_str(token).ok()?);
            }
        }
    }
    let (mut access, mut proof) = (access?, proof?);
    access.set_sensitive(true);
    proof.set_sensitive(true);
    Some((access, proof))
}

/// Lets a web page authenticate its socket. A page can't set a header on a WebSocket, only the
/// subprotocols it offers, so it offers its access token and DPoP proof there. They become the
/// headers the request is then checked by, like any other. A request that has either header
/// already is left as it came.
pub(crate) async fn page_credentials(mut request: Request, next: Next) -> Response {
    let headers = request.headers_mut();
    if !headers.contains_key(AUTHORIZATION)
        && !headers.contains_key("dpop")
        && let Some((access, proof)) = page_headers(headers)
    {
        headers.insert(AUTHORIZATION, access);
        headers.insert("dpop", proof);
    }
    next.run(request).await
}

/// The owner a nudge names when every socket should sync (a replica lost its link to the others
/// and can't know what it missed). It is the nil account, which no one has.
const EVERYONE: Owner = Owner::User(UserId(Uuid::nil()));

/// The most sockets one account may hold open at once on a replica. A person has a web vault or
/// two, the desktop app and a phone; this is several times that. Without a cap, one account could
/// open sockets until the server's connection limit is spent and nobody else could connect.
pub const MAX_SOCKETS_PER_ACCOUNT: usize = 16;

/// How many sockets each account holds open on this replica.
#[derive(Debug, Default)]
pub struct LiveSockets {
    open: Arc<Mutex<HashMap<UserId, usize>>>,
}

impl LiveSockets {
    /// A place for one more socket of `user`, or `None` when it holds `cap` already. The place is
    /// given back when the returned [`SocketSlot`] is dropped, which is when the socket ends.
    pub fn admit(&self, user: UserId, cap: usize) -> Option<SocketSlot> {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        let held = open.entry(user).or_insert(0);
        if *held >= cap {
            return None;
        }
        *held += 1;
        Some(SocketSlot {
            open: Arc::clone(&self.open),
            user,
        })
    }

    /// How many sockets `user` holds open.
    pub fn held(&self, user: UserId) -> usize {
        let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        open.get(&user).copied().unwrap_or(0)
    }
}

/// One open socket's place in [`LiveSockets`]. Dropping it frees the place.
#[derive(Debug)]
pub struct SocketSlot {
    open: Arc<Mutex<HashMap<UserId, usize>>>,
    user: UserId,
}

impl Drop for SocketSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(held) = open.get_mut(&self.user) {
            *held = held.saturating_sub(1);
            if *held == 0 {
                open.remove(&self.user);
            }
        }
    }
}

/// Where a commit's nudge goes when it isn't delivered locally.
type Outbound = Arc<dyn Fn(Owner, Nudge) + Send + Sync>;

/// Fans "sync now" out to every open socket of the owner. Cheap to clone.
#[derive(Clone)]
pub struct LiveHub {
    tx: broadcast::Sender<Owner>,
    notices: Notices,
    outbound: Option<Outbound>,
}

impl std::fmt::Debug for LiveHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveHub")
            .field("outbound", &self.outbound.is_some())
            .field("notices", &self.notices)
            .finish_non_exhaustive()
    }
}

impl Default for LiveHub {
    fn default() -> Self {
        LiveHub::new()
    }
}

impl LiveHub {
    pub fn new() -> Self {
        let (tx, _rx) = broadcast::channel(256);
        LiveHub {
            tx,
            notices: Notices::logging(),
            outbound: None,
        }
    }

    /// Sends a commit's nudge to `outbound` instead of straight to this hub's sockets. The
    /// receiver is expected to deliver it back here with [`LiveHub::nudge`], on this replica and
    /// the others, so each socket hears it once.
    #[must_use]
    pub fn with_outbound(
        mut self,
        outbound: impl Fn(Owner, Nudge) + Send + Sync + 'static,
    ) -> Self {
        self.outbound = Some(Arc::new(outbound));
        self
    }

    /// Sets the sender of the emails the use cases raise (approval requests, emergency access).
    #[must_use]
    pub fn with_notices(mut self, notices: Notices) -> Self {
        self.notices = notices;
        self
    }

    /// The sender of the emails the use cases raise. Its nudges go to this hub.
    pub fn notices(&self) -> Notices {
        let hub = self.clone();
        self.notices
            .clone()
            .with_nudge(move |user, nudge| hub.wake_for(Owner::User(user), nudge))
    }

    /// Nudges every socket of `owner` on this replica. Sockets that aren't open miss it, which is
    /// fine: they sync when they connect.
    pub fn nudge(&self, owner: Owner) {
        // No receiver is not an error.
        let _ = self.tx.send(owner);
    }

    /// Tells `owner`'s devices to sync, as a commit does: through the outbound fan-out and push
    /// when there is one, else to this hub's own sockets. A nudge says nothing of why.
    pub fn wake(&self, owner: Owner) {
        self.wake_for(owner, Nudge::Sync);
    }

    /// [`wake`](Self::wake), saying what for. Only the push to the phones tells the two apart:
    /// the sockets get the same [`SYNC_FRAME`].
    pub fn wake_for(&self, owner: Owner, nudge: Nudge) {
        match &self.outbound {
            Some(outbound) => outbound(owner, nudge),
            None => self.nudge(owner),
        }
    }

    /// Nudges every open socket on this replica.
    pub fn nudge_all(&self) {
        let _ = self.tx.send(EVERYONE);
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Owner> {
        self.tx.subscribe()
    }
}

impl Notifier for LiveHub {
    async fn sync_now(&self, owner: Owner, _change: ChangeId) {
        self.wake(owner);
    }
}

/// Whether a socket that follows `owners` is told of a nudge for `nudged`.
fn wants(owners: &[Owner], nudged: Owner) -> bool {
    nudged == EVERYONE || owners.contains(&nudged)
}

/// Replaces the owners a socket follows with what `current_owners` gives now. A read that fails
/// (`None`) keeps the list: the next check tries again.
async fn refresh_owners<G, Own>(owners: &mut Vec<Owner>, current_owners: &mut G)
where
    G: FnMut() -> Own + Send,
    Own: Future<Output = Option<Vec<Owner>>> + Send,
{
    if let Some(now) = current_owners().await {
        *owners = now;
    }
}

/// How often an open socket checks that its session is still good.
pub const RECHECK_EVERY: Duration = Duration::from_secs(60);

/// The most a frame or message from the client may hold, in bytes. The socket expects nothing
/// from the client but pings and a close, so a few KiB is far more than it needs, and a frame
/// larger than that is refused before it is buffered (the default is 64 MiB).
pub const MAX_CLIENT_MESSAGE_BYTES: usize = 4 * 1024;

/// Whether a frame is only a ping or a pong: all a client may send besides a close.
fn is_control(message: &Message) -> bool {
    matches!(message, Message::Ping(_) | Message::Pong(_))
}

/// How long a socket opened with a token that expires at `expires_at` (Unix seconds) may stay
/// open at `now`; zero when the token is already past it.
pub fn until_expiry(expires_at: i64, now: i64) -> Duration {
    Duration::from_secs(u64::try_from(expires_at.saturating_sub(now)).unwrap_or(0))
}

/// Serves one socket until either side closes, the session ends or the token that opened it
/// expires: forwards the nudges of any of `owners`, ignores pings and pongs and ends on a close
/// or on any other frame the client sends.
///
/// A socket outlives the request that opened it, so the request's authentication has to be
/// enforced for as long as it is open. It closes at `lifetime` (the access token's remaining
/// time: a client reconnects with a fresh token), and every [`RECHECK_EVERY`] it asks
/// `still_valid`, which says whether the session still stands (the security stamp, the device
/// and its key), so a password change, a sign-out or a detected refresh-token reuse ends the
/// stream within a minute instead of at the token's end. At the same check `current_owners` gives
/// the owners the account syncs now (`None` when it can't be read), so a member removed from a space
/// stops getting that space's nudges within a minute too, not at the token's end.
pub async fn serve_socket<F, Fut, G, Own>(
    mut socket: WebSocket,
    hub: LiveHub,
    mut owners: Vec<Owner>,
    lifetime: Duration,
    mut still_valid: F,
    mut current_owners: G,
) where
    F: FnMut() -> Fut + Send,
    Fut: Future<Output = bool> + Send,
    G: FnMut() -> Own + Send,
    Own: Future<Output = Option<Vec<Owner>>> + Send,
{
    let mut nudges = hub.subscribe();
    let expiry = tokio::time::sleep(lifetime);
    tokio::pin!(expiry);
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK_EVERY, RECHECK_EVERY);
    loop {
        tokio::select! {
            () = &mut expiry => break,
            _ = recheck.tick() => {
                if !still_valid().await {
                    break;
                }
                // A member taken out of a space since the socket opened gets no more of its
                // nudges.
                refresh_owners(&mut owners, &mut current_owners).await;
            }
            nudge = nudges.recv() => {
                let send = match nudge {
                    Ok(o) if wants(&owners, o) => true,
                    Ok(_) => false,
                    // Missed some nudges: one more is the right answer to all of them.
                    Err(RecvError::Lagged(_)) => true,
                    Err(RecvError::Closed) => break,
                };
                if send && socket.send(Message::Text(SYNC_FRAME.into())).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    None | Some(Err(_) | Ok(Message::Close(_))) => break,
                    Some(Ok(message)) if is_control(&message) => {}
                    // The socket only ever sends: a client that sends data is not one of ours.
                    Some(Ok(_)) => break,
                }
            }
        }
    }
    // Tell the client why the stream stopped; a failure just means it is gone already.
    let _ = socket.send(Message::Close(None)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_offers_its_credentials_as_subprotocols() {
        let offered = |value: &'static str| {
            let mut headers = HeaderMap::new();
            headers.insert(SEC_WEBSOCKET_PROTOCOL, HeaderValue::from_static(value));
            page_headers(&headers)
        };
        let (access, proof) =
            offered("kemlock-live, kemlock-access.a.b-c_d, kemlock-proof.x.y.z").expect("both");
        assert_eq!(access, "DPoP a.b-c_d");
        assert_eq!(proof, "x.y.z");
        assert!(access.is_sensitive() && proof.is_sensitive());
        // One without the other is no credential.
        assert!(offered("kemlock-live, kemlock-access.a").is_none());
        assert!(offered("kemlock-live, kemlock-proof.x").is_none());
        assert!(offered("kemlock-live").is_none());
        assert!(page_headers(&HeaderMap::new()).is_none());
    }
    use kemlock_domain::{Hlc, ServerId, UserId};

    fn change() -> ChangeId {
        ChangeId {
            origin: ServerId::random(),
            seq: 1,
            hlc: Hlc(1),
        }
    }

    #[tokio::test]
    async fn a_nudge_reaches_subscribers() {
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        let owner = Owner::User(UserId::random());
        hub.sync_now(owner, change()).await;
        assert_eq!(rx.recv().await.expect("a nudge"), owner);
    }

    #[test]
    fn a_socket_lives_until_its_token_expires() {
        assert_eq!(until_expiry(1_000, 400), Duration::from_secs(600));
        assert_eq!(until_expiry(1_000, 1_000), Duration::ZERO);
        // A token already past its end gets no time at all, never a wrapped huge one.
        assert_eq!(until_expiry(1_000, 5_000), Duration::ZERO);
        assert_eq!(until_expiry(i64::MIN, i64::MAX), Duration::ZERO);
    }

    #[test]
    fn a_client_may_send_pings_and_pongs_and_nothing_else() {
        assert!(is_control(&Message::Ping(Vec::<u8>::new().into())));
        assert!(is_control(&Message::Pong(Vec::<u8>::new().into())));
        assert!(!is_control(&Message::Text("x".into())));
        assert!(!is_control(&Message::Binary(vec![1].into())));
        assert!(!is_control(&Message::Close(None)));
    }
    #[tokio::test]
    async fn a_removed_members_space_stops_nudging_their_socket_at_the_next_check() {
        let user = Owner::User(UserId::random());
        let space = Owner::Space(kemlock_domain::SpaceId::random());
        let mut owners = vec![user, space];
        assert!(wants(&owners, space) && wants(&owners, user));
        assert!(
            wants(&owners, EVERYONE),
            "a nudge for everyone reaches every socket"
        );

        // The member is taken out of the space: what the account syncs now is its vault alone.
        let mut now = move || async move { Some(vec![user]) };
        refresh_owners(&mut owners, &mut now).await;
        assert!(wants(&owners, user));
        assert!(
            !wants(&owners, space),
            "the space no longer reaches the socket"
        );

        // A read that fails changes nothing.
        let mut failing = || async { None };
        refresh_owners(&mut owners, &mut failing).await;
        assert_eq!(owners, vec![user]);
    }

    #[test]
    fn an_account_holds_only_so_many_sockets_and_a_closed_one_frees_its_place() {
        let sockets = LiveSockets::default();
        let ana = UserId::random();
        let bob = UserId::random();
        let slots: Vec<_> = (0..3)
            .map(|_| sockets.admit(ana, 3).expect("a place"))
            .collect();
        assert!(sockets.admit(ana, 3).is_none(), "the fourth is refused");
        assert_eq!(sockets.held(ana), 3);
        // Another account has places of its own.
        let _bobs = sockets.admit(bob, 3).expect("a place for another account");
        drop(slots);
        assert_eq!(sockets.held(ana), 0);
        assert!(
            sockets.admit(ana, 3).is_some(),
            "closed sockets free their places"
        );
        assert_eq!(sockets.held(bob), 1);
    }

    #[tokio::test]
    async fn a_nudge_with_nobody_listening_is_fine() {
        let hub = LiveHub::new();
        hub.sync_now(Owner::User(UserId::random()), change()).await;
    }

    #[tokio::test]
    async fn with_an_outbound_a_commit_goes_there_and_not_to_the_sockets() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let hub = LiveHub::new().with_outbound({
            let seen = seen.clone();
            move |owner, nudge| seen.lock().expect("lock").push((owner, nudge))
        });
        let mut rx = hub.subscribe();
        let owner = Owner::User(UserId::random());
        hub.sync_now(owner, change()).await;
        assert_eq!(*seen.lock().expect("lock"), vec![(owner, Nudge::Sync)]);
        assert!(rx.try_recv().is_err(), "the sockets wait for the fan-out");
        // The fan-out delivers it back with `nudge`.
        hub.nudge(owner);
        assert_eq!(rx.recv().await.expect("a nudge"), owner);
    }

    #[tokio::test]
    async fn a_sign_in_request_goes_out_as_one_and_the_sockets_only_sync() {
        use kemlock_app::devices::DeviceNotices;

        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let user = UserId::random();
        let expires_at = time::OffsetDateTime::UNIX_EPOCH;
        let out = LiveHub::new().with_outbound({
            let seen = seen.clone();
            move |owner, nudge| seen.lock().expect("lock").push((owner, nudge))
        });
        out.notices().nudge_approval(user, expires_at);
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![(Owner::User(user), Nudge::Approval { expires_at })]
        );
        // With no fan-out the hub's own sockets hear of it as of any change.
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        hub.notices().nudge_approval(user, expires_at);
        assert_eq!(rx.recv().await.expect("a nudge"), Owner::User(user));
    }

    #[tokio::test]
    async fn a_nudge_for_everyone_reaches_every_subscriber() {
        let hub = LiveHub::new();
        let mut rx = hub.subscribe();
        hub.nudge_all();
        assert_eq!(rx.recv().await.expect("a nudge"), EVERYONE);
    }

    #[test]
    fn the_hub_logs_notices_until_a_sender_is_set() {
        assert!(format!("{:?}", LiveHub::new()).contains("mail: false"));
    }
}
