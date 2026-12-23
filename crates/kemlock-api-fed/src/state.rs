//! What the federation routes share: the replication engine, the handshake nonce cache and an
//! optional channel of events for the console and the replication job.

use kemlock_domain::{Owner, ServerId};
use kemlock_federation::{FedStore, NonceCache, Replica};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;

/// How many hellos that fail their checks one source address may send in a minute before its
/// hellos are refused unread. A hello that holds costs the sender nothing against this: a paired
/// server's own are counted per server, once they hold.
pub const FAILED_HELLOS_PER_MINUTE: u32 = 20;
/// How many key records one source address (an IPv6 one by its `/64`) may post to
/// `POST /fed/v1/keys` in a minute before it is answered `429 Too Many Requests`. Key rotations
/// and revocations are rare, so this is far above legitimate traffic while bounding signature
/// verification work from unauthenticated callers.
pub const KEY_RECORDS_PER_MINUTE: u32 = 20;
/// How many key records all source addresses together may post to `POST /fed/v1/keys` in a
/// minute.
pub const KEY_RECORDS_PER_MINUTE_ALL: u32 = 300;
/// The most addresses whose failed hellos or key-record posts are counted at once.
const MAX_SOURCES: usize = 8192;

/// The most sessions one paired server may hold open at once. A visit is one session and each file
/// fetched on demand is another, so this is far above what an honest peer needs, and keeps one
/// that opens them and stays from using up the listener's connections.
pub const MAX_SESSIONS_PER_PEER: u32 = 64;
/// How long an open session may go without a frame before it is let go: longer than a whole visit
/// may take, so an honest peer busy with what it was sent is never cut.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The sessions each peer holds open.
type Sessions = Arc<std::sync::Mutex<HashMap<ServerId, u32>>>;

/// One of a peer's sessions; dropping it gives the place back.
pub(crate) struct SessionSlot {
    sessions: Sessions,
    peer: ServerId,
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = sessions.get_mut(&self.peer) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                sessions.remove(&self.peer);
            }
        }
    }
}

/// The network a source address is counted as: an IPv6 address by its `/64`, which is what one
/// subscriber is given, so one host can't take a fresh address for each request; an IPv4 address
/// as it is.
fn network_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
    }
}

/// Requests counted in the current minute.
#[derive(Debug, Default)]
struct Window {
    started: u64,
    count: u32,
}

impl Window {
    /// Counts one request at `now` against `limit`, returning `Err(retry_after_secs)` when over.
    fn allow(&mut self, now: u64, limit: u32) -> Result<(), u64> {
        if now >= self.started.saturating_add(60) {
            self.started = now;
            self.count = 0;
        }
        self.count = self.count.saturating_add(1);
        if self.count <= limit {
            Ok(())
        } else {
            Err(self.started.saturating_add(60).saturating_sub(now).max(1))
        }
    }
}

/// Per-source and global rate limits for `POST /fed/v1/keys`.
#[derive(Debug, Default)]
pub(crate) struct KeyRecordLimits {
    all: Window,
    by_source: HashMap<Option<IpAddr>, Window>,
}

impl KeyRecordLimits {
    /// Counts one `POST /fed/v1/keys` request from `source` (`None` when the server doesn't say
    /// where it came from, as in router-only tests). Returns `Err(retry_after_secs)` when over
    /// either the per-source or global limit.
    pub(crate) fn allow(&mut self, source: Option<IpAddr>, now: u64) -> Result<(), u64> {
        let source = source.map(network_of);
        if self.by_source.len() >= MAX_SOURCES && !self.by_source.contains_key(&source) {
            self.by_source
                .retain(|_, w| now < w.started.saturating_add(60));
            if self.by_source.len() >= MAX_SOURCES {
                return Err(60);
            }
        }
        // Check the per-source window first so one noisy host cannot drain the global limit for
        // legitimate peers.
        self.by_source
            .entry(source)
            .or_default()
            .allow(now, KEY_RECORDS_PER_MINUTE)?;
        self.all.allow(now, KEY_RECORDS_PER_MINUTE_ALL)
    }
}

/// Failed hellos per source address in the current minute: when it started, and how many.
#[derive(Debug, Default)]
pub(crate) struct FailedHellos {
    by_source: HashMap<IpAddr, (u64, u32)>,
}

impl FailedHellos {
    /// Whether `source` has used its failed hellos for this minute.
    pub(crate) fn blocked(&self, source: IpAddr, now: u64) -> bool {
        self.by_source.get(&source).is_some_and(|(started, count)| {
            now < started.saturating_add(60) && *count >= FAILED_HELLOS_PER_MINUTE
        })
    }

    pub(crate) fn failed(&mut self, source: IpAddr, now: u64) {
        if self.by_source.len() >= MAX_SOURCES && !self.by_source.contains_key(&source) {
            self.by_source
                .retain(|_, (started, _)| now < started.saturating_add(60));
            if self.by_source.len() >= MAX_SOURCES {
                // Full of addresses that all failed this minute: the newcomer goes uncounted
                // rather than push out one that is.
                return;
            }
        }
        let entry = self.by_source.entry(source).or_insert((now, 0));
        if now >= entry.0.saturating_add(60) {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
    }
}

/// Something the federation routes saw that another part of the server acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FedEvent {
    /// A known server offered an identity key other than the pinned one: "Possible man in the
    /// middle". The session was refused. `offered` is the key it sent.
    KeyMismatch { offered: Vec<u8> },
    /// A session was refused; `reason` is for the log.
    Refused { reason: String },
    /// A peer showed it has more of a vault: the replication job should pull it.
    Nudge { peer: ServerId, vault: Owner },
}

/// The state of the `/fed/v1` routes. Cloning shares everything.
#[derive(Debug)]
pub struct FedState<S> {
    pub(crate) replica: Arc<Replica<S>>,
    pub(crate) nonces: Arc<Mutex<NonceCache>>,
    pub(crate) failed_hellos: Arc<std::sync::Mutex<FailedHellos>>,
    pub(crate) key_records: Arc<std::sync::Mutex<KeyRecordLimits>>,
    pub(crate) events: Option<UnboundedSender<FedEvent>>,
    sessions: Sessions,
    max_sessions_per_peer: u32,
    pub(crate) idle_timeout: Duration,
}

impl<S> Clone for FedState<S> {
    fn clone(&self) -> Self {
        FedState {
            replica: self.replica.clone(),
            nonces: self.nonces.clone(),
            failed_hellos: self.failed_hellos.clone(),
            key_records: self.key_records.clone(),
            events: self.events.clone(),
            sessions: self.sessions.clone(),
            max_sessions_per_peer: self.max_sessions_per_peer,
            idle_timeout: self.idle_timeout,
        }
    }
}

impl<S: FedStore> FedState<S> {
    pub fn new(replica: Arc<Replica<S>>) -> FedState<S> {
        FedState {
            replica,
            nonces: Arc::new(Mutex::new(NonceCache::new())),
            failed_hellos: Arc::new(std::sync::Mutex::new(FailedHellos::default())),
            key_records: Arc::new(std::sync::Mutex::new(KeyRecordLimits::default())),
            events: None,
            sessions: Sessions::default(),
            max_sessions_per_peer: MAX_SESSIONS_PER_PEER,
            idle_timeout: IDLE_TIMEOUT,
        }
    }

    /// Sends [`FedEvent`]s to `events`.
    pub fn with_events(mut self, events: UnboundedSender<FedEvent>) -> FedState<S> {
        self.events = Some(events);
        self
    }

    /// Replaces [`MAX_SESSIONS_PER_PEER`].
    pub fn with_max_sessions_per_peer(mut self, limit: u32) -> FedState<S> {
        self.max_sessions_per_peer = limit;
        self
    }

    /// Replaces [`IDLE_TIMEOUT`].
    pub fn with_idle_timeout(mut self, timeout: Duration) -> FedState<S> {
        self.idle_timeout = timeout;
        self
    }

    /// A place for one more session of `peer`, or `None` when it holds as many as it may.
    pub(crate) fn open_session(&self, peer: ServerId) -> Option<SessionSlot> {
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let open = sessions.entry(peer).or_insert(0);
        if *open >= self.max_sessions_per_peer {
            return None;
        }
        *open += 1;
        Some(SessionSlot {
            sessions: self.sessions.clone(),
            peer,
        })
    }

    pub fn replica(&self) -> &Arc<Replica<S>> {
        &self.replica
    }

    /// Whether hellos from `source` are refused unread: it sent too many that failed.
    pub(crate) fn hello_blocked(&self, source: IpAddr, now: u64) -> bool {
        self.failed_hellos
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .blocked(source, now)
    }

    /// Counts a hello from `source` that failed its checks.
    pub(crate) fn hello_failed(&self, source: IpAddr, now: u64) {
        self.failed_hellos
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .failed(source, now);
    }

    /// Counts one `POST /fed/v1/keys` request from `source`; returns `Err(retry_after_secs)` when
    /// the source or the server is over its per-minute limit.
    pub(crate) fn allow_key_record(&self, source: Option<IpAddr>, now: u64) -> Result<(), u64> {
        self.key_records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .allow(source, now)
    }

    pub(crate) fn emit(&self, event: FedEvent) {
        if let Some(events) = &self.events {
            // A receiver that is gone is not an error here.
            let _ = events.send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().expect("an address"))
    }

    #[test]
    fn key_record_limits_cap_one_source_without_blocking_others_and_reset() {
        let mut limits = KeyRecordLimits::default();
        let noisy = ip("198.51.100.1");
        let quiet = ip("198.51.100.2");
        for _ in 0..KEY_RECORDS_PER_MINUTE {
            assert_eq!(limits.allow(noisy, 100), Ok(()));
        }
        assert_eq!(limits.allow(noisy, 105), Err(55));
        // Even a burst past the per-source cap does not drain the global bucket for others.
        for _ in 0..KEY_RECORDS_PER_MINUTE_ALL {
            assert!(limits.allow(noisy, 106).is_err());
        }
        assert_eq!(limits.allow(quiet, 106), Ok(()));
        // A minute later the noisy source's window resets.
        assert_eq!(limits.allow(noisy, 160), Ok(()));
    }

    #[test]
    fn key_record_limits_group_ipv6_by_64_and_enforce_global_and_table_caps() {
        let mut limits = KeyRecordLimits::default();
        for n in 0..KEY_RECORDS_PER_MINUTE {
            assert_eq!(
                limits.allow(ip(&format!("2001:db8:1:2::{:x}", n + 1)), 100),
                Ok(())
            );
        }
        assert!(limits.allow(ip("2001:db8:1:2::ffff"), 101).is_err());
        assert_eq!(limits.allow(ip("2001:db8:1:3::1"), 101), Ok(()));

        // Global limit across distinct hosts.
        let mut global = KeyRecordLimits::default();
        let mut allowed = 0;
        for n in 0..=(KEY_RECORDS_PER_MINUTE_ALL + 10) {
            let src = Some(IpAddr::from([10, 0, (n >> 8) as u8, (n & 0xff) as u8]));
            if global.allow(src, 100).is_ok() {
                allowed += 1;
            }
        }
        assert_eq!(allowed, KEY_RECORDS_PER_MINUTE_ALL);

        // Bounded source table.
        let mut bounded = KeyRecordLimits::default();
        for n in 0..MAX_SOURCES as u32 {
            bounded.by_source.insert(
                Some(IpAddr::from([10, (n >> 16) as u8, (n >> 8) as u8, n as u8])),
                Window {
                    started: 100,
                    count: 1,
                },
            );
        }
        assert_eq!(bounded.allow(ip("203.0.113.1"), 110), Err(60));
        assert!(bounded.by_source.len() <= MAX_SOURCES);
        assert_eq!(bounded.allow(ip("203.0.113.1"), 170), Ok(()));
    }
}
