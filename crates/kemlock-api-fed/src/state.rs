//! What the federation routes share: the replication engine, the handshake nonce cache and an
//! optional channel of events for the console and the replication job.

use kemlock_domain::{Owner, ServerId};
use kemlock_federation::{FedStore, NonceCache, Replica};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError};
use tokio::sync::Mutex;
use tokio::sync::mpsc::UnboundedSender;

/// How many hellos that fail their checks one source address may send in a minute before its
/// hellos are refused unread. A hello that holds costs the sender nothing against this: a paired
/// server's own are counted per server, once they hold.
pub const FAILED_HELLOS_PER_MINUTE: u32 = 20;
/// The most addresses whose failed hellos are counted at once.
const MAX_SOURCES: usize = 8192;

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
    pub(crate) events: Option<UnboundedSender<FedEvent>>,
}

impl<S> Clone for FedState<S> {
    fn clone(&self) -> Self {
        FedState {
            replica: self.replica.clone(),
            nonces: self.nonces.clone(),
            failed_hellos: self.failed_hellos.clone(),
            events: self.events.clone(),
        }
    }
}

impl<S: FedStore> FedState<S> {
    pub fn new(replica: Arc<Replica<S>>) -> FedState<S> {
        FedState {
            replica,
            nonces: Arc::new(Mutex::new(NonceCache::new())),
            failed_hellos: Arc::new(std::sync::Mutex::new(FailedHellos::default())),
            events: None,
        }
    }

    /// Sends [`FedEvent`]s to `events`.
    pub fn with_events(mut self, events: UnboundedSender<FedEvent>) -> FedState<S> {
        self.events = Some(events);
        self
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

    pub(crate) fn emit(&self, event: FedEvent) {
        if let Some(events) = &self.events {
            // A receiver that is gone is not an error here.
            let _ = events.send(event);
        }
    }
}
