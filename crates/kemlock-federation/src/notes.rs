//! What this server knows about its peers only until it restarts. Each is said again at a later
//! visit, or stops mattering.

use kemlock_domain::{Owner, ServerId, VersionVector};
use std::collections::{HashMap, HashSet};

/// Why a server this one stopped copying a vault to still holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// It calls itself the vault's home: two servers do.
    Home,
    /// The vault's account lives there, so nothing of it is erased.
    OwnAccount,
    /// It holds changes this server has not taken yet: deleting its copy would lose them.
    Unsynced,
    /// It holds Sends that were made there, which only it has.
    Sends,
    /// It refused for another reason, such as running a version that can't remove a copy.
    Other,
    /// It holds files larger than this server takes.
    TooLarge,
    /// This hour's bytes of files from it are used up.
    Paused,
    /// Taking back what it holds failed: this server's log says how.
    Failed,
}

impl Kept {
    pub fn as_str(self) -> &'static str {
        match self {
            Kept::Home => "home",
            Kept::OwnAccount => "own-account",
            Kept::Unsynced => "unsynced",
            Kept::Sends => "sends",
            Kept::Other => "other",
            Kept::TooLarge => "too-large",
            Kept::Paused => "paused",
            Kept::Failed => "failed",
        }
    }
}

/// A pairing that ended since this server started, so the console can still name the server and
/// say which side ended it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ended {
    /// The first address it was paired at.
    pub address: String,
    /// The other server ended it, and asked this one to delete.
    pub by_peer: bool,
    /// Unix seconds.
    pub at: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Notes {
    /// The peers that answered a withdrawal by keeping the vault, and why.
    pub(crate) kept: HashMap<(ServerId, Owner), Kept>,
    /// The servers that stopped copying a vault here that this server kept, and why it did.
    pub(crate) stopped: HashMap<(ServerId, Owner), Kept>,
    /// What each vault's home said it holds, in the pulls this server answered. After a restart
    /// the home pulls again before it asks for anything that depends on it.
    pub(crate) taken: HashMap<(ServerId, Owner), VersionVector>,
    pub(crate) ended: HashMap<ServerId, Ended>,
    /// The offers this server, as a home, was last told still wait for the other admin.
    pub(crate) awaiting: HashSet<(ServerId, Owner)>,
    /// The vaults held here whose home answered that it doesn't share them with this server,
    /// without ever asking it to delete them: a pairing ended and made again, say.
    pub(crate) unshared: HashSet<(ServerId, Owner)>,
    /// The vault last taken back from each peer, before asking it to delete.
    pub(crate) tried: HashMap<ServerId, Owner>,
}

impl Notes {
    /// The pairing with `peer` ended: what was noted of its vaults is moot.
    pub(crate) fn end(&mut self, peer: ServerId, ended: Ended) {
        self.kept.retain(|(held, _), _| *held != peer);
        self.stopped.retain(|(held, _), _| *held != peer);
        self.taken.retain(|(held, _), _| *held != peer);
        self.awaiting.retain(|(held, _)| *held != peer);
        self.unshared.retain(|(held, _)| *held != peer);
        self.tried.remove(&peer);
        self.ended.insert(peer, ended);
    }
}
