//! What this server knows about its peers only until it restarts. Each is said again at a later
//! visit, or stops mattering.

use kemlock_domain::{Owner, ServerId};
use std::collections::{HashMap, HashSet};

/// Why a server this one stopped copying a vault to still holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// It calls itself the vault's home: two servers do.
    Home,
    /// The vault's account lives there, so nothing of it is erased.
    OwnAccount,
    /// It refused for another reason, such as running a version that can't remove a copy.
    Other,
}

impl Kept {
    pub fn as_str(self) -> &'static str {
        match self {
            Kept::Home => "home",
            Kept::OwnAccount => "own-account",
            Kept::Other => "other",
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Notes {
    /// The peers that answered a withdrawal by keeping the vault, and why.
    pub(crate) kept: HashMap<(ServerId, Owner), Kept>,
    /// The servers that stopped copying a vault here that this server kept.
    pub(crate) stopped: HashSet<(ServerId, Owner)>,
}
