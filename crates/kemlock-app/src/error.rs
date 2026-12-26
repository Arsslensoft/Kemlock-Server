//! What a use case can fail with. The API layer maps each variant to a status and a problem type.

use crate::ports::{CryptoError, StoreError};
use kemlock_domain::{ItemError, ItemId, Revision, SetupError, SpaceId};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AppError {
    /// The request is well-formed JSON but breaks a rule; the text says which, never why a
    /// secret failed.
    #[error("invalid request: {0}")]
    Invalid(&'static str),
    /// Wrong credentials, code or token. Deliberately says nothing more.
    #[error("unauthorized")]
    Unauthorized,
    /// A wrong, used or expired code (authenticator app, mailed or recovery) at the second step of
    /// a sign-in whose first step was right. Logged as a failed attempt, as `Unauthorized` is.
    #[error("the code is wrong or has expired")]
    CodeWrong,
    /// A genuine sign-in challenge that is too old, or whose account has ended its sessions since
    /// the first step: the sign-in starts again from there. A challenge this server did not seal is
    /// [`AppError::Invalid`].
    #[error("the sign-in challenge has expired")]
    ChallengeExpired,
    /// A session ended for a reason the device should show: `"refresh-token-reuse"`,
    /// `"device-key-changed"`, `"expired"`, `"account-disabled"`, `"account-being-deleted"` or
    /// `"security-stamp-changed"` or `"signed-out"`.
    #[error("session ended: {0}")]
    SessionEnded(&'static str),
    #[error("forbidden")]
    Forbidden,
    /// An account this server kept after another server stopped sharing it, which no admin has
    /// allowed yet: it gets no password, passkey or single sign-on.
    #[error("an admin has not allowed this account yet")]
    AwaitsAdmin,
    /// Browser web-vault sessions (`KemlockWeb`) are disabled for this server or account.
    #[error("web vault access is disabled")]
    WebVaultDisabled,
    /// An admin disabled the account: no session, whatever the
    /// credentials.
    #[error("the account is disabled")]
    AccountDisabled,
    /// The account's owner deleted it and its grace period is running: no session until an admin
    /// cancels the deletion or the account is erased. Said only to whoever proved the credentials.
    #[error("the account is being deleted")]
    AccountBeingDeleted,
    /// The account was made while "verify the email of a new account" was on and its address isn't
    /// confirmed yet: no session and no use until the link mailed to it is opened. Said only to
    /// whoever proved the credentials.
    #[error("the account's email address isn't confirmed")]
    EmailNotConfirmed,
    /// A space the account is an ordinary member of requires single sign-on, so this way in is
    /// closed to it.
    #[error("space {space} requires single sign-on")]
    SsoRequired { space: SpaceId },
    #[error("not found")]
    NotFound,
    /// A write over a revision the writer hadn't seen.
    #[error("item {item} changed: stored revision is {current:?}")]
    Conflict {
        item: ItemId,
        current: Option<Revision>,
    },
    /// A wrap of the root key was written for a key version the account no longer has: it replaced
    /// its keys after the device unlocked. The device unlocks again and redoes the write.
    #[error("the account's key version is {current}")]
    StaleKeyVersion { current: u32 },
    /// A pending change of address predates credential versioning or has older credential versions
    /// than the account now holds.
    #[error("the pending change of address is stale")]
    EmailChangeStale,
    /// Deleting the passkey would leave an account with no master password and no confirmed SSO
    /// identity with no way to sign in.
    #[error("cannot remove the account's last way to sign in")]
    LastWayIn,
    #[error("already exists")]
    Duplicate,
    /// A write of an item whose id another owner holds: `already-exists`, naming the id the
    /// writer sent, so the client can give its item another one.
    #[error("the id of item {item} is taken")]
    ItemTaken { item: ItemId },
    /// The cursor is older than the tombstone horizon: start again without one.
    #[error("a full sync is required")]
    FullSyncRequired,
    /// Too many tries; try again after this many seconds.
    #[error("slow down: try again in {retry_after_secs} s")]
    SlowDown { retry_after_secs: u64 },
    #[error(transparent)]
    Setup(SetupError),
    /// A domain rule other than a stale revision refused an item write.
    #[error(transparent)]
    Item(ItemError),
    /// The store failed; the message is for logs only.
    #[error("store failure: {0}")]
    Store(String),
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Conflict { item, current } => AppError::Conflict { item, current },
            StoreError::Duplicate => AppError::Duplicate,
            StoreError::ItemTaken { item } => AppError::ItemTaken { item },
            StoreError::NotFound => AppError::NotFound,
            StoreError::StaleKeyVersion { current } => AppError::StaleKeyVersion { current },
            StoreError::EmailChangeStale => AppError::EmailChangeStale,
            StoreError::LastWayIn => AppError::LastWayIn,
            StoreError::PasswordlessNotReady => AppError::Invalid(
                "removing the master password requires at least 2 PRF passkeys and a current Recovery Kit",
            ),
            StoreError::Space(rule) => AppError::from(crate::spaces::SpacesError::Rule(rule)),
            StoreError::Backend(message) => AppError::Store(message),
        }
    }
}

impl From<CryptoError> for AppError {
    fn from(_: CryptoError) -> Self {
        AppError::Invalid("a cryptographic message is invalid")
    }
}

impl From<SetupError> for AppError {
    fn from(e: SetupError) -> Self {
        AppError::Setup(e)
    }
}

impl AppError {
    /// The refusal of a second step's code check: the `Unauthorized` it answers is a wrong code.
    pub(crate) fn of_step_code(self) -> Self {
        match self {
            AppError::Unauthorized => AppError::CodeWrong,
            other => other,
        }
    }

    /// An item rule failure; a stale write becomes a `Conflict` naming the item, and an id under
    /// another owner becomes `ItemTaken`, as the store would answer it.
    pub fn from_item(item: ItemId, e: ItemError) -> Self {
        match e {
            ItemError::Stale { current, .. } => AppError::Conflict { item, current },
            ItemError::Taken => AppError::ItemTaken { item },
            other => AppError::Item(other),
        }
    }
}
