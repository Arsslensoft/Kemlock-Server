//! What changing the profile can fail with, beside the failures every use case has.

use crate::error::AppError;
use crate::ports::{CryptoError, StoreError};

/// The API maps each variant to a status and a problem type of its own, so a client can say what
/// is wrong in words instead of a bare "forbidden".
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// The name and the address come from the identity provider, which changes them.
    #[error("the name and the address come from the identity provider")]
    SsoManaged,
    /// The account signs in without a master password (single sign-on made it), so there is none
    /// to change.
    #[error("the account has no master password")]
    NoPassword,
    /// Another account has that address. Said only when a link is opened for an address someone
    /// took meanwhile: asking for an address never says it, or the request would tell who has an
    /// account.
    #[error("that address belongs to another account")]
    EmailTaken,
    /// The account changed while the change was being made (a write of its own, a second change at
    /// once): nothing was written, and asking again is safe.
    #[error("the account changed meanwhile")]
    AccountChanged,
    /// The link's token is unknown, spent or out of time. Never says which.
    #[error("the link is not valid or has run out")]
    EmailChangeInvalid,
    /// The pending change of address was made before credential versions were recorded, or the
    /// account's credentials moved on since it was requested. The ask is dropped.
    #[error("the pending change of address is stale")]
    EmailChangeStale,
    /// The server sends no mail, so a new address can't be checked.
    #[error("the server sends no mail, so a new address can't be checked")]
    MailOff,
    /// The mail with the link could not be sent.
    #[error("the mail with the link could not be sent")]
    MailFailed,
    /// Removing the master password requires at least 2 PRF-capable passkeys and a current Recovery Kit.
    #[error(
        "removing the master password requires at least 2 PRF passkeys and a current Recovery Kit"
    )]
    PasswordlessNotReady,
    /// The account's OPAQUE record is under the active epoch already, so there is nothing to
    /// re-key.
    #[error("the account's record is under the active OPRF epoch already")]
    EpochCurrent,
    /// The registration ticket was issued under an OPRF epoch that is no longer active or a
    /// different authentication protocol than the one being written: start again.
    #[error("the registration ticket no longer matches the active epoch or protocol")]
    SignInAgain,
    #[error(transparent)]
    App(#[from] AppError),
}

impl From<StoreError> for ProfileError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::EmailChangeStale => ProfileError::EmailChangeStale,
            StoreError::PasswordlessNotReady => ProfileError::PasswordlessNotReady,
            other => ProfileError::App(AppError::from(other)),
        }
    }
}

impl From<CryptoError> for ProfileError {
    fn from(e: CryptoError) -> Self {
        ProfileError::App(AppError::from(e))
    }
}
