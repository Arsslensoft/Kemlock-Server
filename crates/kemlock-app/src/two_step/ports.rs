//! The services the second steps call out to, and the settings that switch them on.

use crate::notices::Notices;
use crate::ports::StoreError;
use kemlock_domain::UserId;
use std::future::Future;

/// The settings of the second steps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoStepSettings {
    /// Whether an emailed code is offered. Without a mailer the codes would never
    /// arrive.
    pub email_enabled: bool,
    /// Whether the emailed code follows the mailer instead of `email_enabled`: set when
    /// the setting isn't, so SMTP saved in the admin console after the start turns the
    /// method on (and taking it away turns it off) without a restart.
    pub email_follows_mailer: bool,
    /// What `email_follows_mailer` asks, at each use. The server sets it to its notice sender
    /// (which asks the live mailer); settings copied into other parts keep the handle, so they all
    /// see the SMTP settings of the moment, not those of the start.
    pub email_mail: MailReady,
    /// How many digits a code has (6).
    pub email_token_size: u8,
    /// How long a code works, in seconds (600).
    pub email_expiration_secs: u32,
    /// How many wrong entries a code survives (3).
    pub email_attempts_limit: u8,
}

impl TwoStepSettings {
    /// Whether an emailed code is offered now: `email_enabled` when it was set, else whether
    /// the server really mails at this moment.
    pub fn email_offered(&self) -> bool {
        if self.email_follows_mailer {
            self.email_mail.ready()
        } else {
            self.email_enabled
        }
    }
}

/// A handle that says whether the server can mail right now: it asks the notice sender, which asks
/// the live mailer. Cheap to clone; a default one says no.
#[derive(Clone, Default)]
pub struct MailReady(Option<Notices>);

impl MailReady {
    /// Asks `notices` at each use.
    pub fn of(notices: &Notices) -> Self {
        MailReady(Some(notices.clone()))
    }

    /// Whether mail goes out now.
    pub fn ready(&self) -> bool {
        self.0.as_ref().is_some_and(Notices::mails)
    }
}

impl std::fmt::Debug for MailReady {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("MailReady").field(&self.ready()).finish()
    }
}

/// Handles are equal when both are set or both are not: what they ask is the server's, not a
/// value of the settings.
impl PartialEq for MailReady {
    fn eq(&self, other: &Self) -> bool {
        self.0.is_some() == other.0.is_some()
    }
}

impl Eq for MailReady {}

impl Default for TwoStepSettings {
    /// Nothing offered, with the default numbers.
    fn default() -> Self {
        TwoStepSettings {
            email_enabled: false,
            email_follows_mailer: false,
            email_mail: MailReady::default(),
            email_token_size: 6,
            email_expiration_secs: 600,
            email_attempts_limit: 3,
        }
    }
}

/// Tries made at one secret of one account (a second-step code, a request for an emailed code),
/// counted in a window and kept in the database, so a guess can't be made at the speed of the
/// network by many addresses, and a restart doesn't give the tries back. A caller counts a try
/// before it checks the secret, so tries that arrive together are each counted.
pub trait TryRepo: Send + Sync {
    /// Counts one try of `kind` for `user` at `now` (Unix seconds) and returns how many tries the
    /// window holds, this one included. A window begins at its first try and ends `window_secs`
    /// seconds later; the first try after that begins a new one. `NotFound` when there is no such
    /// user.
    fn count_try(
        &self,
        user: UserId,
        kind: &str,
        now: i64,
        window_secs: i64,
    ) -> impl Future<Output = Result<u32, StoreError>> + Send;

    /// Forgets the tries of `kind` for `user`, as a right answer does.
    fn forget_tries(
        &self,
        user: UserId,
        kind: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}
