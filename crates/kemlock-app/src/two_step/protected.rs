//! Protected actions: a one-time code mailed to
//! the account stands in for the master password on the calls that take either (`otp` beside
//! `masterPasswordHash`), for a person who has no password to type, such as one who signed in with
//! a device or a single sign-on.
//!
//! One code at a time per account. Asking again within 30 seconds is refused, and a code asked for
//! after that replaces the one before. A code works for the emailed-code lifetime (the same
//! setting as an emailed second-step code) and survives the emailed-code attempts limit of wrong entries; the
//! state is [`ProtectedData`], sealed, in the stored challenges (`ChallengeKind::ProtectedAction`).

use super::TwoStep;
use super::data::{open, same, sealed};
use crate::error::AppError;
use crate::notices::{Notice, ProtectedActionNotice, ReportsEmailProofNotice};
use crate::passkeys::{ChallengeKind, ChallengeRepo};
use crate::platform::Platform;
use crate::ports::{SecretSeal, StoreError, TwoFactorRepo};
use kemlock_domain::{User, UserId};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

/// `SecretSeal` purpose of a protected action's state.
pub(crate) const PURPOSE_PROTECTED: &str = "protected-action";

/// `SecretSeal` purpose of the state of the code that proves the email of a security report lookup.
pub(crate) const PURPOSE_REPORTS_EMAIL: &str = "reports-email-proof";

/// Where one kind of mailed code keeps its state: the stored challenge it lives in and the purpose
/// it is sealed under. Two kinds never share a slot, so a code mailed for one can't answer the
/// other.
#[derive(Clone, Copy)]
struct CodeSlot {
    kind: ChallengeKind,
    purpose: &'static str,
    /// Whether the code needs only a mailer that sends now. A protected action's code also needs
    /// the emailed-code method to be offered (`KEMLOCK_EMAIL_2FA`); the code that proves an email
    /// for a report doesn't use that method, so its switch doesn't apply to it.
    mail_only: bool,
}

/// The code of a protected action (showing the recovery code, changing a second step).
const PROTECTED_SLOT: CodeSlot = CodeSlot {
    kind: ChallengeKind::ProtectedAction,
    purpose: PURPOSE_PROTECTED,
    mail_only: false,
};

/// The code that proves the account's email before it may be looked up in a breach database.
const REPORTS_SLOT: CodeSlot = CodeSlot {
    kind: ChallengeKind::ReportsEmail,
    purpose: PURPOSE_REPORTS_EMAIL,
    mail_only: true,
};

/// How long a person must wait before another code is sent.
pub const PROTECTED_REQUEST_DELAY_SECS: i64 = 30;

/// How long a spent or expired state is kept, so a late entry is told the code ran out and is not
/// mistaken for never having asked.
const KEEP_AFTER_EXPIRY: Duration = Duration::hours(1);

/// What is kept of a code.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct ProtectedData {
    token: String,
    /// When the code was sent, in Unix seconds.
    token_sent: i64,
    /// The wrong entries so far.
    attempts: u64,
    /// What the code was mailed for, when it is for something that can change before it is
    /// entered: a keyed hash of the address it went to. A code is good only for the same value
    /// at entry. Nothing for the codes that don't need it (and for states stored before it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_to: Option<Vec<u8>>,
}

/// Why a protected action's code wasn't sent or accepted. Each has a message of its own.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtectedError {
    /// The server can't mail.
    #[error("email is disabled for this server")]
    Disabled,
    /// A code was sent less than 30 seconds ago; this many seconds to wait.
    #[error("wait {0} seconds before asking for another code")]
    Wait(i64),
    /// No code was asked for (or it was used up).
    #[error("no code was asked for")]
    NotFound,
    /// The code ran out of time or of attempts.
    #[error("the code has expired")]
    Expired,
    /// The code is wrong.
    #[error("the code is invalid")]
    Invalid,
    #[error(transparent)]
    App(#[from] AppError),
}

impl From<StoreError> for ProtectedError {
    fn from(e: StoreError) -> Self {
        ProtectedError::App(e.into())
    }
}

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    fn protected_lifetime(&self) -> Duration {
        Duration::seconds(i64::from(self.settings.email_expiration_secs))
    }

    /// When the stored state of a code sent at `sent` goes: later than the code does.
    fn protected_keep_until(&self, sent: i64) -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(sent).unwrap_or(OffsetDateTime::UNIX_EPOCH)
            + self.protected_lifetime()
            + KEEP_AFTER_EXPIRY
    }

    async fn code_store(
        &self,
        slot: CodeSlot,
        user: UserId,
        data: &ProtectedData,
    ) -> Result<(), StoreError> {
        self.challenges
            .put_challenge(
                user,
                slot.kind,
                &sealed(&self.seal, slot.purpose, data),
                self.protected_keep_until(data.token_sent),
            )
            .await
    }

    /// Makes and keeps a new code for `user` in `slot`, replacing any earlier code once 30 seconds
    /// have passed since it was sent, and returns it for the caller to mail.
    async fn code_issue(
        &self,
        slot: CodeSlot,
        user: UserId,
        bound_to: Option<&[u8]>,
    ) -> Result<String, ProtectedError> {
        let offered = if slot.mail_only {
            self.notices.mails()
        } else {
            self.email_on()
        };
        if !offered {
            return Err(ProtectedError::Disabled);
        }
        let now = self.env.now();
        let earlier = self.challenges.take_challenge(user, slot.kind, now).await?;
        if let Some(earlier) =
            earlier.and_then(|s| open::<ProtectedData, _>(&self.seal, slot.purpose, &s))
        {
            let elapsed = now.unix_timestamp() - earlier.token_sent;
            if elapsed < PROTECTED_REQUEST_DELAY_SECS {
                // Put back what was taken: the code before is still the one that works.
                self.code_store(slot, user, &earlier).await?;
                return Err(ProtectedError::Wait(PROTECTED_REQUEST_DELAY_SECS - elapsed));
            }
        }
        let code = super::data::numeric_code(&self.env, self.settings.email_token_size);
        let data = ProtectedData {
            token: code.clone(),
            token_sent: now.unix_timestamp(),
            attempts: 0,
            bound_to: bound_to.map(<[u8]>::to_vec),
        };
        self.code_store(slot, user, &data).await?;
        Ok(code)
    }

    /// Mails a one-time code to the account's address, replacing any earlier code once 30 seconds
    /// have passed since it was sent.
    pub async fn protected_request(&self, user: &User) -> Result<(), ProtectedError> {
        let code = self.code_issue(PROTECTED_SLOT, user.id, None).await?;
        self.notices
            .send(Notice::ProtectedAction(ProtectedActionNotice {
                to: user.email.clone(),
                code,
            }))
            .await;
        Ok(())
    }

    /// [`TwoStep::protected_request`] for the code that proves the account's email before a
    /// security report may look it up: its own slot, so it is not the code of a protected action,
    /// and its own mail. `address_mac` is a keyed hash of the address the code goes to: the code
    /// works only while [`TwoStep::reports_email_validate`] is given the same one, so an address
    /// changed between the mail and the entry can't be proven by a code sent to the old one.
    pub async fn reports_email_request(
        &self,
        user: &User,
        address_mac: &[u8],
    ) -> Result<(), ProtectedError> {
        let code = self
            .code_issue(REPORTS_SLOT, user.id, Some(address_mac))
            .await?;
        self.notices
            .send(Notice::ReportsEmailProof(ReportsEmailProofNotice {
                to: user.email.clone(),
                code,
            }))
            .await;
        Ok(())
    }

    /// Checks a code the account was mailed. With `delete_if_valid` it is used up by a right
    /// entry; without, it can answer the next call of the same process too (a screen that asks for
    /// the proof, then acts on it). A wrong entry counts; a code that took `KEMLOCK_EMAIL_ATTEMPTS_LIMIT`
    /// of them is refused, and kept so the count stays.
    pub async fn protected_validate(
        &self,
        user: UserId,
        otp: &str,
        delete_if_valid: bool,
    ) -> Result<(), ProtectedError> {
        self.code_validate(PROTECTED_SLOT, user, otp, delete_if_valid, None)
            .await
    }

    /// Checks the code of [`TwoStep::reports_email_request`]. A right entry uses it up.
    /// `address_mac` is the hash of the account's address as it is now; a code mailed for another
    /// address is refused, and used up.
    pub async fn reports_email_validate(
        &self,
        user: UserId,
        code: &str,
        address_mac: &[u8],
    ) -> Result<(), ProtectedError> {
        self.code_validate(REPORTS_SLOT, user, code, true, Some(address_mac))
            .await
    }

    async fn code_validate(
        &self,
        slot: CodeSlot,
        user: UserId,
        otp: &str,
        delete_if_valid: bool,
        bound_to: Option<&[u8]>,
    ) -> Result<(), ProtectedError> {
        let now = self.env.now();
        let mut data = self
            .challenges
            .take_challenge(user, slot.kind, now)
            .await?
            .and_then(|s| open::<ProtectedData, _>(&self.seal, slot.purpose, &s))
            .ok_or(ProtectedError::NotFound)?;
        if data.attempts >= u64::from(self.settings.email_attempts_limit) {
            self.code_store(slot, user, &data).await?;
            return Err(ProtectedError::Expired);
        }
        // Past its time the code is gone (it was taken above).
        if now.unix_timestamp() - data.token_sent > self.protected_lifetime().whole_seconds() {
            return Err(ProtectedError::Expired);
        }
        if !same(&data.token, otp) {
            data.attempts = data.attempts.saturating_add(1);
            self.code_store(slot, user, &data).await?;
            return Err(ProtectedError::Invalid);
        }
        if data.bound_to.as_deref() != bound_to {
            // Right, but for what it no longer is: it was taken above and stays gone.
            return Err(ProtectedError::Invalid);
        }
        if !delete_if_valid {
            self.code_store(slot, user, &data).await?;
        }
        Ok(())
    }
}
