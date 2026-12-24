//! The recovery code: a code made when an account first turns a two-step method on, which the account can show (with its master password or a
//! mailed code) and which, entered as the second step, switches every method off and is spent.
//!
//! The code is 20 random bytes in upper-case base32 (32 characters), kept sealed under
//! `server.key`. Entering a code ignores spaces and case.

use super::data::same;
use crate::enrol_totp::base32;
use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{SecretSeal, StoreError, TwoFactorRepo};
use crate::sealed::{open_bound, seal_bound};
use kemlock_domain::UserId;
use std::future::Future;
use time::OffsetDateTime;

/// `SecretSeal` purpose of a recovery code.
pub const PURPOSE_RECOVERY: &str = "two-step-recovery";
/// Random bytes in a code.
const CODE_BYTES: usize = 20;

/// Where recovery codes are kept: one per account.
pub trait RecoveryCodeRepo: Send + Sync {
    /// The account's sealed code ([`PURPOSE_RECOVERY`]).
    fn recovery_code(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>> + Send;

    /// Stores `sealed` unless the account has a code already. `false` means it
    /// has one and nothing was written.
    fn put_recovery_code_if_absent(
        &self,
        user: UserId,
        sealed: &[u8],
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Stores `sealed` while the account's code is still `was` (`None`: while it has none), as one
    /// step. `false`: it is another one by now, or gone, and nothing was written.
    fn replace_recovery_code(
        &self,
        user: UserId,
        was: Option<&[u8]>,
        sealed: &[u8],
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes the account's code. `true` when there was one: of two calls racing
    /// for it, one gets `true`.
    fn remove_recovery_code(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Spends the code: while the account's stored code is still `sealed`, removes it and every
    /// two-step method of the account, all of it or nothing. `false`: the code is gone or is
    /// another one, and nothing was written. Of two calls racing for a code, one gets `true`.
    fn spend_recovery_code(
        &self,
        user: UserId,
        sealed: &[u8],
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// Making, showing and spending the recovery code.
#[derive(Debug)]
pub struct RecoveryCodes<R, F, S, E> {
    pub recovery: R,
    pub two_factor: F,
    pub seal: S,
    pub env: E,
}

impl<R, F, S, E> RecoveryCodes<R, F, S, E>
where
    R: RecoveryCodeRepo,
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
{
    /// Makes the account's code unless it has one. Call it when a two-step method is turned on.
    pub async fn ensure(&self, user: UserId) -> Result<(), AppError> {
        let code = base32(&self.env.bytes::<CODE_BYTES>());
        let sealed = seal_bound(&self.seal, PURPOSE_RECOVERY, user, code.as_bytes());
        self.recovery
            .put_recovery_code_if_absent(user, &sealed, self.env.now())
            .await?;
        Ok(())
    }

    /// For the Klavidor API when a two-step method is about to be turned on. When it will be the
    /// first, whatever code the account has is replaced: one made while no method was on (the
    /// account's owner can ask for one with only the master password) would otherwise survive into
    /// the new setup as a proof that needs no second step. A further method keeps the code, as
    /// [`RecoveryCodes::ensure`] does.
    ///
    /// Call it before turning the method on: a failure here then leaves the step off, to try
    /// again, and never on with no code or with the old one.
    pub async fn ensure_for_first_step(&self, user: UserId) -> Result<(), AppError> {
        // The code is read before the steps. Of two first steps turned on at once, both see none
        // on, and only one writes over the code it read: the other keeps that new code, which
        // may have been shown by now.
        let was = self.recovery.recovery_code(user).await?;
        let had_step = self.two_factor.list(user).await?.iter().any(|t| t.enabled);
        if !had_step {
            let code = base32(&self.env.bytes::<CODE_BYTES>());
            let sealed = seal_bound(&self.seal, PURPOSE_RECOVERY, user, code.as_bytes());
            if self
                .recovery
                .replace_recovery_code(user, was.as_deref(), &sealed, self.env.now())
                .await?
            {
                return Ok(());
            }
        }
        self.ensure(user).await
    }

    /// The account's code, or `None` when it has none (no method was ever turned on, or the code
    /// was spent).
    pub async fn show(&self, user: UserId) -> Result<Option<String>, AppError> {
        show_code(&self.recovery, &self.seal, user).await
    }

    /// Spends the code: when `code` is the account's, every two-step method is removed and the
    /// code with them (the next method turned on makes a new one). Wrong, or already spent, is
    /// `Unauthorized`.
    pub async fn recover(&self, user: UserId, code: &str) -> Result<(), AppError> {
        spend_code(&self.recovery, &self.seal, user, code).await
    }
}

/// The account's code, or `None` when it has none.
async fn show_code<R: RecoveryCodeRepo, S: SecretSeal>(
    recovery: &R,
    seal: &S,
    user: UserId,
) -> Result<Option<String>, AppError> {
    let Some(sealed) = recovery.recovery_code(user).await? else {
        return Ok(None);
    };
    open_code(seal, user, &sealed).map(Some)
}

/// The code a stored, sealed one holds.
fn open_code<S: SecretSeal>(seal: &S, user: UserId, sealed: &[u8]) -> Result<String, AppError> {
    let plain = open_bound(seal, PURPOSE_RECOVERY, user, sealed)
        .map_err(|_| AppError::Store("a stored recovery code doesn't open".to_owned()))?
        .value;
    String::from_utf8(plain.as_slice().to_vec())
        .map_err(|_| AppError::Store("a stored recovery code isn't text".to_owned()))
}

/// Spends the account's code: see [`RecoveryCodes::recover`].
pub async fn spend_code<R: RecoveryCodeRepo, S: SecretSeal>(
    recovery: &R,
    seal: &S,
    user: UserId,
    code: &str,
) -> Result<(), AppError> {
    // Spaces and case don't matter.
    let entered = code.replace(' ', "").trim().to_lowercase();
    let Some(sealed) = recovery.recovery_code(user).await? else {
        return Err(AppError::Unauthorized);
    };
    if !same(&entered, &open_code(seal, user, &sealed)?.to_lowercase()) {
        return Err(AppError::Unauthorized);
    }
    // The code and the methods go together: of two entries of the same code, one gets it, and a
    // failure leaves both as they were.
    if !recovery.spend_recovery_code(user, &sealed).await? {
        return Err(AppError::Unauthorized);
    }
    Ok(())
}
