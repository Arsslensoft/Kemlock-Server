//! Confirm TOTP: enables an enrolled authenticator once a code from it checks, so a secret the
//! owner never managed to scan can't lock them out.

use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{SecretSeal, Totp, TwoFactor, TwoFactorMethod, TwoFactorRepo};
use crate::sealed::{PURPOSE_TOTP, open_bound, seal_bound};
use kemlock_domain::UserId;

/// A TOTP enrolment whose code checked out, ready to be turned on by [`ConfirmTotp::enable`].
#[derive(Debug)]
pub struct CheckedTotp {
    from: Vec<u8>,
    enrolment: TwoFactor,
    needs_write: bool,
}

#[derive(Debug)]
pub struct ConfirmTotp<F, S, O, E> {
    pub two_factor: F,
    pub seal: S,
    pub totp: O,
    pub env: E,
}

impl<F: TwoFactorRepo, S: SecretSeal, O: Totp, E: Platform> ConfirmTotp<F, S, O, E> {
    /// Checks the code against the enrolled secret without turning the method on yet. A caller
    /// that spends a fresh proof between the check and the change calls this, then the proof, then
    /// [`ConfirmTotp::enable`], so a wrong code leaves the proof usable on retry.
    pub async fn check(&self, user: UserId, code: &str) -> Result<CheckedTotp, AppError> {
        let mut enrolment = self
            .two_factor
            .list(user)
            .await?
            .into_iter()
            .find(|t| t.method == TwoFactorMethod::Totp)
            .ok_or(AppError::NotFound)?;
        let opened = open_bound(&self.seal, PURPOSE_TOTP, user, &enrolment.sealed_secret)
            .map_err(|_| AppError::Store("a stored TOTP secret doesn't open".to_owned()))?;
        if !self.totp.verify(&opened.value, code.trim(), self.env.now()) {
            return Err(AppError::Unauthorized);
        }
        let from = enrolment.sealed_secret.clone();
        let needs_write = !enrolment.enabled || opened.legacy;
        if opened.legacy {
            enrolment.sealed_secret = seal_bound(&self.seal, PURPOSE_TOTP, user, &opened.value);
        }
        enrolment.enabled = true;
        Ok(CheckedTotp {
            from,
            enrolment,
            needs_write,
        })
    }

    /// Enables an enrolment that [`ConfirmTotp::check`] already accepted, while the row still
    /// holds the secret the code was checked against.
    pub async fn enable(&self, checked: CheckedTotp) -> Result<(), AppError> {
        if checked.needs_write
            && !self
                .two_factor
                .replace_if_sealed(&checked.from, &checked.enrolment)
                .await?
        {
            return Err(AppError::Invalid(
                "the authenticator app changed meanwhile: set it up again",
            ));
        }
        Ok(())
    }

    pub async fn execute(&self, user: UserId, code: &str) -> Result<(), AppError> {
        let checked = self.check(user, code).await?;
        self.enable(checked).await
    }
}
