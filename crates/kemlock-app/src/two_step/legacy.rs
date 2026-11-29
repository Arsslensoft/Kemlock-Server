//! Legacy YubiKey (Bitwarden's type 3) and Duo (type 2) rows. YubiKey OTPs, checked with Yubico's
//! cloud, and Duo are not supported: a YubiKey works as a security key. A row an account kept
//! from before (or imported from Vaultwarden) is never usable (see `usable_with`), and these
//! clear it.

use super::TwoStep;
use crate::error::AppError;
use crate::passkeys::ChallengeRepo;
use crate::platform::Platform;
use crate::ports::{SecretSeal, TwoFactorMethod, TwoFactorRepo};
use kemlock_domain::UserId;

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    /// Takes a legacy YubiKey row off, with all its keys.
    pub async fn yubikey_remove(&self, user: UserId) -> Result<(), AppError> {
        self.two_factor
            .remove(user, TwoFactorMethod::YubiKey)
            .await?;
        Ok(())
    }

    /// Takes a legacy Duo row off.
    pub async fn duo_remove(&self, user: UserId) -> Result<(), AppError> {
        self.two_factor.remove(user, TwoFactorMethod::Duo).await?;
        Ok(())
    }
}
