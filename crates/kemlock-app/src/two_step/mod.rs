//! The two-step method beyond an authenticator app and a security key: emailed codes.
//!
//! It is one `two_factor` row (method `email`) whose data is JSON sealed under `server.key`
//! ([`data`]). [`TwoStep`] is the use case for setting a method up and taking it off, and
//! checking its code at sign-in. [`TwoStepSignIn`] is the Klavidor API's second step with them.
//!
//! - **Email**: a code of `email_token_size` digits goes to the address through the notice
//!   sender (so through the mailer), lives `email_expiration_secs` seconds and survives
//!   `email_attempts_limit` wrong entries. A new address is confirmed with a first code before
//!   the method is on.
//!
//! YubiKey OTPs (method 3, checked with Yubico's cloud) and Duo (2) are not supported:
//! a YubiKey works as a security key. A `yubikey` or `duo` row an account kept from before
//! is never usable, so it is never offered at sign-in;
//! [`TwoStep::yubikey_remove`] and [`TwoStep::duo_remove`] clear them.

mod data;
mod email;
mod legacy;
mod ports;
mod protected;
mod recovery;
mod step;

pub use data::{
    EmailData, PROVIDER_DUO, PROVIDER_EMAIL, PROVIDER_YUBIKEY, PURPOSE_DUO, PURPOSE_EMAIL,
    PURPOSE_YUBIKEY, method_of_provider, obscure_email, provider_type,
};
pub use email::{EmailChecked, email_follows};
pub use ports::{MailReady, TwoStepSettings};
pub use protected::{PROTECTED_REQUEST_DELAY_SECS, ProtectedError};
pub use recovery::{PURPOSE_RECOVERY, RecoveryCodeRepo, RecoveryCodes, spend_code};
pub use step::{RecoverySignIn, TwoStepInput, TwoStepSignIn};

use crate::error::AppError;
use crate::notices::Notices;
use crate::passkeys::ChallengeRepo;
use crate::platform::Platform;
use crate::ports::{SecretSeal, TwoFactor, TwoFactorMethod, TwoFactorRepo};
use kemlock_domain::User;
use serde_json::{Value, json};
use time::Duration;

/// The emailed-code method over its ports.
pub struct TwoStep<F, S, E, C> {
    pub two_factor: F,
    pub seal: S,
    pub env: E,
    /// Where an address waiting for its first code keeps its state.
    pub challenges: C,
    /// Sends the emailed codes.
    pub notices: Notices,
    pub settings: TwoStepSettings,
}

impl<F, S, E, C> std::fmt::Debug for TwoStep<F, S, E, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoStep")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl<F, S, E, C> TwoStep<F, S, E, C>
where
    F: TwoFactorRepo,
    S: SecretSeal,
    E: Platform,
    C: ChallengeRepo,
{
    /// Whether an emailed code is offered now (see [`TwoStepSettings::email_offered`]).
    pub fn email_on(&self) -> bool {
        self.settings.email_offered()
    }

    /// Whether `factor` can be answered on this server: it is on, and its service is set up. A
    /// security key's own switch is the relying party, which the caller knows.
    pub fn usable(&self, factor: &TwoFactor) -> bool {
        usable_with(&self.settings, &self.seal, factor)
    }

    /// What the 400 that asks for a second step carries under `TwoFactorProviders2` for this
    /// method: the address (hidden) of an email; `null` for the rest.
    pub async fn login_options(
        &self,
        user: &User,
        method: TwoFactorMethod,
    ) -> Result<Value, AppError> {
        match method {
            TwoFactorMethod::Email => {
                let address = self
                    .email_address(user.id)
                    .await?
                    .ok_or(AppError::Invalid("no email address is set up"))?;
                Ok(json!({ "Email": obscure_email(&address) }))
            }
            TwoFactorMethod::Totp
            | TwoFactorMethod::WebAuthn
            | TwoFactorMethod::YubiKey
            | TwoFactorMethod::Duo => Ok(Value::Null),
        }
    }

    /// Checks the code of an emailed code. Wrong is `Unauthorized`.
    pub async fn verify_login(
        &self,
        user: &User,
        method: TwoFactorMethod,
        code: &str,
    ) -> Result<(), AppError> {
        match method {
            TwoFactorMethod::Email => self.email_verify(user.id, code).await,
            TwoFactorMethod::Totp | TwoFactorMethod::WebAuthn => Err(AppError::Invalid(
                "this method is answered at its own endpoint",
            )),
            TwoFactorMethod::YubiKey | TwoFactorMethod::Duo => {
                Err(AppError::Invalid("this method is not supported"))
            }
        }
    }
}

/// Whether `factor` can be answered on a server with these settings: it is on, and its service is
/// set up. [`TwoStep::usable`] is this with the use case's own settings and seal.
pub fn usable_with<S: SecretSeal>(
    settings: &TwoStepSettings,
    _seal: &S,
    factor: &TwoFactor,
) -> bool {
    if !factor.enabled {
        return false;
    }
    match factor.method {
        TwoFactorMethod::Totp | TwoFactorMethod::WebAuthn => true,
        TwoFactorMethod::Email => settings.email_offered(),
        // Legacy: YubiKey OTPs and Duo aren't checked any more, so a row that is left is never
        // usable.
        TwoFactorMethod::YubiKey | TwoFactorMethod::Duo => false,
    }
}

/// How the Klavidor API's sign-in, SSO and enrolment use cases tell the second step they ask for:
/// only the methods this server can answer are listed, so a client is never offered an emailed
/// code the server can't mail. The account still owes a
/// second step while any method is on, listed or not: with none listed, the recovery code is the
/// way in.
#[derive(Clone, Debug, Default)]
pub struct StepFilter {
    settings: Option<TwoStepSettings>,
}

impl StepFilter {
    /// Keeps only what a server with `settings` can answer.
    pub fn new(settings: TwoStepSettings) -> Self {
        StepFilter {
            settings: Some(settings),
        }
    }

    /// Lists every method that is on (the filter of a server whose settings are not known).
    pub fn everything() -> Self {
        StepFilter { settings: None }
    }

    /// How long the two-step challenge that lists `methods` lives: `base`, and where an emailed
    /// code is one of them at least twice as long as the code, so a slow mail can still be used
    /// and a code asked for again late still has its whole time
    /// ([`TwoStepSignIn::send_email_code`] mails none that would not).
    pub fn challenge_ttl(&self, methods: &[TwoFactorMethod], base: Duration) -> Duration {
        if !methods.contains(&TwoFactorMethod::Email) {
            return base;
        }
        let code = self.settings.as_ref().map_or_else(
            || TwoStepSettings::default().email_expiration_secs,
            |settings| settings.email_expiration_secs,
        );
        base.max(Duration::seconds(2 * i64::from(code)))
    }

    /// The methods among `rows` that are on and can be answered.
    pub fn methods<S: SecretSeal>(&self, seal: &S, rows: &[TwoFactor]) -> Vec<TwoFactorMethod> {
        rows.iter()
            .filter(|row| match &self.settings {
                Some(settings) => usable_with(settings, seal, row),
                None => {
                    row.enabled
                        && !matches!(row.method, TwoFactorMethod::YubiKey | TwoFactorMethod::Duo)
                }
            })
            .map(|row| row.method)
            .collect()
    }
}
