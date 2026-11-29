//! Protected actions, as Vaultwarden 1.37.5's `protected_actions.rs` and `PasswordOrOtpData` have
//! them.
//!
//! - `POST /api/accounts/request-otp` mails a one-time code to the account's address (through the
//!   mailer, so only on a server that can mail), at most one every 30 seconds.
//! - `POST /api/accounts/verify-otp` checks the code and uses it up (the web vault calls it before
//!   an export).
//! - [`validate`] is what every call that takes `masterPasswordHash` or `otp` runs: the password,
//!   or the code. The code expires with the emailed second-step codes and survives their number of
//!   wrong entries. The setup calls that hand out a `userVerificationToken` leave the code to be
//!   used again; the calls that act (the API key, deleting an organization, showing the recovery
//!   code) use it up.

use crate::app::{App, Authed, BwStore};
use crate::error::{BwError, BwResult};
use crate::routes::{EmptyResult, empty, parse};
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::routing::post;
use kemlock_app::notices::{Notice, RecoveryCodeShownNotice};
use kemlock_app::ports::{Event, EventLog, TwoFactorRepo};
use kemlock_app::two_step::ProtectedError;
use serde::Deserialize;

/// What Vaultwarden says to a request for a code on a server that can't mail.
const MAIL_DISABLED: &str = "Email is disabled for this server. Either enable email or login using your master password instead of login via device.";

/// What a code's refusal is to a Bitwarden client, in Vaultwarden's words.
pub(crate) fn failed(e: ProtectedError) -> BwError {
    match e {
        ProtectedError::Disabled => BwError::msg(MAIL_DISABLED),
        ProtectedError::Wait(seconds) => BwError::msg(format!(
            "Please wait {seconds} seconds before requesting another code."
        )),
        ProtectedError::NotFound => BwError::msg(
            "Protected action token not found, try sending the code again or restart the process",
        ),
        ProtectedError::Expired => BwError::msg("Token has expired"),
        ProtectedError::Invalid => BwError::msg("Token is invalid"),
        ProtectedError::App(e) => crate::two_step::failed(e),
    }
}

/// `PasswordOrOtpData::validate`: exactly one of the master password hash and a one-time code.
/// `delete_if_valid` says whether a right code is used up.
pub(crate) async fn validate<S: BwStore>(
    app: &App<S>,
    authed: &Authed,
    master_password_hash: Option<&str>,
    otp: Option<&str>,
    delete_if_valid: bool,
) -> BwResult<()> {
    match (master_password_hash, otp) {
        (Some(hash), None) => {
            if app
                .password_matches(&authed.account, hash, Some(authed.ip))
                .await?
            {
                Ok(())
            } else {
                Err(BwError::msg("Invalid password"))
            }
        }
        (None, Some(otp)) => crate::two_step::steps(app)
            .protected_validate(authed.user.id, otp, delete_if_valid)
            .await
            .map_err(failed),
        _ => Err(BwError::msg("No validation provided")),
    }
}

/// What a Bitwarden client is told when it manages the second steps of an account the Kemlock API
/// guards.
const KEMLOCK_MANAGED: &str = "Manage two-step login from the Kemlock web vault";

/// Refuses the two-step management calls (reading the recovery code or a method's key, turning a
/// method on or off) for an account that has a second step on and a Kemlock enrolment.
///
/// The Kemlock API's rule is that neither a stolen session nor the password alone changes second
/// steps, and it takes the recovery code as a fresh proof. These calls take the master password
/// hash and nothing else, so on such an account they would hand over the recovery code, or a
/// method's secret, and with it the second steps. A Compatible account that never enrolled with
/// the Kemlock API keeps Vaultwarden's behaviour exactly, as does one with no second step on.
pub(crate) async fn refuse_if_kemlock_guarded<S: BwStore>(
    app: &App<S>,
    authed: &Authed,
) -> BwResult<()> {
    if !crate::account::kemlock_enrolled(&authed.user) {
        return Ok(());
    }
    let on = TwoFactorRepo::list(&app.store, authed.user.id)
        .await?
        .iter()
        .any(|f| f.enabled);
    if on {
        Err(BwError::msg(KEMLOCK_MANAGED))
    } else {
        Ok(())
    }
}

/// Puts a read of the recovery code in the event log, as the Kemlock API does: the code is a proof
/// that works without the owner's second step, and mails the owner as it does. A failure to record
/// is logged, never the request's, and a mail that can't be sent doesn't fail it either.
pub(crate) async fn record_recovery_code_read<S: BwStore>(app: &App<S>, authed: &Authed) {
    let event = Event {
        actor: Some(authed.user.id),
        device: Some(authed.device.id),
        action: "account.recovery_code_shown",
        target: None,
        at: app.now(),
    };
    if let Err(e) = EventLog::record(&app.store, event).await {
        tracing::warn!(error = %e, "couldn't record that the recovery code was read");
    }
    app.notices
        .send(Notice::RecoveryCodeShown(RecoveryCodeShownNotice {
            to: authed.user.email.clone(),
            at: app.now(),
            made: false,
        }))
        .await;
}

/// `POST /api/accounts/request-otp`.
async fn request_otp<S: BwStore>(State(app): State<App<S>>, authed: Authed) -> EmptyResult {
    empty(
        crate::two_step::steps(&app)
            .protected_request(&authed.user)
            .await
            .map_err(failed),
    )
}

#[derive(Deserialize)]
struct VerifyData {
    #[serde(rename = "OTP", alias = "otp")]
    otp: String,
}

/// `POST /api/accounts/verify-otp`: checks the code once and uses it up.
async fn verify_otp<S: BwStore>(
    State(app): State<App<S>>,
    authed: Authed,
    body: Bytes,
) -> EmptyResult {
    let data: VerifyData = parse(&body)?;
    empty(
        crate::two_step::steps(&app)
            .protected_validate(authed.user.id, &data.otp, true)
            .await
            .map_err(failed),
    )
}

/// The routes of this module, merged into the Bitwarden router.
pub(crate) fn routes<S: BwStore>() -> Router<App<S>> {
    Router::new()
        .route("/api/accounts/request-otp", post(request_otp::<S>))
        .route("/api/accounts/verify-otp", post(verify_otp::<S>))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_vaultwardens_messages() {
        assert_eq!(
            failed(ProtectedError::Wait(18)),
            BwError::msg("Please wait 18 seconds before requesting another code.")
        );
        assert_eq!(
            failed(ProtectedError::Expired),
            BwError::msg("Token has expired")
        );
        assert_eq!(
            failed(ProtectedError::Invalid),
            BwError::msg("Token is invalid")
        );
        assert_eq!(
            failed(ProtectedError::NotFound),
            BwError::msg(
                "Protected action token not found, try sending the code again or restart the process"
            )
        );
        assert!(matches!(
            failed(ProtectedError::Disabled),
            BwError::Msg(m) if m.starts_with("Email is disabled for this server.")
        ));
    }
}
