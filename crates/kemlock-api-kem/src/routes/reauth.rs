//! Proving the password again before a change that needs it: erasing the account, changing the
//! master password or the sign-in address. [`owner_proof`] is what a change that can't be undone
//! takes, of an account with a password or without.
//!
//! The body of such a request carries the last two messages of a fresh OPAQUE login
//! (`POST /kem/v1/auth/opaque/start` first, with the same device key), so a stolen access token
//! alone changes nothing. Each login state is good once, whether the password was right or not,
//! and a wrong password counts against the account, from the address that sent it, like a wrong
//! sign-in does.

use super::attempts;
use super::guard;
use super::two_step::{refuse_password_proof, require_proof_via_api};
use crate::dto::{FreshProof, decode};
use crate::extract::Authed;
use crate::problem::Problem;
use crate::ratelimit::ip_key;
use crate::replay::Full;
use crate::state::{Api, Crypto, Store};
use axum::http::StatusCode;
use kemlock_app::AppError;
use kemlock_app::ports::{DeviceRepo, TokenSigner, TwoFactorRepo, UserRepo};
use kemlock_app::privacy::Reauthenticate;
use kemlock_app::sign_in::credential_id;
use kemlock_domain::User;

/// How recent a single sign-on must be to stand for the password of an account that has none.
const SSO_FRESH_SECS: i64 = 10 * 60;

/// What [`owner_proof`] found to check, with nothing spent yet.
pub(crate) enum OwnerProof<'a> {
    /// The password, and beside it the proof of the second step when one is on.
    Password {
        login_state: &'a str,
        finalization: &'a str,
        second_step: Option<&'a FreshProof>,
    },
    /// An account with no password: the answer of its passkey or security key.
    Passkey(&'a FreshProof),
    /// An account with no password and no passkey, on a session single sign-on just started.
    SingleSignOn,
}

/// What proves it is the owner of `user` who asks for a change that can't be undone, and not only
/// a session. An account with a password gives it again (`login_state` and `finalization`), with a
/// proof of the second step beside it while one is on. An account with no password answers with
/// its passkey or security key; one with neither needs a single sign-on of the last ten minutes.
/// Nothing is spent here: [`OwnerProof::spend`] does that, after the caller's own refusals.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn owner_proof<'a, S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: &User,
    login_state: Option<&'a str>,
    finalization: Option<&'a str>,
    proof: Option<&'a FreshProof>,
    second_step_missing: &'static str,
) -> Result<OwnerProof<'a>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let proof = proof.filter(|p| !p.is_blank());
    if let Some(proof) = proof {
        refuse_password_proof(proof)?;
    }
    let has_password = user.opaque_record.is_some()
        || UserRepo::opaque2_record(&api.store, user.id)
            .await
            .map_err(AppError::from)?
            .is_some();
    if has_password {
        let (Some(login_state), Some(finalization)) = (login_state, finalization) else {
            return Err(AppError::Invalid("the password is needed").into());
        };
        let second_step = TwoFactorRepo::list(&api.store, user.id)
            .await
            .map_err(AppError::from)?
            .iter()
            .any(|row| row.enabled);
        if second_step && proof.is_none() {
            return Err(AppError::Invalid(second_step_missing).into());
        }
        return Ok(OwnerProof::Password {
            login_state,
            finalization,
            second_step: proof.filter(|_| second_step),
        });
    }
    let has_passkey = match api.assertions.get() {
        Some(checker) => checker.has_credentials(user.id).await?,
        None => false,
    };
    if has_passkey {
        let Some(proof @ FreshProof::Assertion(_)) = proof else {
            return Err(AppError::Invalid(
                "an account with no password needs a fresh answer of a passkey or security key",
            )
            .into());
        };
        return Ok(OwnerProof::Passkey(proof));
    }
    // The session began within the window, and it was single sign-on that began it.
    let now = api.now();
    let signed_on = DeviceRepo::sso_session_of(&api.store, authed.actor.device)
        .await
        .map_err(AppError::from)?
        .is_some_and(|session| {
            session.user == user.id && now - session.started_at.unix_timestamp() <= SSO_FRESH_SECS
        });
    if !signed_on || now - authed.auth_time > SSO_FRESH_SECS {
        return Err(
            Problem::new(StatusCode::BAD_REQUEST, "sign-in-again", "Sign in again").detail(
                "an account with no password and no passkey signs in with single sign-on again, then asks within 10 minutes",
            ),
        );
    }
    Ok(OwnerProof::SingleSignOn)
}

impl OwnerProof<'_> {
    /// Checks and spends it.
    pub(crate) async fn spend<S, P, K>(
        self,
        api: &Api<S, P, K>,
        authed: &Authed,
        user: &User,
    ) -> Result<(), Problem>
    where
        S: Store,
        P: Crypto,
        K: TokenSigner + Clone + 'static,
    {
        match self {
            OwnerProof::Password {
                login_state,
                finalization,
                second_step,
            } => {
                reauthenticate(api, authed, user, login_state, finalization).await?;
                if let Some(proof) = second_step {
                    require_proof_via_api(api, authed, user.id, proof, true).await?;
                }
                Ok(())
            }
            OwnerProof::Passkey(proof) => {
                require_proof_via_api(api, authed, user.id, proof, false).await
            }
            OwnerProof::SingleSignOn => Ok(()),
        }
    }
}

/// Checks that the person behind `authed` still knows the password of `user`, their account.
pub(crate) async fn reauthenticate<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: &User,
    login_state: &str,
    finalization: &str,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;

    let login_state = decode("loginState", login_state)?;
    let finalization = decode("finalization", finalization)?;
    // Only a genuine, fresh login state made for this account gets as far as being counted or
    // remembered.
    api.sign_in()
        .check_login_state_for(&login_state, user.email.as_str())?;
    // A wrong password counts against the account like a wrong sign-in does, from this address,
    // and is reserved before the password is looked at.
    let attempt = attempts::begin_password_attempt(
        api,
        "acct",
        &credential_id(user.email.as_str()),
        authed.ip,
    )
    .await?;
    // A login state finishes once, whether the password was right or not.
    match api.spend_state(&login_state, api.now()) {
        Ok(true) => {}
        Ok(false) => {
            attempts::abandon_password_attempt(api, &attempt);
            return Err(Problem::bad_request("the login state was already used"));
        }
        Err(Full) => {
            attempts::abandon_password_attempt(api, &attempt);
            return Err(Problem::overloaded());
        }
    }
    let checked = Reauthenticate {
        users: api.store.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        clock: api.crypto.clone(),
    }
    .execute(user.id, &login_state, &finalization, &authed.jkt)
    .await;
    attempts::end_password_attempt(api, &attempt, &checked);
    Ok(checked?)
}
