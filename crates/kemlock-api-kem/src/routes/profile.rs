//! The profile: the name, the master password and the sign-in address (docs/crypto.md, "Changing
//! the master password and the sign-in address").
//!
//! ```text
//! GET    /kem/v1/account/profile            name, address and what may change
//! PATCH  /kem/v1/account/profile            {name}
//! POST   /kem/v1/account/credentials/start  {request, email?}: OPAQUE registration, first message,
//!                                            answered with {response, ticket}
//! PUT    /kem/v1/account/password           the new password's records and the ticket, after the
//!                                            password again; answers {tokens}
//! POST   /kem/v1/account/email              a new address, its records and the ticket; mails the
//!                                            link to it
//! DELETE /kem/v1/account/email              takes that ask back
//! POST   /kem/v1/account/email/confirm      {token}: opens the link; no session needed
//! ```
//!
//! The browser makes everything secret: the root key stays, and is wrapped again under the new
//! master key, with a new OPAQUE record for the password (or for the new address, which OPAQUE
//! binds the record to). The server checks the password again before it writes, the way erasing
//! the account does (`reauth.rs`), and with a second step on a fresh proof of it beside the
//! password, as erasing does too; it validates what it can without opening anything, and writes the
//! records in one conditional step. The registration's ticket (sealed, from `credentials/start`)
//! binds it to the account, the DPoP key, the address and the next few minutes, and must come
//! back with the change. A new address takes effect only when the link mailed to it is opened, and
//! then every session ends; asking for one never says whether another account has it. A new
//! password with "Sign out my other devices" replaces the security stamp in the same write, so
//! every other session ends at once, and the device that asked gets new tokens in the answer. The
//! routes need the store of pending changes, so they have a router of their own: see
//! [`profile_router`].

use super::attempts;
use super::devices::token_response;
use super::failover::may_use_device_key;
use super::guard;
use super::reauth::reauthenticate;
use super::two_step::{can_prove, methods_on, nonce_header, require_proof_via_api};
use super::view::MaybeView;
use crate::dto::{FreshProof, KdfDto, TokenResponse, decode};
use crate::extract::{Authed, Body, ClientIp};
use crate::openapi::ProblemDoc;
use crate::problem::Problem;
use crate::ratelimit::ip_key;
use crate::state::{Api, Crypto, Store};
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router, middleware};
use kemlock_app::AppError;
use kemlock_app::devices::{KeyCopyRepo, SignOutDevice};
use kemlock_app::ports::{Event, EventLog, TokenSigner, TwoFactorRepo, UserRepo};
use kemlock_app::profile::{
    ConfirmEmailChange, Credentials, EmailChanges, NewCredentials, OtherDevices, Profile,
    ProfileError, ProfileRepo, ProfileView,
};
use kemlock_app::sign_in::credential_id;
use kemlock_app::two_step::email_follows;
use kemlock_crypto::bundle::Bundle;
use kemlock_crypto::first_password::{self, FirstPassword};
use kemlock_crypto::sig1;
use kemlock_domain::{DeviceId, Owner, UserId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

/// The store of pending changes of address and single sign-on links, `SqlStore` in the server.
struct Repos<R>(R);

// ---- problems ----

impl From<ProfileError> for Problem {
    fn from(e: ProfileError) -> Self {
        let forbidden = |slug, title| Problem::new(StatusCode::FORBIDDEN, slug, title);
        match e {
            ProfileError::SsoManaged => forbidden(
                "sso-managed",
                "The name and the address come from the identity provider",
            ),
            ProfileError::NoPassword => {
                forbidden("no-password", "This account has no master password")
            }
            // Only opening a link says this: asking for an address never does.
            ProfileError::EmailTaken => Problem::new(
                StatusCode::CONFLICT,
                "email-taken",
                "That address belongs to another account",
            ),
            ProfileError::AccountChanged => Problem::new(
                StatusCode::CONFLICT,
                "account-changed",
                "The account changed while this was being saved: nothing was written, try again",
            ),
            ProfileError::EmailChangeInvalid => Problem::new(
                StatusCode::BAD_REQUEST,
                "email-change-invalid",
                "The link is not valid or has run out",
            ),
            ProfileError::EmailChangeStale => Problem::from(AppError::EmailChangeStale),
            ProfileError::MailOff => Problem::new(
                StatusCode::CONFLICT,
                "mail-off",
                "This server sends no mail, so a new address can't be checked",
            ),
            ProfileError::MailFailed => Problem::new(
                StatusCode::BAD_GATEWAY,
                "mail-failed",
                "The mail with the link could not be sent",
            ),
            ProfileError::PasswordlessNotReady => Problem::new(
                StatusCode::CONFLICT,
                "passwordless-not-ready",
                "Removing the master password requires at least 2 PRF passkeys and a current Recovery Kit",
            ),
            ProfileError::EpochCurrent => Problem::new(
                StatusCode::CONFLICT,
                "opaque-epoch-current",
                "The account's record is under the active OPRF epoch already",
            ),
            ProfileError::SignInAgain => {
                Problem::new(StatusCode::BAD_REQUEST, "sign-in-again", "Sign in again").detail(
                    "the registration ticket no longer matches the active epoch or protocol",
                )
            }
            ProfileError::App(e) => Problem::from(e),
        }
    }
}

// ---- wire types ----

/// The profile: what it holds and which parts may change.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ProfileDto {
    user_id: Uuid,
    /// The address the account signs in with.
    email: String,
    /// The display name, or null when the account has none.
    name: Option<String>,
    /// A single sign-on identity is linked: the name and the address are the identity provider's.
    sso: bool,
    /// The account has a master password to change.
    has_password: bool,
    /// The account has none and may be given its first: this server took it over from another one
    /// (`POST /account/password/first/start`).
    can_set_first_password: bool,
    /// This server kept the account after another one stopped sharing it, and no admin has
    /// allowed it yet: it gets no password, passkey or single sign-on until one does. Left out
    /// otherwise.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    awaits_admin: bool,
    /// The address a link was mailed to, while it can still be opened.
    pending_email: Option<String>,
    /// The account has a second step on: changing the master password or the address asks a fresh
    /// proof of it (a code, a security key or a passkey) beside the password.
    two_step: bool,
    /// The server can send mail now. Without it a new sign-in address can't be checked, so
    /// changing it is refused (409 `mail-off`).
    mail: bool,
    /// `0` = `v1` password-only, `1` = `v2` 2SKD (`sk1`), `2` = `v3` 2SKD (`sk2` 256-bit).
    secret_key_version: u8,
    /// Server OPRF epoch (`opaque_epochs.epoch`).
    opaque_epoch: u32,
    /// Whether browser web-vault (`KemlockWeb`) sessions are permitted for this account.
    allow_web_vault: bool,
    /// `1` = `opaque1`, `2` = `opaque2`.
    auth_protocol_version: u8,
}

impl ProfileDto {
    fn of(
        view: &ProfileView,
        first_password: bool,
        awaits_admin: bool,
        two_step: bool,
        mail: bool,
    ) -> Self {
        Self {
            user_id: view.user.0,
            email: view.email.as_str().to_owned(),
            name: view.name.clone(),
            sso: view.sso,
            has_password: view.has_password,
            can_set_first_password: first_password && !awaits_admin,
            awaits_admin,
            pending_email: view.pending_email.as_ref().map(|e| e.as_str().to_owned()),
            two_step,
            mail,
            secret_key_version: view.secret_key_version,
            opaque_epoch: view.opaque_epoch,
            allow_web_vault: view.allow_web_vault,
            auth_protocol_version: view.auth_protocol_version,
        }
    }
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RenameProfileRequest {
    /// The new name; blank clears it. At most 100 characters.
    #[serde(default)]
    name: Option<String>,
    /// Optional High-Security toggle restricting browser web-vault access (`KemlockWeb`).
    #[serde(default)]
    allow_web_vault: Option<bool>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct CredentialsStartRequest {
    /// OPAQUE's `RegistrationRequest` (`opaque1` 32 B or `opaque2` 1,664 B), base64url.
    request: String,
    /// The new address, when the registration is for one: the record is bound to it.
    email: Option<String>,
    /// Target `authProtocolVersion` (`1` = `opaque1`, `2` = `opaque2`). Downgrading `2 -> 1` is refused.
    #[serde(default)]
    auth_protocol_version: Option<u8>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CredentialsStartResponse {
    /// OPAQUE's `RegistrationResponse`, base64url.
    response: String,
    /// Binds the registration to the account, the DPoP key that asked, the address asked for (if
    /// any) and the next few minutes: base64url, opaque. `PUT /account/password` and
    /// `POST /account/email` need it back, with the last registration message made from
    /// `response`.
    ticket: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ChangePasswordRequest {
    /// What `POST /auth/opaque/start` answered, unread.
    login_state: String,
    /// The client's OPAQUE `CredentialFinalization`, with the current password.
    finalization: String,
    /// OPAQUE's `RegistrationUpload` for the new password, base64url.
    upload: String,
    /// The settings and salt of the new master key: the defaults and a new 16-byte salt.
    kdf: KdfDto,
    /// The root key wrapped under the new master key and export key, base64url, 92 bytes.
    wrapped_root_key: String,
    /// What `POST /account/credentials/start` answered as `ticket`, for a registration made with no
    /// `email`, unread.
    ticket: String,
    /// A fresh proof of the second step, needed beside the password when the account has one on:
    /// the code mailed by `POST /kem/v1/account/two-factor/proof`, a current code of the
    /// authenticator app, the recovery code, or a security key's or passkey's answer. Works once.
    proof: Option<FreshProof>,
    /// End the sessions of every other device at once, and get new tokens for this one in the
    /// answer. Defaults to true: a password changed because the old one leaked must end the
    /// sessions that leak opened. Send false to keep the other devices signed in.
    #[serde(default = "sign_out_others_by_default")]
    sign_out_others: bool,
    /// Optional `secretKeyVersion` (`0`, `1`, or `2`); downgrading is refused.
    #[serde(default)]
    secret_key_version: Option<u8>,
    /// Optional `authProtocolVersion` (`1` = `opaque1`, `2` = `opaque2`); `2 -> 1` downgrade is refused.
    #[serde(default)]
    auth_protocol_version: Option<u8>,
}

/// What `signOutOthers` is when the request leaves it out.
fn sign_out_others_by_default() -> bool {
    true
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FirstPasswordStartRequest {
    /// OPAQUE's `RegistrationRequest`, base64url.
    request: String,
    /// Target `authProtocolVersion` (`1` or `2`).
    #[serde(default)]
    auth_protocol_version: Option<u8>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct FirstPasswordRequest {
    /// OPAQUE's `RegistrationUpload` for the password, base64url.
    upload: String,
    /// The settings and salt of the master key: the defaults and a new 16-byte salt.
    kdf: KdfDto,
    /// The root key wrapped under that master key and the export key, base64url.
    wrapped_root_key: String,
    /// What `POST /account/password/first/start` answered as `ticket`, unread.
    ticket: String,
    /// A fresh answer of a passkey or security key. Left out with `keyProof`.
    #[serde(default)]
    proof: Option<FreshProof>,
    /// For an account with nothing to prove who it is with, instead of `proof`: the signature of
    /// this request by the account's signing key, base64url (docs/crypto.md, "Proof for a first
    /// password").
    #[serde(default)]
    key_proof: Option<String>,
    #[serde(default)]
    secret_key_version: Option<u8>,
    #[serde(default)]
    auth_protocol_version: Option<u8>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChangedPasswordDto {
    /// New tokens for the device that asked, bound to its DPoP key, present exactly when
    /// `signOutOthers` was true: the change replaced the security stamp, so the tokens it held
    /// stopped working with it. Null otherwise, and the tokens it holds go on.
    tokens: Option<TokenResponse>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ChangeEmailRequest {
    /// The new sign-in address.
    email: String,
    /// What `POST /auth/opaque/start` answered, unread.
    login_state: String,
    /// The client's OPAQUE `CredentialFinalization`, with the current password.
    finalization: String,
    /// OPAQUE's `RegistrationUpload`, registered under the new address, base64url.
    upload: String,
    /// The settings and salt of the master key the record and the wrap were made with.
    kdf: KdfDto,
    /// The root key wrapped under that master key and the new record's export key, base64url.
    wrapped_root_key: String,
    /// What `POST /account/credentials/start` answered as `ticket` for this `email`, unread.
    ticket: String,
    /// A fresh proof of the second step, needed beside the password when the account has one on,
    /// of the same kinds as for changing the password. Works once.
    proof: Option<FreshProof>,
    /// Optional `secretKeyVersion` (`0`, `1`, or `2`).
    #[serde(default)]
    secret_key_version: Option<u8>,
    /// Optional `authProtocolVersion` (`1` = `opaque1`, `2` = `opaque2`).
    #[serde(default)]
    auth_protocol_version: Option<u8>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmailChangeAskedDto {
    /// The address the link was mailed to.
    pending_email: String,
    /// When the link runs out, RFC 3339.
    expires_at: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ConfirmEmailRequest {
    /// The token in the mailed link.
    token: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConfirmedEmailDto {
    /// The address the account signs in with now.
    email: String,
}

// ---- wiring ----

fn profile<S, P, K, R>(api: &Api<S, P, K>, repos: &Repos<R>) -> Profile<S, R, P>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    Profile {
        users: api.store.clone(),
        repo: repos.0.clone(),
        clock: api.crypto.clone(),
    }
}

fn credentials<S, P, K, R>(api: &Api<S, P, K>, repos: &Repos<R>) -> Credentials<S, R, P, P, P>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    Credentials {
        users: api.store.clone(),
        repo: repos.0.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        notices: api.hub.notices(),
        config: api.auth_config(),
    }
}

fn email_changes<S, P, K, R>(api: &Api<S, P, K>, repos: &Repos<R>) -> EmailChanges<S, R, P, P, P>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    EmailChanges {
        users: api.store.clone(),
        repo: repos.0.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        notices: api.hub.notices(),
        config: api.auth_config(),
    }
}

pub(super) fn other_devices<S, P, K>(api: &Api<S, P, K>) -> OtherDevices<S, S, S, K, P, S, S>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    OtherDevices {
        sign_out: SignOutDevice {
            devices: api.store.clone(),
            copies: api.store.clone(),
            tokens: api.store.clone(),
            clock: api.crypto.clone(),
            events: api.store.clone(),
        },
        sessions: api.sessions(),
    }
}

fn confirm<S, P, K, R>(api: &Api<S, P, K>, repos: &Repos<R>) -> ConfirmEmailChange<S, R, S, S, P>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    ConfirmEmailChange {
        users: api.store.clone(),
        repo: repos.0.clone(),
        devices: api.store.clone(),
        tokens: api.store.clone(),
        env: api.crypto.clone(),
        notices: api.hub.notices(),
    }
}

/// What the browser made with the new master key, decoded.
fn new_credentials(
    upload: &str,
    kdf: &KdfDto,
    wrapped_root_key: &str,
    secret_key_version: Option<u8>,
    auth_protocol_version: Option<u8>,
) -> Result<NewCredentials, Problem> {
    Ok(NewCredentials {
        upload: decode("upload", upload)?,
        kdf: kdf.to_params()?,
        wrapped_root_key: decode("wrappedRootKey", wrapped_root_key)?,
        secret_key_version,
        auth_protocol_version,
    })
}

/// Writes an event; what it describes has happened, so a failure is logged and not raised. Events
/// carry no address and no name: only what changed.
pub(super) async fn record<S, P, K>(
    api: &Api<S, P, K>,
    actor: UserId,
    device: Option<DeviceId>,
    action: &'static str,
    target: Option<String>,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let event = Event {
        actor: Some(actor),
        device,
        action,
        target,
        at: api.crypto.now(),
    };
    if let Err(e) = EventLog::record(&api.store, event).await {
        tracing::warn!(action, error = %e, "couldn't record an event");
    }
}

/// The account that asks.
pub(super) async fn account_of<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
) -> Result<kemlock_domain::User, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    UserRepo::by_id(&api.store, authed.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or_else(|| Problem::from(AppError::Unauthorized))
}

/// Whether the account has a second step on.
async fn second_step_on<S, P, K>(api: &Api<S, P, K>, user: UserId) -> Result<bool, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    Ok(TwoFactorRepo::list(&api.store, user)
        .await
        .map_err(AppError::from)?
        .iter()
        .any(|row| row.enabled))
}

/// The fresh proof a second step asks beside the password, as erasing the account asks it: with a
/// second step on, the request must carry one (said before the password is spent, so a refusal that
/// can be known costs the person nothing) and `Some` gives it back to be checked once the password
/// has been; with none on, whatever was sent is not needed and nothing is asked.
pub(super) async fn proof_needed<'a, S, P, K>(
    api: &Api<S, P, K>,
    user: UserId,
    given: Option<&'a FreshProof>,
) -> Result<Option<&'a FreshProof>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if !second_step_on(api, user).await? {
        return Ok(None);
    }
    match given.filter(|proof| !proof.is_blank()) {
        Some(proof) => {
            super::two_step::refuse_password_proof(proof)?;
            Ok(Some(proof))
        }
        None => Err(AppError::Invalid(
            "a fresh proof of the second step is needed beside the password",
        )
        .into()),
    }
}

// ---- handlers ----

async fn handle_show<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    adoption: MaybeView,
) -> Result<Json<ProfileDto>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
    let view = profile(&api, &repos).show(authed.actor.user).await?;
    let two_step = second_step_on(&api, authed.actor.user).await?;
    let first_password = !view.has_password && adopted(&adoption, authed.actor.user).await?;
    let waits = api
        .store
        .awaits_admin(authed.actor.user)
        .await
        .map_err(AppError::from)?;
    Ok(Json(ProfileDto::of(
        &view,
        first_password,
        waits,
        two_step,
        api.hub.notices().mails(),
    )))
}

async fn handle_rename<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    adoption: MaybeView,
    body: Body,
) -> Result<Json<ProfileDto>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
    let request: RenameProfileRequest = body.json()?;
    if request.name.is_none() && request.allow_web_vault.is_none() {
        return Err(Problem::bad_request(
            "at least one of name or allowWebVault must be provided",
        ));
    }
    let prof = profile(&api, &repos);
    let mut view = None;
    if let Some(name) = &request.name {
        view = Some(prof.rename(authed.actor.user, name).await?);
        record(
            &api,
            authed.actor.user,
            Some(authed.actor.device),
            "account.name_changed",
            None,
        )
        .await;
    }
    if let Some(allow) = request.allow_web_vault {
        view = Some(prof.set_allow_web_vault(authed.actor.user, allow).await?);
        record(
            &api,
            authed.actor.user,
            Some(authed.actor.device),
            "account.web_vault_policy_changed",
            Some(if allow { "allowed" } else { "disabled" }.to_owned()),
        )
        .await;
    }
    let view = match view {
        Some(v) => v,
        None => prof.show(authed.actor.user).await?,
    };
    let two_step = second_step_on(&api, authed.actor.user).await?;
    let first_password = !view.has_password && adopted(&adoption, authed.actor.user).await?;
    let waits = api
        .store
        .awaits_admin(authed.actor.user)
        .await
        .map_err(AppError::from)?;
    Ok(Json(ProfileDto::of(
        &view,
        first_password,
        waits,
        two_step,
        api.hub.notices().mails(),
    )))
}

async fn handle_credentials_start<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<CredentialsStartResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
    let request: CredentialsStartRequest = body.json()?;
    let message = decode("request", &request.request)?;
    // For the address the account has, the answer tests one password of it, as a sign-in's does:
    // whoever holds a stolen session would guess here instead. The finish asks for the password
    // and gives the count back.
    let user = UserRepo::by_id(&api.store, authed.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?;
    let credential = credential_id(user.email.as_str());
    attempts::begin_guess(&api, &credential, authed.ip)?;
    let started = credentials(&api, &repos)
        .start_with_protocol(
            authed.actor.user,
            request.email.as_deref(),
            &message,
            &authed.jkt,
            request.auth_protocol_version,
        )
        .await;
    attempts::settle_guess(&api, &credential, authed.ip, &started);
    let started = started?;
    Ok(Json(CredentialsStartResponse {
        response: kemlock_app::b64url::encode(&started.response),
        ticket: kemlock_app::b64url::encode(&started.ticket),
    }))
}

/// Whether this server became the home of the account, taking it over from another one.
async fn adopted(view: &MaybeView, user: UserId) -> Result<bool, Problem> {
    match &view.0 {
        Some(view) => Ok(view.became_home(user).await.map_err(AppError::from)?),
        None => Ok(false),
    }
}

/// Refuses an account this server kept that no admin has allowed yet: whoever holds a device of
/// it may have been another server's, so it gets no way in of its own here.
pub(crate) async fn require_allowed<S: UserRepo>(store: &S, user: UserId) -> Result<(), Problem> {
    if store.awaits_admin(user).await.map_err(AppError::from)? {
        return Err(AppError::AwaitsAdmin.into());
    }
    Ok(())
}

/// Refuses unless this server became the home of the account: the one case where an account with
/// a root key and no password record may be given a password.
async fn require_adopted(view: &MaybeView, user: UserId) -> Result<(), Problem> {
    if adopted(view, user).await? {
        Ok(())
    } else {
        Err(ProfileError::NoPassword.into())
    }
}

/// The proof of an account that has no passkey, security key or second step to answer with: the
/// call comes from a device that may sign in by its key ([`may_use_device_key`]), so not one a
/// former home put on the account, and the account's signing key signed this request.
async fn require_key_proof<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    view: &MaybeView,
    ticket: &[u8],
    new: &NewCredentials,
    signature: &str,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let user = authed.actor.user;
    let allowed = match &view.0 {
        Some(view) => may_use_device_key(view, user, authed.actor.device, &authed.jkt).await?,
        None => false,
    };
    if !allowed {
        return Err(ProfileError::NoPassword.into());
    }
    let on = methods_on(api, user).await?;
    if can_prove(api, user, &on).await? {
        return Err(AppError::Invalid(
            "this account proves who it is with its passkey, security key or second step",
        )
        .into());
    }
    let account = api
        .store
        .by_id(user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?;
    let resilience = api.store.resilience(user).await.map_err(AppError::from)?;
    let (secret_key_version, auth_protocol_version) = new.stored_versions(&resilience);
    let message = first_password::message(&FirstPassword {
        ticket,
        upload: &new.upload,
        wrapped_root_key: &new.wrapped_root_key,
        salt: &new.kdf.salt,
        memory_kib: new.kdf.memory_kib,
        iterations: new.kdf.iterations,
        parallelism: new.kdf.parallelism,
        secret_key_version,
        auth_protocol_version,
    });
    let signature = decode("keyProof", signature)?;
    Bundle::from_bytes(&account.public_bundle)
        .and_then(|bundle| {
            bundle
                .sig_public
                .verify(sig1::context::FIRST_PASSWORD, &message, &signature)
        })
        .map_err(|_| AppError::Invalid("the key proof does not verify").into())
}

async fn handle_first_password_start<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    view: MaybeView,
    body: Body,
) -> Result<Json<CredentialsStartResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    let user = authed.actor.user;
    guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
    require_allowed(&api.store, user).await?;
    require_adopted(&view, user).await?;
    let request: FirstPasswordStartRequest = body.json()?;
    let started = credentials(&api, &repos)
        .start_first_password(
            user,
            &decode("request", &request.request)?,
            &authed.jkt,
            request.auth_protocol_version,
        )
        .await?;
    Ok(Json(CredentialsStartResponse {
        response: kemlock_app::b64url::encode(&started.response),
        ticket: kemlock_app::b64url::encode(&started.ticket),
    }))
}

async fn handle_first_password<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    view: MaybeView,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    let user = authed.actor.user;
    guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
    require_allowed(&api.store, user).await?;
    require_adopted(&view, user).await?;
    let request: FirstPasswordRequest = body.json()?;
    // There is no password to ask for, so only a key in the person's hand will do, or the
    // account's own keys where it has no such key.
    let proof = request.proof.as_ref().filter(|p| !p.is_blank());
    match (proof, &request.key_proof) {
        (Some(FreshProof::Assertion(_)), None) | (None, Some(_)) => {}
        _ => {
            return Err(AppError::Invalid(
                "an account with no password needs a fresh answer of a passkey or security key",
            )
            .into());
        }
    }
    let new = new_credentials(
        &request.upload,
        &request.kdf,
        &request.wrapped_root_key,
        request.secret_key_version,
        request.auth_protocol_version,
    )?;
    let ticket = decode("ticket", &request.ticket)?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, false).await?;
    } else if let Some(signature) = &request.key_proof {
        require_key_proof(&api, &authed, &view, &ticket, &new, signature).await?;
    }
    credentials(&api, &repos)
        .set_first_password(user, new, &ticket, &authed.jkt)
        .await?;
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.password_changed",
        None,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_change_password<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<ChangedPasswordDto>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    let request: ChangePasswordRequest = body.json()?;
    let new = new_credentials(
        &request.upload,
        &request.kdf,
        &request.wrapped_root_key,
        request.secret_key_version,
        request.auth_protocol_version,
    )?;
    let ticket = decode("ticket", &request.ticket)?;
    let user = authed.actor.user;
    let credentials = credentials(&api, &repos);
    // What can be known to be wrong is said before the password is spent.
    credentials.check(user, &ticket, &authed.jkt).await?;
    let proof = proof_needed(&api, user, request.proof.as_ref()).await?;
    let account = account_of(&api, &authed).await?;
    reauthenticate(
        &api,
        &authed,
        &account,
        &request.login_state,
        &request.finalization,
    )
    .await?;
    // With a second step on, the password alone is not enough: a stolen session and a guessed
    // password must not change it.
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let changed = credentials
        .change_password(user, new, &ticket, &authed.jkt, request.sign_out_others)
        .await?;
    // The password is changed: nothing from here on can say it was not. With the other devices
    // signed out the stamp is new, so this device's own tokens ended with the write too, and the
    // answer carries new ones; if they can't be made it signs in again with the new password.
    let tokens = if changed.others_signed_out {
        // They ask for changes at once, and learn that their session is over
        api.hub.wake(Owner::User(user));
        other_devices(&api)
            .renew(&authed.actor, &changed.account, &authed.jkt)
            .await
    } else {
        None
    };
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.password_changed",
        request
            .sign_out_others
            .then(|| "other devices signed out".to_owned()),
    )
    .await;
    Ok(Json(ChangedPasswordDto {
        tokens: tokens.map(|tokens| token_response(&tokens, api.now())),
    }))
}

async fn handle_request_email<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<(StatusCode, Json<EmailChangeAskedDto>), Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    let request: ChangeEmailRequest = body.json()?;
    let new = new_credentials(
        &request.upload,
        &request.kdf,
        &request.wrapped_root_key,
        request.secret_key_version,
        request.auth_protocol_version,
    )?;
    let ticket = decode("ticket", &request.ticket)?;
    let user = authed.actor.user;
    // What can be known to be wrong is said before the password is spent.
    let changes = email_changes(&api, &repos);
    changes
        .check(user, &request.email, &ticket, &authed.jkt)
        .await?;
    let proof = proof_needed(&api, user, request.proof.as_ref()).await?;
    // Three asks an hour per account, whether the address is free or not: asking is how a person
    // would try addresses, and each ask mails someone.
    guard(&api.limits.email_change, &user.to_string(), api.now())?;
    let account = account_of(&api, &authed).await?;
    reauthenticate(
        &api,
        &authed,
        &account,
        &request.login_state,
        &request.finalization,
    )
    .await?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let asked = changes
        .request(user, &request.email, new, &ticket, &authed.jkt)
        .await?;
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.email_change_requested",
        None,
    )
    .await;
    Ok((
        StatusCode::ACCEPTED,
        Json(EmailChangeAskedDto {
            pending_email: asked.email.as_str().to_owned(),
            expires_at: asked.expires_at.format(&Rfc3339).unwrap_or_default(),
        }),
    ))
}

async fn handle_cancel_email<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
) -> Result<StatusCode, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    guard(&api.limits.proof, &ip_key(authed.ip), api.now())?;
    email_changes(&api, &repos)
        .cancel(authed.actor.user)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn handle_confirm_email<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    ClientIp(ip): ClientIp,
    body: Body,
) -> Result<Json<ConfirmedEmailDto>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    // Nobody is signed in: the token is all there is, so guesses are limited per IP.
    guard(
        &api.limits.sign_in,
        &format!("confirm-email:{}", ip_key(ip)),
        api.now(),
    )?;
    let request: ConfirmEmailRequest = body.json()?;
    let done = confirm(&api, &repos).confirm(&request.token).await?;
    // Every session is over: open pages ask for changes at once, and learn it.
    api.hub.wake(Owner::User(done.user));
    record(&api, done.user, None, "account.email_changed", None).await;
    // The change is made: codes that can't follow it still have the recovery code beside them.
    if let Err(error) = email_follows(
        &api.store,
        &api.crypto,
        done.user,
        &done.previous,
        &done.email,
    )
    .await
    {
        tracing::warn!(%error, "couldn't move the address of the mailed codes after a change of address");
    }
    Ok(Json(ConfirmedEmailDto {
        email: done.email.as_str().to_owned(),
    }))
}

/// The profile routes. Merge the result into the main router, with the store of pending changes:
///
/// ```ignore
/// router(api.clone()).merge(profile_router(api, store))
/// ```
pub fn profile_router<S, P, K, R>(api: Api<S, P, K>, repo: R) -> Router
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    Router::new()
        .route(
            "/kem/v1/account/profile",
            get(handle_show::<S, P, K, R>).patch(handle_rename::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/credentials/start",
            post(handle_credentials_start::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/password",
            put(handle_change_password::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/password/first/start",
            post(handle_first_password_start::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/password/first",
            post(handle_first_password::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/email",
            post(handle_request_email::<S, P, K, R>).delete(handle_cancel_email::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/email/confirm",
            post(handle_confirm_email::<S, P, K, R>),
        )
        .layer(Extension(Arc::new(Repos(repo))))
        .layer(middleware::from_fn_with_state(
            api.clone(),
            nonce_header::<S, P, K>,
        ))
        .with_state(api)
}

// ---- OpenAPI ----

#[utoipa::path(
    get, path = "/kem/v1/account/profile", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "The profile: name, address and what may change", body = ProfileDto),
    )
)]
#[allow(dead_code)]
fn doc_profile_show() {}

#[utoipa::path(
    patch, path = "/kem/v1/account/profile", tag = "account",
    security(("dpop" = [])),
    request_body = RenameProfileRequest,
    responses(
        (status = 200, description = "The profile, with the new name", body = ProfileDto),
        (status = 400, description = "The name is longer than 100 characters or holds control characters", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`sso-managed`: the name comes from the identity provider", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_profile_rename() {}

#[utoipa::path(
    post, path = "/kem/v1/account/credentials/start", tag = "account",
    security(("dpop" = [])),
    request_body = CredentialsStartRequest,
    responses(
        (status = 200, description = "OPAQUE's registration response, bound to the new address when one was given, else to the account's own, and the ticket that goes with it. An address another account has is answered exactly as a free one is", body = CredentialsStartResponse),
        (status = 400, description = "The request or the address is malformed, or the address is the account's own", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`sso-managed` (a new address for an identity provider's account) or `no-password`", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_credentials_start() {}

#[utoipa::path(
    put, path = "/kem/v1/account/password", tag = "account",
    security(("dpop" = [])),
    request_body = ChangePasswordRequest,
    responses(
        (status = 200, description = "The password's records are replaced; the root key and its version stay. With `signOutOthers` (the default) the security stamp is replaced in the same write, every other session ends at once, and `tokens` are the device's new ones; without it the stamp stays and `tokens` is null", body = ChangedPasswordDto),
        (status = 400, description = "The login state was used before, or isn't well formed; the ticket is missing, unreadable, run out, or for another account, key or address (or `sign-in-again` if its epoch or protocol no longer matches); a second step is on and the proof is missing, wrong or spent; the settings, the wrap or the upload are malformed", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Wrong password, or not signed in", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`no-password`", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`account-changed`: the account was written meanwhile and nothing was; ask again", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_change_password() {}

#[utoipa::path(
    post, path = "/kem/v1/account/email", tag = "account",
    security(("dpop" = [])),
    request_body = ChangeEmailRequest,
    responses(
        (status = 202, description = "The link is mailed to the new address; nothing changes until it is opened. The same answer whether or not another account has the address: that address is mailed a notice that says so instead of the link", body = EmailChangeAskedDto),
        (status = 400, description = "The login state was used before, or isn't well formed; the ticket is missing, unreadable, run out, or for another account, key or address (or `sign-in-again` if its epoch or protocol no longer matches); a second step is on and the proof is missing, wrong or spent; the address, the settings, the wrap or the upload are malformed, or the address is the account's own", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Wrong password, or not signed in", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`sso-managed` or `no-password`", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`mail-off`: the server sends no mail", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Three asks an hour per account, and the limits of every password check", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 502, description = "`mail-failed`: the mail with the link could not be sent", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_request_email() {}

#[utoipa::path(
    delete, path = "/kem/v1/account/email", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 204, description = "No change of address is waiting: there was none, or its link no longer works"),
    )
)]
#[allow(dead_code)]
fn doc_cancel_email() {}

#[utoipa::path(
    post, path = "/kem/v1/account/email/confirm", tag = "account",
    request_body = ConfirmEmailRequest,
    responses(
        (status = 200, description = "The address is the account's now, and every session has ended: sign in again with it", body = ConfirmedEmailDto),
        (status = 400, description = "`email-change-invalid`: the token is unknown, used or out of time, or the account is disabled or being deleted", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`sso-managed` or `no-password`: the account became one that can't change its address; the ask is dropped", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`email-taken`: someone took the address meanwhile, the ask is dropped; `email-change-stale`: the pending change predates credential versioning or the account's credentials moved on since it was requested, the ask is dropped; or `account-changed`: the account was written meanwhile, nothing was, and the link still works", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_confirm_email() {}

#[utoipa::path(
    post, path = "/kem/v1/account/password/first/start", tag = "account",
    security(("dpop" = [])),
    request_body = FirstPasswordStartRequest,
    responses(
        (status = 200, description = "OPAQUE's registration response and its ticket, for an account this server became the home of, which has no password here", body = CredentialsStartResponse),
        (status = 403, description = "`no-password`: not such an account", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`account-changed`: the account has a password", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_first_password_start() {}

#[utoipa::path(
    post, path = "/kem/v1/account/password/first", tag = "account",
    security(("dpop" = [])),
    request_body = FirstPasswordRequest,
    responses(
        (status = 204, description = "The account has a password on this server from now on; its root key stays"),
        (status = 400, description = "Neither or both of `proof` and `keyProof`; the proof is not a passkey's or security key's answer, or is wrong or spent; `keyProof` does not verify, or the account has a passkey, security key or second step to use instead; the ticket or the records are not valid", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`no-password`: not an account this server became the home of, or, with `keyProof`, a device that may not sign in by its key", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`account-changed`: the account has a password, or was written meanwhile", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_first_password() {}

/// The profile routes' part of `/kem/v1/openapi.json`.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_profile_show,
        doc_profile_rename,
        doc_credentials_start,
        doc_change_password,
        doc_first_password_start,
        doc_first_password,
        doc_request_email,
        doc_cancel_email,
        doc_confirm_email
    ),
    components(schemas(
        ProfileDto,
        RenameProfileRequest,
        CredentialsStartRequest,
        CredentialsStartResponse,
        ChangePasswordRequest,
        FirstPasswordStartRequest,
        FirstPasswordRequest,
        ChangedPasswordDto,
        ChangeEmailRequest,
        EmailChangeAskedDto,
        ConfirmEmailRequest,
        ConfirmedEmailDto
    ))
)]
pub struct ProfileApiDoc;
