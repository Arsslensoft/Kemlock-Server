//! Emailed codes as the second step of a Klavidor sign-in.
//!
//! - `POST /kem/v1/auth/two-factor/email/send` mails a code to the address the account set up.
//! - `POST /kem/v1/auth/two-factor/email` answers the second step with the emailed code, and
//!   answers tokens.
//! - `POST /kem/v1/auth/two-factor/recovery` answers the second step with the account's recovery
//!   code (shown at `POST /kem/v1/account/two-factor/recovery-code`, behind a fresh proof): every method goes off, the code
//!   is spent, and the answer is tokens.
//!
//! `GET /kem/v1/account/two-step` lists the signed-in account's own second steps: each method it
//! has set up with whether it is on, and whether it holds a recovery code.
//!
//! An authenticator app answers at `/kem/v1/auth/two-factor` and a security key at
//! `.../webauthn`. The routes need ports the rest of the API doesn't (the mail sender
//! and the stored challenges), so the router is built apart, from the API state and a
//! [`TwoStepRuntime`], and merged into the main router by the server: see [`two_step_router`].
//! A signed-in device sets a method up at `/kem/v1/account/two-factor/email` and
//! reads what it set up at `GET /kem/v1/account/two-step/setup`. A session alone may add the first
//! step; beside one that is on, the request that turns the method on carries a fresh `proof`, the
//! one a removal takes, and a method that is on already is refused (remove it, then add it).

use super::attempts;
use super::auth::token_response;
use super::guard;
use super::new_device::announce;
use crate::dto::{FreshProof, TokenResponse, decode};
use crate::extract::{Authed, Body, DPOP_NONCE, Proof};
use crate::openapi::ProblemDoc;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key;
use crate::signlog::token_ids;
use crate::state::{Api, Crypto, Store};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use kemlock_app::notices::{Notice, Notices, TwoStepChangedNotice};

use kemlock_app::passkeys::ChallengeRepo;
use kemlock_app::ports::{Clock, TokenSigner, TwoFactorMethod, TwoFactorRepo};
use kemlock_app::two_step::{
    ProtectedError, TwoStep, TwoStepInput, TwoStepSettings, TwoStepSignIn,
};
use kemlock_app::{AppError, Sessions, b64url};
use kemlock_crypto::hash;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{OpenApi, ToSchema};

/// The ports the second-step routes need beyond the rest of the API.
pub struct TwoStepRuntime<R> {
    /// Where an address waiting for its first code keeps its state.
    pub challenges: R,
    /// Sends the emailed codes.
    pub notices: Notices,
    pub settings: TwoStepSettings,
}

impl<R> std::fmt::Debug for TwoStepRuntime<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoStepRuntime")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------------------------
// Bodies

/// Asks for something of a sign-in that is waiting for its second step.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StepChallengeRequest {
    /// The sealed challenge the password step answered with.
    pub(crate) challenge: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct StepCodeRequest {
    pub(crate) challenge: String,
    /// The emailed code.
    pub(crate) code: String,
}

/// One second step the account has set up.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoStepMethodEntry {
    /// `totp`, `webauthn` or `email`; or a leftover `yubikey` or `duo`, which is never asked for.
    pub(crate) method: String,
    /// Whether the method is on: it is asked for at sign-in.
    pub(crate) enabled: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoStepListResponse {
    /// The methods the account has set up, by name; none for an account without a second step.
    pub(crate) methods: Vec<TwoStepMethodEntry>,
    /// Whether the account holds a recovery code.
    pub(crate) recovery_codes: bool,
}

// ---------------------------------------------------------------------------------------------
// Use-case builder

type Step<S, P, K, R> = TwoStepSignIn<S, S, P, P, R, S, S, K, S>;

fn step<S, P, K, R>(api: &Api<S, P, K>, runtime: &TwoStepRuntime<R>) -> Step<S, P, K, R>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    TwoStepSignIn {
        users: api.store.clone(),
        two_step: TwoStep {
            two_factor: api.store.clone(),
            seal: api.crypto.clone(),
            env: api.crypto.clone(),
            challenges: runtime.challenges.clone(),
            notices: runtime.notices.clone(),
            settings: runtime.settings.clone(),
        },
        sessions: Sessions {
            devices: api.store.clone(),
            tokens: api.store.clone(),
            signer: api.signer.clone(),
            env: api.crypto.clone(),
            events: api.store.clone(),
            two_factor: api.store.clone(),
            config: api.auth_config(),
        },
    }
}

/// The limits every second-step call passes: per address, and per challenge.
fn limit_second_step<S, P, K>(
    api: &Api<S, P, K>,
    ip: std::net::IpAddr,
    challenge: &[u8],
    now: i64,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(ip), now)?;
    let digest = hash::sha256(challenge);
    guard(
        &api.limits.sign_in,
        &format!("challenge:{}", b64url::encode(&digest[..12])),
        now,
    )
}

// ---------------------------------------------------------------------------------------------
// Handlers

/// `POST /kem/v1/auth/two-factor/email/send`: mails a code. Limited per address, per challenge
/// and per account, so the route can't be used to fill a mailbox.
async fn handle_email_send<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    proof: Proof,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let request: StepChallengeRequest = body.json()?;
    let challenge = decode("challenge", &request.challenge)?;
    let now = api.now();
    limit_second_step(&api, proof.ip, &challenge, now)?;
    let step = step(&api, &runtime);
    let user = step.challenge_user(&challenge)?;
    guard(&api.limits.sign_in, &format!("email-code:{user}"), now)?;
    step.send_email_code(&challenge, &proof.jkt).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The answer to a second step, for tokens. A wrong code counts against the account (5 in 15
/// minutes, then doubling delays), whichever challenge or address it comes from.
async fn answer<S, P, K, R>(
    api: &Api<S, P, K>,
    runtime: &TwoStepRuntime<R>,
    proof: Proof,
    body: Body,
    method: TwoFactorMethod,
) -> Result<Json<TokenResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let request: StepCodeRequest = body.json()?;
    let challenge = decode("challenge", &request.challenge)?;
    let now = api.now();
    limit_second_step(api, proof.ip, &challenge, now)?;
    let step = step(api, runtime);
    // A genuine, fresh challenge names the account its failures count against; the attempt is
    // reserved before the code is looked at.
    let user = step.challenge_user(&challenge)?;
    api.sign_in().check_second_step_allowed(&challenge).await?;
    attempts::reserve_second_step(api, user, now).await?;
    let finished = step
        .verify(TwoStepInput {
            challenge,
            method,
            code: request.code,
            jkt: proof.jkt,
        })
        .await;
    attempts::settle_second_step(api, user, &finished).await;
    api.log_attempt(api.attempt("two-factor", Some(user), &finished, proof.ip, token_ids))
        .await;
    let tokens = finished?;
    announce(api, &tokens, proof.ip).await;
    Ok(Json(token_response(&tokens, now)))
}

/// `POST /kem/v1/auth/two-factor/email`.
async fn handle_email<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    proof: Proof,
    body: Body,
) -> Result<Json<TokenResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    answer(&api, &runtime, proof, body, TwoFactorMethod::Email).await
}

/// `POST /kem/v1/auth/two-factor/recovery`: the account's recovery code as the second step. It
/// switches every method off, is spent, and answers tokens. Counted against the account like any
/// other second-step answer.
async fn handle_recovery<S, P, K>(
    State(api): State<Api<S, P, K>>,
    proof: Proof,
    body: Body,
) -> Result<Json<TokenResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let request: StepCodeRequest = body.json()?;
    let challenge = decode("challenge", &request.challenge)?;
    let now = api.now();
    limit_second_step(&api, proof.ip, &challenge, now)?;
    let step = api.recovery_sign_in();
    // A genuine, fresh challenge names the account its failures count against; the attempt is
    // reserved before the code is looked at.
    let user = step.challenge_user(&challenge)?;
    api.sign_in().check_second_step_allowed(&challenge).await?;
    attempts::reserve_second_step(&api, user, now).await?;
    let finished = step.recover(&challenge, &request.code, &proof.jkt).await;
    attempts::settle_second_step(&api, user, &finished).await;
    // In the sign-in log like the other second steps, wrong codes too: this one switches two-step
    // login off, so where it came from matters most.
    api.log_attempt(api.attempt("two-factor", Some(user), &finished, proof.ip, token_ids))
        .await;
    let tokens = finished?;
    announce(&api, &tokens, proof.ip).await;
    Ok(Json(token_response(&tokens, now)))
}

/// `GET /kem/v1/account/two-step`: the caller's own second steps. Never shows a secret, only
/// which methods exist and whether they are on.
async fn handle_list<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
) -> Result<Json<TwoStepListResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let user = authed.actor.user;
    let now = api.now();
    // A read, not a credential check: it spends the proof budget, so tab returns don't use up the
    // sign-in one.
    guard(&api.limits.proof, &ip_key(authed.ip), now)?;
    guard(&api.limits.proof, &format!("two-step-list:{user}"), now)?;
    let mut methods: Vec<TwoStepMethodEntry> = TwoFactorRepo::list(&api.store, user)
        .await
        .map_err(AppError::from)?
        .into_iter()
        .map(|row| TwoStepMethodEntry {
            method: row.method.as_str().to_owned(),
            enabled: row.enabled,
        })
        .collect();
    methods.sort_by(|a, b| a.method.cmp(&b.method));
    let recovery_codes = api
        .store
        .recovery_code(user)
        .await
        .map_err(AppError::from)?
        .is_some();
    Ok(Json(TwoStepListResponse {
        methods,
        recovery_codes,
    }))
}

// ---------------------------------------------------------------------------------------------
// Setting a method up, from a signed-in device

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EmailBeginRequest {
    /// Where the codes go; a first one is mailed to it.
    pub(crate) address: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EmailConfirmRequest {
    pub(crate) address: String,
    /// The code that was mailed.
    pub(crate) code: String,
    /// A fresh proof, as a removal takes: the master password while no second step is on, else a
    /// proof of one that is on.
    pub(crate) proof: Option<FreshProof>,
}

/// What the account has set up beyond the list: never a secret. The address codes go to.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TwoStepSetupResponse {
    /// The address codes go to, when the method is on.
    pub(crate) email: Option<String>,
    /// Whether this server can mail a code.
    pub(crate) email_offered: bool,
}

fn two_step_of<S, P, K, R>(api: &Api<S, P, K>, runtime: &TwoStepRuntime<R>) -> TwoStep<S, P, P, R>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    step(api, runtime).two_step
}

/// Replacing a method that is on is removing it (with a fresh proof) and then adding it, so
/// asking for it again is refused (409): a stolen session can't swap an address for ones it controls.
pub(crate) async fn refuse_if_on<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
    method: TwoFactorMethod,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let own = TwoFactorRepo::list(&api.store, user)
        .await
        .map_err(AppError::from)?
        .iter()
        .any(|row| row.enabled && row.method == method);
    if own {
        return Err(AppError::Duplicate.into());
    }
    Ok(())
}

/// The methods that are on, and whether `own` is one of them.
pub(crate) async fn methods_on<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
) -> Result<Vec<TwoFactorMethod>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    Ok(TwoFactorRepo::list(&api.store, user)
        .await
        .map_err(AppError::from)?
        .into_iter()
        .filter(|row| row.enabled)
        .map(|row| row.method)
        .collect())
}

const PROOF_NEEDED: &str = "a fresh proof is needed to add a sign-in method or a second step";

/// How recently the person must have signed in to add the first passkey of an account that has
/// nothing to prove with (a refresh keeps the time of the sign-in).
const FIRST_PASSKEY_FRESH_SECS: i64 = 300;

/// What is being added to an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Adding {
    /// A passkey: a way in.
    Passkey,
    /// A second step (an authenticator app, the email step, a security key): a thing sign-in
    /// asks for.
    SecondStep,
}

/// What an account that can prove nothing may add without a proof, since there is none to give:
/// only its first passkey, and only on a session that is fresh. A second step is refused until
/// there is a passkey: with nothing the owner can prove it with, a step a stolen session added
/// would lock the owner out (single sign-on would ask for it), and the passkey comes first.
fn add_without_proof(api_now: i64, authed: &Authed, adding: Adding) -> Result<(), Problem> {
    match adding {
        Adding::SecondStep => Err(Problem::new(
            StatusCode::BAD_REQUEST,
            "add-passkey-first",
            "Add a passkey first",
        )
        .detail("this account has nothing to prove it with yet: add a passkey first")),
        Adding::Passkey if api_now - authed.auth_time <= FIRST_PASSKEY_FRESH_SECS => Ok(()),
        Adding::Passkey => {
            Err(
                Problem::new(StatusCode::BAD_REQUEST, "sign-in-again", "Sign in again")
                    .detail("sign in again to add the first passkey: this session is not fresh"),
            )
        }
    }
}

/// Whether the account has a second step that is on (`on`) or a master password: what a fresh
/// proof of its own is made with before any key or passkey comes into it.
pub(crate) async fn has_password_or_step<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
    on: &[TwoFactorMethod],
) -> Result<bool, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if !on.is_empty() {
        return Ok(true);
    }
    let account = api
        .store
        .by_id(user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?;
    Ok(account.opaque_record.is_some() && !account.wrapped_root_key.is_empty())
}

/// Whether the account has a password or a second step ([`has_password_or_step`]) or a security
/// key or passkey. One that single sign-on made has none until it registers its first passkey,
/// and asking a proof of it would make that impossible.
pub(crate) async fn can_prove<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
    on: &[TwoFactorMethod],
) -> Result<bool, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if has_password_or_step(api, user, on).await? {
        return Ok(true);
    }
    match api.assertions.get() {
        Some(checker) => checker.has_credentials(user).await,
        None => Ok(false),
    }
}

/// What lets a sign-in method or a second step be added: always a fresh proof, the one a removal
/// takes (the master password while no second step is on; with one on, a mailed code, a current
/// code of the authenticator app, the recovery code or a security key's answer), so a stolen
/// session can't add a way in that outlives it, or a step it controls beside (or in place of) the
/// owner's. The exception is an account that has nothing to prove it with (see [`can_prove`]):
/// its first passkey goes in on a fresh session without one, and a second step is refused
/// ([`add_without_proof`]). `own`, when it is on, is refused first (409).
///
/// Call it after the request is checked and last before the change: a proof is spent here.
pub(crate) async fn require_proof_to_add<S, P, K, R>(
    api: &Api<S, P, K>,
    authed: &Authed,
    steps: &TwoStep<S, P, P, R>,
    user: kemlock_domain::UserId,
    own: Option<TwoFactorMethod>,
    adding: Adding,
    proof: Option<&FreshProof>,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let on = methods_on(api, user).await?;
    if own.is_some_and(|method| on.contains(&method)) {
        return Err(AppError::Duplicate.into());
    }
    match proof.filter(|p| !p.is_blank()) {
        Some(proof) => require_proof(api, authed, steps, user, proof).await,
        None if !can_prove(api, user, &on).await? => add_without_proof(api.now(), authed, adding),
        None => Err(AppError::Invalid(PROOF_NEEDED).into()),
    }
}

/// How a route on the main router checks a mailed proof: [`two_step_router`] registers the store of
/// codes it holds with the API state.
pub(crate) trait MailedProof: std::fmt::Debug + Send + Sync {
    fn check(
        &self,
        authed: Authed,
        user: kemlock_domain::UserId,
        proof: FreshProof,
        recovery: bool,
    ) -> kemlock_app::notices::BoxFuture<'_, Result<(), Problem>>;
}

/// How a route checks a security key's or passkey's answer as a proof: [`passkeys_router`]
/// registers the relying party and the stored keys with the API state, as [`two_step_router`] does
/// the mailed codes.
///
/// [`passkeys_router`]: super::passkeys::passkeys_router
pub(crate) trait AssertionChecker: std::fmt::Debug + Send + Sync {
    /// The request options for the account's security keys and passkeys; `NotFound` with none.
    fn options(
        &self,
        user: kemlock_domain::UserId,
    ) -> kemlock_app::notices::BoxFuture<'_, Result<serde_json::Value, Problem>>;

    /// Whether the answer proves it (the challenge is spent whatever it is).
    fn verify(
        &self,
        user: kemlock_domain::UserId,
        response: Vec<u8>,
    ) -> kemlock_app::notices::BoxFuture<'_, Result<(), kemlock_app::passkeys::SecurityKeyError>>;

    /// Whether the account has a security key or passkey an answer could come from. Makes no
    /// challenge, so it can't replace one a client is answering.
    fn has_credentials(
        &self,
        user: kemlock_domain::UserId,
    ) -> kemlock_app::notices::BoxFuture<'_, Result<bool, Problem>>;
}

/// Checks the answer of a security key or passkey as a proof. A refused answer counts against the
/// account like a wrong code.
async fn check_assertion<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
    assertion: &crate::dto::KeyAssertion,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let Some(checker) = api.assertions.get() else {
        return Err(AppError::Invalid("this server can't check a security key proof").into());
    };
    let response = serde_json::to_vec(&assertion.webauthn)
        .map_err(|_| AppError::Invalid("the security key's answer isn't valid"))?;
    // Reserved before the answer is looked at; only a right answer gives the attempt back.
    attempts::reserve_step_up(api, user, api.now()).await?;
    match checker.verify(user, response).await {
        Ok(()) => {
            attempts::forget_step_up(api, user).await;
            Ok(())
        }
        Err(kemlock_app::passkeys::SecurityKeyError::NoChallenge) => Err(AppError::Invalid(
            "no security key proof is in progress, or it expired: ask for options again",
        )
        .into()),
        Err(kemlock_app::passkeys::SecurityKeyError::Refused) => {
            Err(AppError::Invalid("the security key's answer wasn't accepted").into())
        }
        Err(other) => Err(AppError::from(other).into()),
    }
}

/// Checks the master password as a proof: the end of a fresh OPAQUE login, as erasing the account
/// takes it. The login state is spent and a wrong password counts against the account, from this
/// address, like a wrong sign-in does. It is a proof only while no second step is on: with one on,
/// a session and a guessed or phished password must not be enough to take a step off, so the step
/// itself (or a mailed code) proves it, and this refusal spends nothing.
async fn check_password<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: kemlock_domain::UserId,
    proof: &crate::dto::PasswordProof,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if !methods_on(api, user).await?.is_empty() {
        return Err(AppError::Invalid(
            "with a second step on, prove it with that step or a mailed code, not the password",
        )
        .into());
    }
    let account = api
        .store
        .by_id(user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?;
    super::reauth::reauthenticate(
        api,
        authed,
        &account,
        &proof.password.login_state,
        &proof.password.finalization,
    )
    .await
}

/// For a route that asks the password beside a proof of the second step: the password can't be
/// that proof, or the second step would prove nothing.
pub(crate) fn refuse_password_proof(proof: &FreshProof) -> Result<(), Problem> {
    if matches!(proof, FreshProof::Password(_)) {
        return Err(AppError::Invalid(
            "the password is asked already: the proof must be of the second step",
        )
        .into());
    }
    Ok(())
}

struct Mailed<S, P, K, R> {
    api: std::sync::Weak<crate::state::Inner<S, P, K>>,
    challenges: R,
}

impl<S, P, K, R> std::fmt::Debug for Mailed<S, P, K, R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mailed").finish_non_exhaustive()
    }
}

impl<S, P, K, R> MailedProof for Mailed<S, P, K, R>
where
    S: Store + Send + Sync,
    P: Crypto + Send + Sync,
    K: TokenSigner + Clone + Send + Sync + 'static,
    R: ChallengeRepo + Clone + Send + Sync + 'static,
{
    fn check(
        &self,
        authed: Authed,
        user: kemlock_domain::UserId,
        proof: FreshProof,
        recovery: bool,
    ) -> kemlock_app::notices::BoxFuture<'_, Result<(), Problem>> {
        Box::pin(async move {
            let Some(api) = Api::upgrade(&self.api) else {
                return Err(AppError::Unauthorized.into());
            };
            let steps = proof_steps(&api, self.challenges.clone());
            check_proof(&api, &authed, &steps, user, &proof, recovery).await
        })
    }
}

/// Checks a proof from a route that has no store of mailed codes of its own: through the one
/// [`two_step_router`] registered when it is merged, else only an authenticator code (and the
/// recovery code, when `recovery`) proves it.
pub(crate) async fn require_proof_via_api<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: kemlock_domain::UserId,
    proof: &FreshProof,
    recovery: bool,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    if let Some(mailed) = api.proofs.get() {
        return mailed
            .check(authed.clone(), user, proof.clone(), recovery)
            .await;
    }
    let proof = match proof {
        FreshProof::Code(code) => code.as_str(),
        FreshProof::Assertion(assertion) => return check_assertion(api, user, assertion).await,
        FreshProof::Password(password) => return check_password(api, authed, user, password).await,
    };
    // Reserved before the code is looked at; only a right code gives the attempt back.
    attempts::reserve_step_up(api, user, api.now()).await?;
    if second_step_proof(api, user, proof, recovery).await {
        attempts::forget_step_up(api, user).await;
        return Ok(());
    }
    Err(AppError::Invalid("the code is wrong or has run out: ask for another").into())
}

/// [`require_proof_to_add`] for the authenticator app, which is confirmed on the main router.
pub(crate) async fn require_proof_to_add_via_api<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: kemlock_domain::UserId,
    own: Option<TwoFactorMethod>,
    adding: Adding,
    proof: Option<&FreshProof>,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let on = methods_on(api, user).await?;
    if own.is_some_and(|method| on.contains(&method)) {
        return Err(AppError::Duplicate.into());
    }
    match proof.filter(|p| !p.is_blank()) {
        Some(proof) => require_proof_via_api(api, authed, user, proof, true).await,
        None if !can_prove(api, user, &on).await? => add_without_proof(api.now(), authed, adding),
        None => Err(AppError::Invalid(PROOF_NEEDED).into()),
    }
}

/// Showing the recovery code takes a proof that is not the recovery code: a code of the
/// authenticator app or mailed, a security key's answer, or the master password.
pub(crate) async fn require_proof_for_recovery_code<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    user: kemlock_domain::UserId,
    proof: Option<&FreshProof>,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let proof = proof.filter(|p| !p.is_blank()).ok_or(AppError::Invalid(
        "a fresh proof is needed to show the recovery code",
    ))?;
    require_proof_via_api(api, authed, user, proof, false).await
}

fn limit_setup<S, P, K>(api: &Api<S, P, K>, authed: &Authed, what: &str) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let now = api.now();
    guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
    guard(
        &api.limits.sign_in,
        &format!("{what}:{}", authed.actor.user),
        now,
    )
}

/// What proves it is the account's owner at a keyboard who turns a second step off, not only a
/// session: the one-time code mailed by `POST /kem/v1/account/two-factor/proof`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct ProofRequest {
    /// The code that was mailed (it works once), a current code of the authenticator app, the
    /// recovery code where the route takes it, `{"webauthn": ...}`, the answer of a security key
    /// or passkey to the options at `POST /kem/v1/account/two-factor/proof/webauthn/options`, or
    /// `{"password": {"loginState": ..., "finalization": ...}}`, the master password as the end of
    /// a fresh OPAQUE login.
    pub(crate) proof: FreshProof,
}

fn proof_error(e: ProtectedError) -> Problem {
    match e {
        ProtectedError::App(error) => error.into(),
        ProtectedError::Disabled => AppError::Invalid("this server can't mail a code").into(),
        ProtectedError::Wait(_) => AppError::Invalid(
            "a code was sent a moment ago: wait 30 seconds before asking for another",
        )
        .into(),
        _ => AppError::Invalid("the code is wrong or has run out: ask for another").into(),
    }
}

/// The steps a proof is checked with where the router holds no [`TwoStepRuntime`] (the security
/// keys'): the code's state is the same, the limits are the defaults.
pub(crate) fn proof_steps<S, P, K, R>(api: &Api<S, P, K>, challenges: R) -> TwoStep<S, P, P, R>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    TwoStep {
        two_factor: api.store.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        challenges,
        notices: Notices::default(),
        settings: TwoStepSettings::default(),
    }
}

/// Whether `proof` is a current, unused code of the account's authenticator app (spent by this
/// call), or, when `recovery`, the account's recovery code (kept, not spent: it is a proof here,
/// not a recovery). Reading the recovery code itself must not accept the recovery code.
async fn second_step_proof<S, P, K>(
    api: &Api<S, P, K>,
    user: kemlock_domain::UserId,
    proof: &str,
    recovery: bool,
) -> bool
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let entered = proof.replace(' ', "");
    if entered.is_empty() {
        return false;
    }
    if let Ok(factors) = TwoFactorRepo::list(&api.store, user).await {
        let totp = factors
            .into_iter()
            .find(|f| f.method == TwoFactorMethod::Totp && f.enabled);
        if let Some(factor) = totp
            && let Ok(secret) = kemlock_app::sealed::open_bound(
                &api.crypto,
                kemlock_app::sealed::PURPOSE_TOTP,
                user,
                &factor.sealed_secret,
            )
            && let Some(step) = u64::try_from(api.now())
                .ok()
                .and_then(|now| kemlock_crypto::totp::verify_step(&secret.value, &entered, now))
        {
            // A code works once, as at sign-in: the step is kept per account, so a code seen
            // over a shoulder or in a log proves nothing for the rest of its window.
            if TwoFactorRepo::accept_totp_step(&api.store, user, step)
                .await
                .unwrap_or(false)
            {
                return true;
            }
        }
    }
    if recovery && let Ok(Some(held)) = api.recovery_codes().show(user).await {
        return hash::ct_eq(
            entered.to_lowercase().as_bytes(),
            held.to_lowercase().as_bytes(),
        );
    }
    false
}

/// Checks the proof, and uses a mailed code up. A wrong proof counts against the account.
pub(crate) async fn require_proof<S, P, K, R>(
    api: &Api<S, P, K>,
    authed: &Authed,
    steps: &TwoStep<S, P, P, R>,
    user: kemlock_domain::UserId,
    proof: &FreshProof,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    check_proof(api, authed, steps, user, proof, true).await
}

/// [`require_proof`], with the recovery code accepted or not (`recovery`).
async fn check_proof<S, P, K, R>(
    api: &Api<S, P, K>,
    authed: &Authed,
    steps: &TwoStep<S, P, P, R>,
    user: kemlock_domain::UserId,
    proof: &FreshProof,
    recovery: bool,
) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let code = match proof {
        FreshProof::Code(code) => code.trim(),
        FreshProof::Assertion(assertion) => return check_assertion(api, user, assertion).await,
        FreshProof::Password(password) => return check_password(api, authed, user, password).await,
    };
    // Reserved before the code is looked at; only a right code gives the attempt back.
    attempts::reserve_step_up(api, user, api.now()).await?;
    // Without mail, a current code of the authenticator app or the account's recovery code proves
    // it just as well. A TOTP code is spent here (it works once); the recovery code is kept. Neither
    // needs the mail to work.
    if second_step_proof(api, user, code, recovery).await {
        attempts::forget_step_up(api, user).await;
        return Ok(());
    }
    match steps.protected_validate(user, code, true).await {
        Ok(()) => {
            attempts::forget_step_up(api, user).await;
            Ok(())
        }
        Err(error) => Err(proof_error(error)),
    }
}

/// `POST /kem/v1/account/two-factor/proof`: mails the code that proves the owner, for turning a
/// second step off.
async fn handle_proof_request<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    authed: Authed,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    limit_setup(&api, &authed, "proof")?;
    let user = api
        .store
        .by_id(authed.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?;
    two_step_of(&api, &runtime)
        .protected_request(&user)
        .await
        .map_err(proof_error)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Records that a second step was turned on or off, or a passkey added or removed (`method` is
/// `"passkey"`), and tells the owner by mail. Neither can fail the call: what they describe has
/// happened.
pub(crate) async fn announce_change<S, P, K>(
    api: &Api<S, P, K>,
    authed: &Authed,
    method: &'static str,
    on: bool,
) where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let sessions = api.sessions();
    sessions
        .record(
            match (method, on) {
                ("passkey", true) => "account.passkey_added",
                ("passkey", false) => "account.passkey_removed",
                (_, true) => "account.two_step_added",
                (_, false) => "account.two_step_removed",
            },
            authed.actor.user,
            Some(authed.actor.device),
        )
        .await;
    if let Ok(Some(user)) = api.store.by_id(authed.actor.user).await {
        api.hub
            .notices()
            .send(Notice::TwoStepChanged(TwoStepChangedNotice {
                to: user.email,
                at: Clock::now(&sessions.env),
                method,
                on,
            }))
            .await;
    }
}

/// `GET /kem/v1/account/two-step/setup`.
async fn handle_setup_show<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    authed: Authed,
) -> Result<Json<TwoStepSetupResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    // A read, not a credential check: it spends the proof budget, so tab returns don't use up the
    // sign-in one.
    let now = api.now();
    guard(&api.limits.proof, &ip_key(authed.ip), now)?;
    guard(
        &api.limits.proof,
        &format!("two-step-setup:{}", authed.actor.user),
        now,
    )?;
    let user = authed.actor.user;
    let steps = two_step_of(&api, &runtime);
    let email = steps.email_address(user).await?;
    Ok(Json(TwoStepSetupResponse {
        email,
        email_offered: runtime.settings.email_offered(),
    }))
}

/// `POST /kem/v1/account/two-factor/email`: mails a first code to the address.
async fn handle_email_begin<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    authed: Authed,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let request: EmailBeginRequest = body.json()?;
    limit_setup(&api, &authed, "email-setup")?;
    // Mailing a code turns nothing on: the proof is asked for when the code is entered.
    refuse_if_on(&api, authed.actor.user, TwoFactorMethod::Email).await?;
    // Each code mailed counts, 5 in 15 minutes: the route can't be used to fill a mailbox.
    let issued = format!("email-setup-codes:{}", authed.actor.user);
    api.limits
        .second_step
        .reserve(&issued, api.now())
        .map_err(rate_limited)?;
    two_step_of(&api, &runtime)
        .email_begin(authed.actor.user, &request.address)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /kem/v1/account/two-factor/email/confirm`: turns the method on with the mailed code.
async fn handle_email_confirm<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    authed: Authed,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    let request: EmailConfirmRequest = body.json()?;
    limit_setup(&api, &authed, "email-setup")?;
    // The setup code is checked first, then the proof is spent, then the method is turned on. A
    // refused proof puts the right setup code back, so it needn't be mailed again.
    let steps = two_step_of(&api, &runtime);
    let checked = steps
        .email_check(authed.actor.user, &request.address, &request.code)
        .await
        .map_err(Problem::from_code_check)?;
    if let Err(refused) = require_proof_to_add(
        &api,
        &authed,
        &steps,
        authed.actor.user,
        Some(TwoFactorMethod::Email),
        Adding::SecondStep,
        request.proof.as_ref(),
    )
    .await
    {
        steps.email_retry(authed.actor.user, &checked).await?;
        return Err(refused);
    }
    api.recovery_codes()
        .ensure_for_first_step(authed.actor.user)
        .await?;
    steps.email_store(authed.actor.user, checked).await?;
    announce_change(&api, &authed, "email", true).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /kem/v1/account/two-factor/email`.
async fn handle_email_off<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<TwoStepRuntime<R>>>,
    authed: Authed,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ChallengeRepo + Clone + 'static,
{
    limit_setup(&api, &authed, "email-setup")?;
    let request: ProofRequest = body.json()?;
    require_proof(
        &api,
        &authed,
        &two_step_of(&api, &runtime),
        authed.actor.user,
        &request.proof,
    )
    .await?;
    two_step_of(&api, &runtime)
        .email_disable(authed.actor.user)
        .await?;
    announce_change(&api, &authed, "email", false).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The same `DPoP-Nonce` header every other `/kem/v1` response carries.
pub(crate) async fn nonce_header<S, P, K>(
    State(api): State<Api<S, P, K>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&api.dpop.current_nonce(api.now())) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// The second-step routes for emailed codes. Merge the result into the main
/// router:
///
/// ```ignore
/// router(api.clone()).merge(two_step_router(api, TwoStepRuntime { challenges, notices, settings }))
/// ```
pub fn two_step_router<S, P, K, R>(api: Api<S, P, K>, runtime: TwoStepRuntime<R>) -> Router
where
    S: Store + Send + Sync,
    P: Crypto + Send + Sync,
    K: TokenSigner + Clone + Send + Sync + 'static,
    R: ChallengeRepo + Clone + Send + Sync + 'static,
{
    // The authenticator app and the recovery code are on the main router, which has no store of
    // mailed codes: they check one through this.
    let _ = api.proofs.set(Arc::new(Mailed {
        api: api.downgrade(),
        challenges: runtime.challenges.clone(),
    }));
    Router::new()
        .route(
            "/kem/v1/auth/two-factor/email/send",
            post(handle_email_send::<S, P, K, R>),
        )
        .route(
            "/kem/v1/auth/two-factor/email",
            post(handle_email::<S, P, K, R>),
        )
        .route(
            "/kem/v1/auth/two-factor/recovery",
            post(handle_recovery::<S, P, K>),
        )
        .route("/kem/v1/account/two-step", get(handle_list::<S, P, K>))
        .route(
            "/kem/v1/account/two-step/setup",
            get(handle_setup_show::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/two-factor/proof",
            post(handle_proof_request::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/two-factor/email",
            post(handle_email_begin::<S, P, K, R>).delete(handle_email_off::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/two-factor/email/confirm",
            post(handle_email_confirm::<S, P, K, R>),
        )
        .layer(Extension(Arc::new(runtime)))
        .layer(middleware::from_fn_with_state(
            api.clone(),
            nonce_header::<S, P, K>,
        ))
        .with_state(api)
}

// ---------------------------------------------------------------------------------------------
// OpenAPI

#[utoipa::path(
    post, path = "/kem/v1/auth/two-factor/email/send", tag = "auth",
    params(("DPoP" = String, Header, description = "A DPoP proof signed by the key that passed the first step")),
    request_body = StepChallengeRequest,
    responses(
        (status = 204, description = "A code was mailed to the address the account set up"),
        (status = 400, description = "`challenge-expired`: the sign-in took too long, or has less time left than a mailed code lives, start again from the first step; `invalid-request`: not a challenge this server made, or the server can't mail codes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "Another device key, or the account has no email method", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many codes asked for", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_email_send() {}

#[utoipa::path(
    post, path = "/kem/v1/auth/two-factor/email", tag = "auth",
    params(("DPoP" = String, Header, description = "A DPoP proof signed by the key that passed the first step")),
    request_body = StepCodeRequest,
    responses(
        (status = 200, description = "Signed in", body = TokenResponse),
        (status = 400, description = "`challenge-expired`: the sign-in took too long, start again from the first step; `invalid-request`: not a challenge this server made", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "`code-wrong`: wrong, used or expired code; `unauthorized`: another device key, or the account has no email method", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many wrong codes", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_email() {}

#[utoipa::path(
    post, path = "/kem/v1/auth/two-factor/recovery", tag = "auth",
    params(("DPoP" = String, Header, description = "A DPoP proof signed by the key that passed the first step")),
    request_body = StepCodeRequest,
    responses(
        (status = 200, description = "Signed in; every two-step method of the account is off and the code is spent", body = TokenResponse),
        (status = 400, description = "`challenge-expired`: the sign-in took too long, start again from the first step; `invalid-request`: not a challenge this server made", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "`code-wrong`: wrong or spent code; `unauthorized`: another device key", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many wrong answers", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_recovery() {}

#[utoipa::path(
    get, path = "/kem/v1/account/two-step", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "The caller's own second steps, and whether it holds a recovery code", body = TwoStepListResponse),
        (status = 401, description = "No valid access token", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "Too many calls", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_list() {}

#[utoipa::path(
    get, path = "/kem/v1/account/two-step/setup", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "What the account set up: the address, and what the server offers", body = TwoStepSetupResponse),
        (status = 401, description = "No valid access token", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_setup_show() {}

#[utoipa::path(
    post, path = "/kem/v1/account/two-factor/email", tag = "account",
    security(("dpop" = [])),
    request_body = EmailBeginRequest,
    responses(
        (status = 204, description = "A first code was mailed to the address"),
        (status = 400, description = "Not an address, or the server can't mail codes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "The email method is on already: remove it (with a proof), then add it", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_email_begin() {}

#[utoipa::path(
    post, path = "/kem/v1/account/two-factor/email/confirm", tag = "account",
    security(("dpop" = [])),
    request_body = EmailConfirmRequest,
    responses(
        (status = 204, description = "The method is on. The request carries a fresh `proof`: the master password while no second step is on, else a mailed code, a current code of the authenticator app, or the recovery code"),
        (status = 400, description = "`code-wrong`: wrong address or code. Or no proof came, or the proof is wrong or has run out; or `add-passkey-first`: the account has nothing to prove it with yet (no password, no second step, no passkey)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "The email method is on already", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 401, description = "No session", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_email_confirm() {}

#[utoipa::path(
    post, path = "/kem/v1/account/two-factor/proof", tag = "account",
    security(("dpop" = [])),
    responses(
        (status = 204, description = "A one-time code was mailed to the account's address"),
        (status = 400, description = "The server can't mail, or a code was sent a moment ago", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_proof_request() {}

#[utoipa::path(
    delete, path = "/kem/v1/account/two-factor/email", tag = "account",
    security(("dpop" = [])),
    request_body = ProofRequest,
    responses((status = 204, description = "The method is off"))
)]
#[allow(dead_code)]
fn doc_email_off() {}

#[utoipa::path(
    delete, path = "/kem/v1/account/two-factor/totp", tag = "account",
    security(("dpop" = [])),
    request_body = ProofRequest,
    responses(
        (status = 204, description = "The authenticator app is off"),
        (status = 400, description = "The fresh proof is missing or wrong", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "The authenticator app is not on", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_totp_off() {}

/// The OpenAPI paths of the emailed-code routes, for the server to merge into
/// `/kem/v1/openapi.json`.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_email_send,
        doc_email,
        doc_recovery,
        doc_list,
        doc_setup_show,
        doc_proof_request,
        doc_email_begin,
        doc_email_confirm,
        doc_email_off,
        doc_totp_off,
    ),
    components(schemas(
        ProblemDoc,
        StepChallengeRequest,
        StepCodeRequest,
        TwoStepMethodEntry,
        TwoStepListResponse,
        TokenResponse,
        TwoStepSetupResponse,
        ProofRequest,
        crate::dto::FreshProof,
        crate::dto::KeyAssertion,
        crate::dto::PasswordProof,
        crate::dto::PasswordAnswer,
        EmailBeginRequest,
        EmailConfirmRequest,
    ))
)]
pub struct TwoStepApiDoc;
