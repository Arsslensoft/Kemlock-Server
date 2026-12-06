//! The server's part of the security reports (docs/security-reports.md). The reports themselves run
//! on the device; the server never sees vault content.
//!
//! ```text
//! GET  /kem/v1/reports/config               what is on: the lookup, the proof, the list fetching
//! POST /kem/v1/reports/breached-account     {email}: the breaches of one address, from Have I Been Pwned
//! POST /kem/v1/reports/email-proof/start    mails a code to the account's email
//! POST /kem/v1/reports/email-proof/finish   {code}: the account's email is proven
//! GET  /kem/v1/reports/data/{list}          breaches, two-factor or passkeys: the list, in core's file shape
//! ```
//!
//! Every route needs a signed-in account and answers `Cache-Control: no-store`.
//!
//! The email address of a lookup is never logged, stored, cached, traced or put in an error: it is
//! read from the body, checked, handed to the lookup and dropped. A body that doesn't parse is
//! refused with a fixed sentence, not the parser's, which may quote the input.
//!
//! The routes need ports the rest of the API doesn't (the lookup, the lists, the stored proofs, the
//! mailer), so the router is built apart: see [`reports_router`].

use super::guard;
use super::two_step::nonce_header;
use crate::extract::{Authed, Body};
use crate::openapi::ProblemDoc;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key;
use crate::state::{Api, Crypto, Store};
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use kemlock_app::AppError;
use kemlock_app::notices::Notices;
use kemlock_app::passkeys::ChallengeRepo;
use kemlock_app::ports::TokenSigner;
use kemlock_app::reports::{
    ACCOUNT_LOOKUPS_PER_DAY, ACCOUNT_PROOF_MAILS_PER_DAY, BreachLookup, DailyCount, EmailProofRepo,
    ListBody, LookupError, ReportList, ReportLists, ReportQuotas, ReportsConfig, clean_email,
    email_mac, proof_matches, same_address,
};
use kemlock_app::second_step_guard::Reservation;
use kemlock_app::two_step::{ProtectedError, TwoStep, TwoStepSettings};
use kemlock_crypto::hash;
use kemlock_domain::{User, UserId};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use time::OffsetDateTime;
use utoipa::{OpenApi, ToSchema};

/// What the report routes need beyond the rest of the API.
pub struct ReportsRuntime<R> {
    /// Where the proofs of an account's email are kept, where the code that proves one waits, and
    /// where the account's daily counts are kept. `SqlStore` is all three.
    pub repo: R,
    /// Sends the code that proves an email, and says whether this server can mail at all, asked
    /// at each use.
    pub notices: Notices,
    /// How long a code lives and how many wrong entries it survives: the second steps' settings.
    /// Whether the emailed-code method is on doesn't matter here; the mailer's state does.
    pub two_step: TwoStepSettings,
    /// The admin's settings for the reports, read at each call.
    pub config: Arc<dyn ReportsConfig>,
    /// Asks Have I Been Pwned.
    pub lookup: Arc<dyn BreachLookup>,
    /// The breach, 2FA and passkey lists.
    pub lists: Arc<dyn ReportLists>,
}

impl<R> std::fmt::Debug for ReportsRuntime<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportsRuntime")
            .field("two_step", &self.two_step)
            .finish_non_exhaustive()
    }
}

// ---- wire types ----

/// The address to look up.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct BreachedAccountRequest {
    /// The email address: at most 254 characters. The account's own, or, when the admin allows it, another.
    pub(crate) email: String,
}

// A hand-written `Debug` keeps the address out of any debug output of the request.
impl std::fmt::Debug for BreachedAccountRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BreachedAccountRequest")
            .finish_non_exhaustive()
    }
}

/// The code mailed to prove the account's email.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmailProofFinishRequest {
    /// The code from the mail.
    pub(crate) code: String,
}

impl std::fmt::Debug for EmailProofFinishRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailProofFinishRequest")
            .finish_non_exhaustive()
    }
}

/// The breached-account lookup, as this server has it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BreachedAccountConfig {
    /// The lookup is on and a key is set.
    pub(crate) enabled: bool,
    /// An address other than the account's own may be looked up.
    pub(crate) vault_emails: bool,
    /// The account's own address needs a proof first: this server can send mail.
    pub(crate) proof_required: bool,
    /// The account's current address is proven.
    pub(crate) proven: bool,
}

/// The lists, as this server has them.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ListsConfig {
    /// The server fetches the lists from their sources; else it serves the copies bundled in its release.
    pub(crate) fetch: bool,
}

/// What the security reports can use of this server.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReportsConfigResponse {
    // `$ref`s, so they carry no doc comments of their own.
    pub(crate) breached_account: BreachedAccountConfig,
    pub(crate) lists: ListsConfig,
}

/// One breach, cut down to what the reports show.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BreachDto {
    pub(crate) name: String,
    pub(crate) title: String,
    pub(crate) domain: String,
    /// `YYYY-MM-DD`.
    pub(crate) breach_date: String,
    pub(crate) data_classes: Vec<String>,
    pub(crate) is_verified: bool,
}

/// The breaches an address is in; none when it is in none.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct BreachedAccountResponse {
    pub(crate) breaches: Vec<BreachDto>,
}

// ---- problems ----

fn lookup_off() -> Problem {
    Problem::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "breach-lookup-off",
        "The breached-account lookup is off on this server",
    )
}

fn email_not_allowed() -> Problem {
    Problem::new(
        StatusCode::FORBIDDEN,
        "email-not-allowed",
        "This server looks up the account's own email address only",
    )
}

fn proof_required() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "email-proof-required",
        "The account's email must be proven first",
    )
    .detail("Ask for a code at POST /kem/v1/reports/email-proof/start, then send it to /finish.")
}

fn no_mail() -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "no-mail",
        "This server can't send mail",
    )
}

fn lookup_failed() -> Problem {
    Problem::new(
        StatusCode::BAD_GATEWAY,
        "breach-lookup-unavailable",
        "The breach lookup could not be completed",
    )
}

/// A failed proof code or a code asked for too soon, in the words of the other mailed proofs.
fn proof_problem(error: ProtectedError) -> Problem {
    match error {
        ProtectedError::App(error) => error.into(),
        ProtectedError::Disabled => no_mail(),
        ProtectedError::Wait(seconds) => rate_limited(u64::try_from(seconds).unwrap_or(30).max(1)),
        _ => AppError::Invalid("the code is wrong or has run out: ask for another").into(),
    }
}

// ---- helpers ----

/// Whether this server can mail at this moment, asked of the mailer itself each time. The proof of
/// an account's email follows this and nothing else: it doesn't use the emailed-code method, so
/// `KEMLOCK_EMAIL_2FA` doesn't switch it, and the admin console's warning asks the same mailer.
fn mail_ready<R>(runtime: &ReportsRuntime<R>) -> bool {
    runtime.notices.mails()
}

/// The key the stored proof's hash is made under: derived from a secret of the server.
fn mac_key<S, P, K>(api: &Api<S, P, K>) -> [u8; 32]
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    hash::hmac_sha256(&api.secrets.prelogin, b"kemlock/v1/reports-email-proof-key")
}

fn steps<S, P, K, R>(api: &Api<S, P, K>, runtime: &ReportsRuntime<R>) -> TwoStep<S, P, P, R>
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
        challenges: runtime.repo.clone(),
        notices: runtime.notices.clone(),
        settings: runtime.two_step.clone(),
    }
}

async fn account<S, P, K>(api: &Api<S, P, K>, authed: &Authed) -> Result<User, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    Ok(api
        .store
        .by_id(authed.actor.user)
        .await
        .map_err(AppError::from)?
        .ok_or(AppError::Unauthorized)?)
}

/// Whether the account's current email is proven: a stored proof is for it.
async fn proven<S, P, K, R>(
    api: &Api<S, P, K>,
    runtime: &ReportsRuntime<R>,
    user: &User,
) -> Result<bool, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo,
{
    let record = runtime
        .repo
        .email_proof(user.id)
        .await
        .map_err(AppError::from)?;
    Ok(record.is_some_and(|r| proof_matches(&r, &mac_key(api), user.email.as_str())))
}

/// Asking is spent against the proof budget, as the other reads are: per address and per account.
fn limit_read<S, P, K>(api: &Api<S, P, K>, authed: &Authed, what: &str) -> Result<(), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let now = api.now();
    guard(&api.limits.proof, &ip_key(authed.ip), now)?;
    guard(
        &api.limits.proof,
        &format!("{what}:{}", authed.actor.user),
        now,
    )
}

/// Uses one of the account's daily `what`, counted in the store so every replica and every restart
/// sees the same day. A 429 with the seconds left in the window when it is spent.
async fn spend_daily<R: ReportQuotas>(
    repo: &R,
    user: UserId,
    what: DailyCount,
    now: i64,
    limit: u32,
) -> Result<(), Problem> {
    match repo
        .reserve_daily(user, what, now, limit)
        .await
        .map_err(AppError::from)?
    {
        Reservation::Granted => Ok(()),
        Reservation::Wait(wait) => Err(rate_limited(wait)),
    }
}

/// Gives back a daily use that did nothing. A failure is logged, not raised: the answer it follows
/// is already settled.
async fn refund_daily<R: ReportQuotas>(
    repo: &R,
    user: UserId,
    what: DailyCount,
    now: i64,
) {
    if let Err(error) = repo.refund_daily(user, what, now).await {
        tracing::warn!(%error, "couldn't give back an account's daily try");
    }
}

// ---- handlers ----

/// `GET /kem/v1/reports/config`.
async fn handle_config<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<ReportsRuntime<R>>>,
    authed: Authed,
) -> Result<Json<ReportsConfigResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    limit_read(&api, &authed, "reports-config")?;
    let settings = runtime.config.current().await?;
    let user = account(&api, &authed).await?;
    Ok(Json(ReportsConfigResponse {
        breached_account: BreachedAccountConfig {
            enabled: settings.lookup_available(),
            vault_emails: settings.vault_emails,
            proof_required: mail_ready(&runtime),
            proven: proven(&api, &runtime, &user).await?,
        },
        lists: ListsConfig {
            fetch: settings.lists_fetch,
        },
    }))
}

/// `POST /kem/v1/reports/breached-account`. The checks come in this order, each before the next
/// costs anything: the body, the switch, the address, whose address it is, the proof, the limits.
async fn handle_breached_account<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<ReportsRuntime<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<BreachedAccountResponse>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    let now = api.now();
    guard(&api.limits.proof, &ip_key(authed.ip), now)?;
    // Not `body.json()`: a parser's message can quote what it was given.
    let request: BreachedAccountRequest = serde_json::from_slice(&body.0)
        .map_err(|_| Problem::bad_request("the body must be {\"email\": \"...\"}"))?;
    let settings = runtime.config.current().await?;
    if !settings.lookup_available() {
        return Err(lookup_off());
    }
    let email = clean_email(&request.email)
        .ok_or_else(|| Problem::bad_request("email isn't an email address"))?;
    drop(request);
    let user = account(&api, &authed).await?;
    let own = same_address(&email, user.email.as_str());
    if !own && !settings.vault_emails {
        return Err(email_not_allowed());
    }
    if own && mail_ready(&runtime) && !proven(&api, &runtime, &user).await? {
        return Err(proof_required());
    }
    // The account's day (in the store), then the server's minute (in this replica's memory); a try
    // that goes nowhere is given back.
    spend_daily(
        &runtime.repo,
        user.id,
        DailyCount::BreachLookup,
        now,
        ACCOUNT_LOOKUPS_PER_DAY,
    )
    .await?;
    if let Err(wait) = api.limits.breach_server.check("reports-breach:server", now) {
        refund_daily(&runtime.repo, user.id, DailyCount::BreachLookup, now).await;
        return Err(rate_limited(wait));
    }
    // The lookup is made from here: the event says that it was, and by whom, never for what.
    super::profile::record(
        &api,
        user.id,
        Some(authed.actor.device),
        "reports.breach-lookup",
        None,
    )
    .await;
    let key = settings.hibp_key.as_deref().unwrap_or_default();
    let found = match runtime.lookup.breached_account(key, &email).await {
        Ok(found) => found,
        Err(LookupError::RateLimited { retry_after }) => return Err(rate_limited(retry_after)),
        Err(LookupError::Unavailable) => {
            // Our key or their outage, not the account's doing: its try is given back.
            refund_daily(&runtime.repo, user.id, DailyCount::BreachLookup, now).await;
            return Err(lookup_failed());
        }
    };
    Ok(Json(BreachedAccountResponse {
        breaches: found
            .into_iter()
            .map(|b| BreachDto {
                name: b.name,
                title: b.title,
                domain: b.domain,
                breach_date: b.breach_date,
                data_classes: b.data_classes,
                is_verified: b.is_verified,
            })
            .collect(),
    }))
}

/// `POST /kem/v1/reports/email-proof/start`: mails a code to the account's email.
async fn handle_proof_start<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<ReportsRuntime<R>>>,
    authed: Authed,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    let now = api.now();
    // The limits the other mailed proofs pass: per address and per account, and a code at most
    // every 30 seconds.
    guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
    guard(
        &api.limits.sign_in,
        &format!("reports-proof:{}", authed.actor.user),
        now,
    )?;
    let user = account(&api, &authed).await?;
    // The code is bound to the address it is mailed to: entered after the address changed, it
    // proves nothing.
    let mac = email_mac(&mac_key(&api), user.email.as_str());
    // The account's day of mails, in the store; a mail that isn't sent gives its try back.
    spend_daily(
        &runtime.repo,
        user.id,
        DailyCount::ProofMail,
        now,
        ACCOUNT_PROOF_MAILS_PER_DAY,
    )
    .await?;
    if let Err(error) = steps(&api, &runtime)
        .reports_email_request(&user, &mac)
        .await
    {
        refund_daily(&runtime.repo, user.id, DailyCount::ProofMail, now).await;
        return Err(proof_problem(error));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /kem/v1/reports/email-proof/finish`: the right code proves the account's email, as it is
/// now. A wrong code counts against the account like a wrong step-up proof.
async fn handle_proof_finish<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<ReportsRuntime<R>>>,
    authed: Authed,
    body: Body,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    let now = api.now();
    guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
    let request: EmailProofFinishRequest = serde_json::from_slice(&body.0)
        .map_err(|_| Problem::bad_request("the body must be {\"code\": \"...\"}"))?;
    let user = account(&api, &authed).await?;
    // Reserved before the code is looked at; only a right code gives the attempt back.
    super::attempts::reserve_step_up(&api, user.id, now).await?;
    // The hash of the address as it is now: the code must have been mailed to this one.
    let mac = email_mac(&mac_key(&api), user.email.as_str());
    steps(&api, &runtime)
        .reports_email_validate(user.id, request.code.trim(), &mac)
        .await
        .map_err(proof_problem)?;
    super::attempts::forget_step_up(&api, user.id).await;
    let at = OffsetDateTime::from_unix_timestamp(now).unwrap_or(OffsetDateTime::UNIX_EPOCH);
    runtime
        .repo
        .put_email_proof(user.id, &mac, at)
        .await
        .map_err(AppError::from)?;
    Ok(StatusCode::NO_CONTENT)
}

/// Whether an `If-None-Match` header names `etag` (or anything, with `*`).
fn names_etag(header: &str, etag: &str) -> bool {
    header
        .split(',')
        .map(str::trim)
        .any(|tag| tag == "*" || tag.strip_prefix("W/").unwrap_or(tag) == etag)
}

/// The response of a list: the body, or a 304 when the caller has it.
fn list_response(body: &ListBody, cached: Option<&HeaderValue>) -> Response {
    let had_it = cached
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| names_etag(v, &body.etag));
    let mut response = if had_it {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            body.bytes.to_vec(),
        )
            .into_response()
    };
    let headers = response.headers_mut();
    if let Ok(etag) = HeaderValue::from_str(&body.etag) {
        headers.insert(header::ETAG, etag);
    }
    // Either way the body is core's processed file; the header only says where it came from.
    headers.insert(
        HeaderName::from_static("x-kemlock-list-source"),
        HeaderValue::from_static(if body.fetched { "upstream" } else { "bundled" }),
    );
    response
}

/// `GET /kem/v1/reports/data/{list}`.
async fn handle_data<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(runtime): Extension<Arc<ReportsRuntime<R>>>,
    authed: Authed,
    Path(list): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    limit_read(&api, &authed, "reports-data")?;
    let list = ReportList::from_path(&list).ok_or_else(Problem::not_found)?;
    let settings = runtime.config.current().await?;
    let body = runtime.lists.list(list, settings.lists_fetch).await;
    Ok(list_response(&body, headers.get(header::IF_NONE_MATCH)))
}

/// Every answer of the report routes is `Cache-Control: no-store`.
async fn no_store(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The report routes. Merge the result into the main router, with the runtime:
///
/// ```ignore
/// router(api.clone(), store.clone()).merge(reports_router(api, runtime))
/// ```
pub fn reports_router<S, P, K, R>(api: Api<S, P, K>, runtime: ReportsRuntime<R>) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: EmailProofRepo + ReportQuotas + ChallengeRepo + Clone + 'static,
{
    Router::new()
        .route("/kem/v1/reports/config", get(handle_config::<S, P, K, R>))
        .route(
            "/kem/v1/reports/breached-account",
            post(handle_breached_account::<S, P, K, R>),
        )
        .route(
            "/kem/v1/reports/email-proof/start",
            post(handle_proof_start::<S, P, K, R>),
        )
        .route(
            "/kem/v1/reports/email-proof/finish",
            post(handle_proof_finish::<S, P, K, R>),
        )
        .route(
            "/kem/v1/reports/data/{list}",
            get(handle_data::<S, P, K, R>),
        )
        .layer(Extension(Arc::new(runtime)))
        .layer(middleware::from_fn_with_state(
            api.clone(),
            nonce_header::<S, P, K>,
        ))
        .layer(middleware::from_fn(no_store))
        .with_state(api)
}

// ---- OpenAPI ----

#[utoipa::path(
    get, path = "/kem/v1/reports/config", tag = "reports",
    security(("dpop" = [])),
    responses(
        (status = 200, description = "What the reports can use of this server", body = ReportsConfigResponse),
    )
)]
#[allow(dead_code)]
fn doc_reports_config() {}

#[utoipa::path(
    post, path = "/kem/v1/reports/breached-account", tag = "reports",
    security(("dpop" = [])),
    request_body = BreachedAccountRequest,
    responses(
        (status = 200, description = "The breaches of the address, from Have I Been Pwned; none when it is in none", body = BreachedAccountResponse),
        (status = 400, description = "The body isn't `{\"email\": ...}`, or the email isn't an email address", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "`email-not-allowed`: an address other than the account's own, while the admin allows only the account's", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`email-proof-required`: the account's own address isn't proven, and this server can send mail: prove it at `/kem/v1/reports/email-proof/start`", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 429, description = "The account's 20 lookups a day or the server's 10 a minute, or Have I Been Pwned's own limit: wait `retryAfter` seconds", body = ProblemDoc, content_type = "application/problem+json",
            headers(("Retry-After" = String, description = "The seconds to wait"))),
        (status = 502, description = "`breach-lookup-unavailable`: Have I Been Pwned couldn't be asked or gave an unusable answer", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 503, description = "`breach-lookup-off`: the lookup is off on this server, or has no key", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reports_breached_account() {}

#[utoipa::path(
    post, path = "/kem/v1/reports/email-proof/start", tag = "reports",
    security(("dpop" = [])),
    responses(
        (status = 204, description = "A code is mailed to the account's email"),
        (status = 409, description = "`no-mail`: this server can't send mail", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reports_email_proof_start() {}

#[utoipa::path(
    post, path = "/kem/v1/reports/email-proof/finish", tag = "reports",
    security(("dpop" = [])),
    request_body = EmailProofFinishRequest,
    responses(
        (status = 204, description = "The account's email is proven, until the email changes"),
        (status = 400, description = "The code is wrong or has run out", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`no-mail`: this server can't send mail", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reports_email_proof_finish() {}

#[utoipa::path(
    get, path = "/kem/v1/reports/data/{list}", tag = "reports",
    security(("dpop" = [])),
    params(("list" = String, Path, description = "`breaches`, `two-factor` or `passkeys`")),
    responses(
        (status = 200, description = "The list in core's processed shape (`{generated, source, licence, rows | sites}`), as JSON, with an `ETag`. `X-Kemlock-List-Source` is informational: `upstream` when the server fetched and converted it, `bundled` when it is the copy in the server's release", body = String, content_type = "application/json",
            headers(
                ("ETag" = String, description = "The list's validator: send it back as `If-None-Match`"),
                ("X-Kemlock-List-Source" = String, description = "`upstream` or `bundled`: where the list came from"),
            )),
        (status = 304, description = "`If-None-Match` names the list as it is",
            headers(
                ("ETag" = String, description = "The list's validator, as sent"),
                ("X-Kemlock-List-Source" = String, description = "`upstream` or `bundled`: where the list came from"),
            )),
        (status = 404, description = "No such list", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_reports_data() {}

#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_reports_config,
        doc_reports_breached_account,
        doc_reports_email_proof_start,
        doc_reports_email_proof_finish,
        doc_reports_data
    ),
    components(schemas(
        BreachedAccountRequest,
        EmailProofFinishRequest,
        ReportsConfigResponse,
        BreachedAccountConfig,
        ListsConfig,
        BreachedAccountResponse,
        BreachDto
    ))
)]
pub struct ReportsApiDoc;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_if_none_match_names_the_list_by_its_etag() {
        let etag = "\"abc\"";
        assert!(names_etag("\"abc\"", etag));
        assert!(names_etag("W/\"abc\"", etag));
        assert!(names_etag("\"x\", \"abc\"", etag));
        assert!(names_etag("*", etag));
        assert!(!names_etag("\"abd\"", etag));
        assert!(!names_etag("", etag));
    }

    #[test]
    fn the_request_types_keep_the_address_out_of_debug_output() {
        let request = BreachedAccountRequest {
            email: "ada@example.org".to_owned(),
        };
        assert!(!format!("{request:?}").contains("ada@example.org"));
        let finish = EmailProofFinishRequest {
            code: "123456".to_owned(),
        };
        assert!(!format!("{finish:?}").contains("123456"));
    }
}
