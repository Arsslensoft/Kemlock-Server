//! Post-breach resilience account routes (`docs/resilience-spec.md`):
//!
//! ```text
//! DELETE /kem/v1/account/password             removes master password (requires 2+ PRF passkeys + kit)
//! POST   /kem/v1/account/opaque-epoch/start   OPAQUE registration start under active OPRF epoch
//! PUT    /kem/v1/account/opaque-epoch/finish  commits re-keyed opaque_record & wrappedRootKey
//! ```

use super::devices::token_response;
use super::guard;
use super::profile::{account_of, other_devices, proof_needed, record};
use super::reauth::reauthenticate;
use super::two_step::{nonce_header, require_proof_via_api};
use crate::dto::{FreshProof, TokenResponse, decode};
use crate::extract::{Authed, Body};
use crate::openapi::ProblemDoc;
use crate::problem::Problem;
use crate::ratelimit::ip_key;
use crate::state::{Api, Crypto, Store};
use axum::extract::State;
use axum::routing::{delete, post, put};
use axum::{Extension, Json, Router, middleware};
use kemlock_app::b64url;
use kemlock_app::devices::KeyCopyRepo;
use kemlock_app::passkeys::PasskeyRepo;
use kemlock_app::ports::TokenSigner;
use kemlock_app::profile::{ProfileRepo, RekeyOpaqueEpoch, RemovePassword};
use kemlock_app::recovery_kit::RecoveryKitRepo;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{OpenApi, ToSchema};

struct Repos<R>(R);

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct RemovePasswordRequest {
    pub(crate) login_state: String,
    pub(crate) finalization: String,
    pub(crate) proof: Option<FreshProof>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RemovePasswordResponse {
    pub(crate) tokens: Option<TokenResponse>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OpaqueEpochStartRequest {
    pub(crate) request: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpaqueEpochStartResponse {
    pub(crate) epoch: u32,
    pub(crate) response: String,
    pub(crate) ticket: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct OpaqueEpochFinishRequest {
    /// The last two messages of a fresh OPAQUE login (`POST /kem/v1/auth/opaque/start` first), as
    /// changing the password asks them.
    pub(crate) login_state: String,
    pub(crate) finalization: String,
    /// The fresh proof of the second step, when one is on.
    pub(crate) proof: Option<FreshProof>,
    pub(crate) upload: String,
    pub(crate) wrapped_root_key: String,
    pub(crate) ticket: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpaqueEpochFinishResponse {
    pub(crate) epoch: u32,
    /// New tokens for this device: the write ended every session of the account, this one included.
    pub(crate) tokens: Option<TokenResponse>,
}

async fn handle_remove_password<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<RemovePasswordResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: PasskeyRepo + RecoveryKitRepo + Clone + 'static,
{
    let req: RemovePasswordRequest = body.json()?;
    let user = authed.actor.user;
    let proof = proof_needed(&api, user, req.proof.as_ref()).await?;
    let account = account_of(&api, &authed).await?;
    let remove = RemovePassword {
        users: api.store.clone(),
        passkeys: repos.0.clone(),
        kits: repos.0.clone(),
        env: api.crypto.clone(),
    };
    // Refused before the login and the code are spent.
    remove.check(user).await?;
    reauthenticate(&api, &authed, &account, &req.login_state, &req.finalization).await?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let updated = remove.execute(user).await?;
    let tokens = other_devices(&api)
        .renew(&authed.actor, &updated, &authed.jkt)
        .await
        .map(|t| token_response(&t, api.now()));
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.password_removed",
        None,
    )
    .await;
    Ok(Json(RemovePasswordResponse { tokens }))
}

/// What re-keys the OPAQUE record: the account's store, the profile store of its pending changes,
/// and the server's crypto.
fn rekey_of<S, P, K, R>(api: &Api<S, P, K>, repos: &Repos<R>) -> RekeyOpaqueEpoch<S, R, P, P, P>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    RekeyOpaqueEpoch {
        users: api.store.clone(),
        repo: repos.0.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        config: api.auth_config(),
    }
}

async fn handle_opaque_epoch_start<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<OpaqueEpochStartResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
    let req: OpaqueEpochStartRequest = body.json()?;
    let rekey = rekey_of(&api, &repos);
    let (epoch, started) = rekey
        .start(
            authed.actor.user,
            &decode("request", &req.request)?,
            &authed.jkt,
        )
        .await?;
    Ok(Json(OpaqueEpochStartResponse {
        epoch,
        response: b64url::encode(&started.response),
        ticket: b64url::encode(&started.ticket),
    }))
}

async fn handle_opaque_epoch_finish<S, P, K, R>(
    State(api): State<Api<S, P, K>>,
    Extension(repos): Extension<Arc<Repos<R>>>,
    authed: Authed,
    body: Body,
) -> Result<Json<OpaqueEpochFinishResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: ProfileRepo + Clone + 'static,
{
    let req: OpaqueEpochFinishRequest = body.json()?;
    let upload = decode("upload", &req.upload)?;
    let wrapped_root_key = decode("wrappedRootKey", &req.wrapped_root_key)?;
    let ticket = decode("ticket", &req.ticket)?;
    let user = authed.actor.user;
    let rekey = rekey_of(&api, &repos);
    // What can be known to be wrong is said before the password is spent.
    rekey.check(user, &ticket, &authed.jkt).await?;
    let proof = proof_needed(&api, user, req.proof.as_ref()).await?;
    let account = account_of(&api, &authed).await?;
    // Replacing the sign-in record is a change of the password's records like changing the
    // password: a stolen session alone must not do it, so the password is proved again, and the
    // second step too when one is on.
    reauthenticate(&api, &authed, &account, &req.login_state, &req.finalization).await?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let rekeyed = rekey
        .finish(user, upload, wrapped_root_key, &ticket, &authed.jkt)
        .await?;
    // The write ended every session of the account, this device's too: it gets new tokens, or signs
    // in again with the password.
    let tokens = other_devices(&api)
        .renew(&authed.actor, &rekeyed.account, &authed.jkt)
        .await
        .map(|t| token_response(&t, api.now()));
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.opaque_epoch_rekeyed",
        Some(rekeyed.epoch.to_string()),
    )
    .await;
    Ok(Json(OpaqueEpochFinishResponse {
        epoch: rekeyed.epoch,
        tokens,
    }))
}

/// Router for post-breach resilience routes (`DELETE /account/password`, `opaque-epoch`).
pub fn resilience_router<S, P, K, R>(api: Api<S, P, K>, repos: R) -> Router
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: PasskeyRepo + RecoveryKitRepo + ProfileRepo + Clone + 'static,
{
    Router::new()
        .route(
            "/kem/v1/account/password",
            delete(handle_remove_password::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/opaque-epoch/start",
            post(handle_opaque_epoch_start::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/opaque-epoch/finish",
            put(handle_opaque_epoch_finish::<S, P, K, R>),
        )
        .layer(Extension(Arc::new(Repos(repos))))
        .layer(middleware::from_fn_with_state(
            api.clone(),
            nonce_header::<S, P, K>,
        ))
        .with_state(api)
}

#[utoipa::path(
    delete, path = "/kem/v1/account/password", tag = "account",
    security(("dpop" = [])),
    request_body = RemovePasswordRequest,
    responses(
        (status = 200, description = "Master password removed; account unlocks via Passkey PRF or Recovery Kit", body = RemovePasswordResponse),
        (status = 403, description = "`no-password`", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`passwordless-not-ready`: requires at least 2 PRF passkeys and a current Recovery Kit", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_remove_password() {}

#[utoipa::path(
    post, path = "/kem/v1/account/opaque-epoch/start", tag = "account",
    security(("dpop" = [])),
    request_body = OpaqueEpochStartRequest,
    responses(
        (status = 200, description = "OPAQUE registration response under the active server OPRF epoch", body = OpaqueEpochStartResponse),
    )
)]
#[allow(dead_code)]
fn doc_opaque_epoch_start() {}

#[utoipa::path(
    put, path = "/kem/v1/account/opaque-epoch/finish", tag = "account",
    security(("dpop" = [])),
    request_body = OpaqueEpochFinishRequest,
    responses(
        (status = 200, description = "Account OPAQUE record and wrappedRootKey re-keyed to the active OPRF epoch; every session of the account ended and this device gets new tokens", body = OpaqueEpochFinishResponse),
        (status = 400, description = "Invalid ticket, upload or proof, or `sign-in-again` when the ticket's epoch or protocol no longer matches", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`opaque-epoch-current`: the record is under the active epoch already; or `account-changed`", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_opaque_epoch_finish() {}

#[derive(Debug, OpenApi)]
#[openapi(
    paths(doc_remove_password, doc_opaque_epoch_start, doc_opaque_epoch_finish),
    components(schemas(
        RemovePasswordRequest,
        RemovePasswordResponse,
        OpaqueEpochStartRequest,
        OpaqueEpochStartResponse,
        OpaqueEpochFinishRequest,
        OpaqueEpochFinishResponse
    ))
)]
pub struct ResilienceApiDoc;
