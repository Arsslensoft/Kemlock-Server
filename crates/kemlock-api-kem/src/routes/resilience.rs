//! Post-breach resilience account routes (`docs/resilience-spec.md`):
//!
//! ```text
//! POST   /kem/v1/account/upgrade-mode/start   OPAQUE registration start for Compatible -> KemlockOnly
//! POST   /kem/v1/account/upgrade-mode         atomic root-key rotation + 2SKD + KemlockOnly upgrade
//! DELETE /kem/v1/account/password             removes master password (requires 2+ PRF passkeys + kit)
//! POST   /kem/v1/account/opaque-epoch/start   OPAQUE registration start under active OPRF epoch
//! PUT    /kem/v1/account/opaque-epoch/finish  commits re-keyed opaque_record & wrappedRootKey
//! ```

use super::devices::token_response;
use super::guard;
use super::profile::{account_of, other_devices, proof_needed, record};
use super::reauth::reauthenticate;
use super::two_step::{nonce_header, require_proof_via_api};
use crate::dto::{FreshProof, KdfDto, TokenResponse, decode};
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
use kemlock_app::profile::{RekeyOpaqueEpoch, RemovePassword, UpgradeMode, UpgradeModeInput};
use kemlock_app::recovery_kit::RecoveryKitRepo;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use utoipa::{OpenApi, ToSchema};

struct Repos<R>(R);

const fn default_upgrade_auth_protocol() -> u8 {
    1
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpgradeModeStartRequest {
    /// OPAQUE `RegistrationRequest`, base64url.
    pub(crate) request: String,
    #[serde(default = "default_upgrade_auth_protocol")]
    pub(crate) auth_protocol_version: u8,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpgradeModeStartResponse {
    pub(crate) response: String,
    pub(crate) ticket: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct UpgradeModeRequest {
    pub(crate) login_state: String,
    pub(crate) finalization: String,
    pub(crate) upload: String,
    pub(crate) kdf: KdfDto,
    pub(crate) wrapped_root_key: String,
    pub(crate) public_bundle: String,
    pub(crate) bundle_signature: String,
    pub(crate) sealed_private_keys: String,
    pub(crate) key_version: u32,
    pub(crate) secret_key_version: u8,
    #[serde(default = "default_upgrade_auth_protocol")]
    pub(crate) auth_protocol_version: u8,
    pub(crate) ticket: String,
    pub(crate) proof: Option<FreshProof>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct UpgradeModeResponse {
    pub(crate) key_version: u32,
    pub(crate) tokens: Option<TokenResponse>,
}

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
    pub(crate) upload: String,
    pub(crate) wrapped_root_key: String,
    pub(crate) ticket: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OpaqueEpochFinishResponse {
    pub(crate) epoch: u32,
}

async fn handle_upgrade_start<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
    body: Body,
) -> Result<Json<UpgradeModeStartResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
    let req: UpgradeModeStartRequest = body.json()?;
    let upgrade = UpgradeMode {
        users: api.store.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        config: api.auth_config(),
    };
    let started = upgrade
        .start_with_protocol(
            authed.actor.user,
            &decode("request", &req.request)?,
            &authed.jkt,
            req.auth_protocol_version,
        )
        .await?;
    Ok(Json(UpgradeModeStartResponse {
        response: b64url::encode(&started.response),
        ticket: b64url::encode(&started.ticket),
    }))
}

async fn handle_upgrade_finish<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
    body: Body,
) -> Result<Json<UpgradeModeResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    let req: UpgradeModeRequest = body.json()?;
    let input = UpgradeModeInput {
        upload: decode("upload", &req.upload)?,
        kdf: req.kdf.to_params()?,
        wrapped_root_key: decode("wrappedRootKey", &req.wrapped_root_key)?,
        public_bundle: decode("publicBundle", &req.public_bundle)?,
        bundle_signature: decode("bundleSignature", &req.bundle_signature)?,
        sealed_private_keys: decode("sealedPrivateKeys", &req.sealed_private_keys)?,
        key_version: req.key_version,
        secret_key_version: req.secret_key_version,
        auth_protocol_version: req.auth_protocol_version,
        ticket: decode("ticket", &req.ticket)?,
    };
    let user = authed.actor.user;
    let proof = proof_needed(&api, user, req.proof.as_ref()).await?;
    let account = account_of(&api, &authed).await?;
    reauthenticate(&api, &authed, &account, &req.login_state, &req.finalization).await?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let upgrade = UpgradeMode {
        users: api.store.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        config: api.auth_config(),
    };
    let updated = upgrade.finish(user, input, &authed.jkt).await?;
    let tokens = other_devices(&api)
        .renew(&authed.actor, &updated, &authed.jkt)
        .await
        .map(|t| token_response(&t, api.now()));
    record(
        &api,
        user,
        Some(authed.actor.device),
        "account.mode_upgraded",
        Some("kemlock-only".to_owned()),
    )
    .await;
    Ok(Json(UpgradeModeResponse {
        key_version: updated.key_version,
        tokens,
    }))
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
    reauthenticate(&api, &authed, &account, &req.login_state, &req.finalization).await?;
    if let Some(proof) = proof {
        require_proof_via_api(&api, &authed, user, proof, true).await?;
    }
    let remove = RemovePassword {
        users: api.store.clone(),
        passkeys: repos.0.clone(),
        kits: repos.0.clone(),
        env: api.crypto.clone(),
    };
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

async fn handle_opaque_epoch_start<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
    body: Body,
) -> Result<Json<OpaqueEpochStartResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
    let req: OpaqueEpochStartRequest = body.json()?;
    let rekey = RekeyOpaqueEpoch {
        users: api.store.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        config: api.auth_config(),
    };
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

async fn handle_opaque_epoch_finish<S, P, K>(
    State(api): State<Api<S, P, K>>,
    authed: Authed,
    body: Body,
) -> Result<Json<OpaqueEpochFinishResponse>, Problem>
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
    let req: OpaqueEpochFinishRequest = body.json()?;
    let rekey = RekeyOpaqueEpoch {
        users: api.store.clone(),
        auth: api.crypto.clone(),
        seal: api.crypto.clone(),
        env: api.crypto.clone(),
        config: api.auth_config(),
    };
    let epoch = rekey
        .finish(
            authed.actor.user,
            decode("upload", &req.upload)?,
            decode("wrappedRootKey", &req.wrapped_root_key)?,
            &decode("ticket", &req.ticket)?,
            &authed.jkt,
        )
        .await?;
    record(
        &api,
        authed.actor.user,
        Some(authed.actor.device),
        "account.opaque_epoch_rekeyed",
        Some(epoch.to_string()),
    )
    .await;
    Ok(Json(OpaqueEpochFinishResponse { epoch }))
}

/// Router for post-breach resilience routes (`upgrade-mode`, `DELETE /account/password`, `opaque-epoch`).
pub fn resilience_router<S, P, K, R>(api: Api<S, P, K>, repos: R) -> Router
where
    S: Store + KeyCopyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: PasskeyRepo + RecoveryKitRepo + Clone + 'static,
{
    Router::new()
        .route(
            "/kem/v1/account/upgrade-mode/start",
            post(handle_upgrade_start::<S, P, K>),
        )
        .route(
            "/kem/v1/account/upgrade-mode",
            post(handle_upgrade_finish::<S, P, K>),
        )
        .route(
            "/kem/v1/account/password",
            delete(handle_remove_password::<S, P, K, R>),
        )
        .route(
            "/kem/v1/account/opaque-epoch/start",
            post(handle_opaque_epoch_start::<S, P, K>),
        )
        .route(
            "/kem/v1/account/opaque-epoch/finish",
            put(handle_opaque_epoch_finish::<S, P, K>),
        )
        .layer(Extension(Arc::new(Repos(repos))))
        .layer(middleware::from_fn_with_state(
            api.clone(),
            nonce_header::<S, P, K>,
        ))
        .with_state(api)
}

#[utoipa::path(
    post, path = "/kem/v1/account/upgrade-mode/start", tag = "account",
    security(("dpop" = [])),
    request_body = UpgradeModeStartRequest,
    responses(
        (status = 200, description = "OPAQUE registration response and sealed ticket for upgrading Compatible -> KemlockOnly", body = UpgradeModeStartResponse),
        (status = 409, description = "`already-kemlock-only`: the account is already Kemlock-only", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_upgrade_start() {}

#[utoipa::path(
    post, path = "/kem/v1/account/upgrade-mode", tag = "account",
    security(("dpop" = [])),
    request_body = UpgradeModeRequest,
    responses(
        (status = 200, description = "Account upgraded to KemlockOnly with rotated root key and 2SKD enrolled", body = UpgradeModeResponse),
        (status = 400, description = "Malformed bundle, KDF, wrap, ticket, or missing 2FA proof", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`already-kemlock-only` or `account-changed`", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_upgrade_finish() {}

#[utoipa::path(
    delete, path = "/kem/v1/account/password", tag = "account",
    security(("dpop" = [])),
    request_body = RemovePasswordRequest,
    responses(
        (status = 200, description = "Master password removed; account unlocks via Passkey PRF or Recovery Kit", body = RemovePasswordResponse),
        (status = 403, description = "`compatible-account` or `no-password`", body = ProblemDoc, content_type = "application/problem+json"),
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
        (status = 200, description = "Account OPAQUE record and wrappedRootKey re-keyed to the active OPRF epoch", body = OpaqueEpochFinishResponse),
    )
)]
#[allow(dead_code)]
fn doc_opaque_epoch_finish() {}

#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_upgrade_start,
        doc_upgrade_finish,
        doc_remove_password,
        doc_opaque_epoch_start,
        doc_opaque_epoch_finish
    ),
    components(schemas(
        UpgradeModeStartRequest,
        UpgradeModeStartResponse,
        UpgradeModeRequest,
        UpgradeModeResponse,
        RemovePasswordRequest,
        RemovePasswordResponse,
        OpaqueEpochStartRequest,
        OpaqueEpochStartResponse,
        OpaqueEpochFinishRequest,
        OpaqueEpochFinishResponse
    ))
)]
pub struct ResilienceApiDoc;
