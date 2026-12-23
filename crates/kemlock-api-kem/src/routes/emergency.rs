//! Emergency access: invite a contact, accept, confirm with a sealed key, ask, wait, release.
//!
//! The grantor's app seals the root key to the contact's `kx1` key (docs/crypto.md, context
//! `"emergency-access"`) and sends the box at confirmation; the server hands it to the contact
//! only once the grant is approved, by the grantor or by the timer after the wait. From then the
//! contact also reads the sealed items of the grantor's own vault here, and its files at
//! `GET /kem/v1/emergency/grants/{id}/files/{fileId}` (the file routes, which have the blob
//! store).

use super::guard;
use super::two_step::{ProofRequest, require_proof_via_api};
use crate::dto::decode;
use crate::extract::{Authed, Body};
use crate::openapi::ProblemDoc;
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key;
use crate::state::{Api, Crypto, Store};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use kemlock_app::b64url;
use kemlock_app::emergency::{
    ContactKeys, EmergencyAccess, EmergencyOverview, EmergencyRepo, GrantView, KeyRelease,
};
use kemlock_app::notices::Notices;
use kemlock_app::ports::TokenSigner;
use kemlock_domain::unlock::{EmergencyGrant, EmergencyKind, EmergencyState, GrantId};
use kemlock_domain::{Email, Item, VersionVector};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

fn iso(time: OffsetDateTime) -> String {
    time.format(&Rfc3339).unwrap_or_default()
}

pub(crate) fn grant_id(raw: &str) -> Result<GrantId, Problem> {
    raw.parse()
        .map_err(|_| Problem::bad_request("the grant id isn't a UUID"))
}

// ---------------------------------------------------------------------------------------------
// Bodies.

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EmergencyInviteRequest {
    /// The contact's email.
    pub(crate) email: String,
    /// `"view"` or `"takeover"`.
    #[schema(value_type = String)]
    pub(crate) kind: EmergencyKind,
    /// Days to wait after the contact asks, 1 to 90.
    pub(crate) wait_days: u32,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct EmergencyConfirmRequest {
    /// The root key sealed to the contact's `kx1` key, base64url.
    pub(crate) sealed_key: String,
    /// The key version of the root key in the box. A box for a version that is no longer the
    /// account's is refused with `409 key-version-stale`; absent (an old client) is accepted.
    pub(crate) key_version: Option<u32>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmergencyGrantDto {
    pub(crate) id: Uuid,
    pub(crate) grantor_id: Uuid,
    pub(crate) grantee_email: String,
    pub(crate) grantee_id: Option<Uuid>,
    /// `"view"` or `"takeover"`.
    #[schema(value_type = String)]
    pub(crate) kind: EmergencyKind,
    pub(crate) wait_days: u32,
    /// `"invited"`, `"accepted"`, `"confirmed"`, `"recovery-initiated"`, `"approved"` or
    /// `"rejected"`.
    #[schema(value_type = String)]
    pub(crate) state: EmergencyState,
    pub(crate) recovery_initiated_at: Option<String>,
    /// While a request runs: when the timer can open access. That is the end of the wait, or
    /// later when the first warning reached the owner late.
    pub(crate) due_at: Option<String>,
    /// While a request runs: whether a warning about it has reached the owner. Access doesn't
    /// open before one has.
    pub(crate) owner_told: Option<bool>,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

impl EmergencyGrantDto {
    fn from_grant(g: &EmergencyGrant, warned_at: Option<OffsetDateTime>) -> Self {
        EmergencyGrantDto {
            id: g.id.0,
            grantor_id: g.grantor.0,
            grantee_email: g.grantee_email.as_str().to_owned(),
            grantee_id: g.grantee.map(|u| u.0),
            kind: g.kind,
            wait_days: g.wait_days,
            state: g.state,
            recovery_initiated_at: g.recovery_initiated_at.map(iso),
            due_at: g.opens_at(warned_at).map(iso),
            owner_told: (g.state == EmergencyState::RecoveryInitiated)
                .then_some(warned_at.is_some()),
            created_at: iso(g.created_at),
            updated_at: iso(g.updated_at),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContactKeysDto {
    /// The contact's signed public-key bundle, base64url. Compare its fingerprint, then seal to
    /// its `kx1` key.
    pub(crate) public_bundle: String,
    pub(crate) bundle_signature: String,
    pub(crate) key_version: u32,
}

impl ContactKeysDto {
    fn from_keys(keys: &ContactKeys) -> Self {
        ContactKeysDto {
            public_bundle: b64url::encode(&keys.public_bundle),
            bundle_signature: b64url::encode(&keys.bundle_signature),
            key_version: keys.key_version,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct GrantViewDto {
    pub(crate) grant: EmergencyGrantDto,
    /// On the contact's side: who named them.
    pub(crate) grantor_email: Option<String>,
    /// On the grantor's side, while the contact waits for confirmation.
    pub(crate) contact_keys: Option<ContactKeysDto>,
}

impl GrantViewDto {
    fn from_view(v: &GrantView) -> Self {
        GrantViewDto {
            grant: EmergencyGrantDto::from_grant(&v.grant, v.warned_at),
            grantor_email: v.grantor_email.as_ref().map(|e| e.as_str().to_owned()),
            contact_keys: v.contact_keys.as_ref().map(ContactKeysDto::from_keys),
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OverviewResponse {
    /// Grants where the signed-in account is the grantor.
    pub(crate) trusted_contacts: Vec<GrantViewDto>,
    /// Grants that name the signed-in account as the contact.
    pub(crate) grantors: Vec<GrantViewDto>,
    /// Whether this server can send email. When it can't, only the account's signed-in devices
    /// learn that a contact asked for access, so say so where a contact is set up.
    pub(crate) mail_configured: bool,
}

impl OverviewResponse {
    fn from_overview(o: &EmergencyOverview, mail_configured: bool) -> Self {
        OverviewResponse {
            trusted_contacts: o
                .trusted_contacts
                .iter()
                .map(GrantViewDto::from_view)
                .collect(),
            grantors: o.grantors.iter().map(GrantViewDto::from_view).collect(),
            mail_configured,
        }
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KeyReleaseResponse {
    pub(crate) grant_id: Uuid,
    pub(crate) grantor_id: Uuid,
    /// `"view"` or `"takeover"`.
    #[schema(value_type = String)]
    pub(crate) kind: EmergencyKind,
    /// The root key sealed to the contact's `kx1` key, base64url.
    pub(crate) sealed_key: String,
}

impl KeyReleaseResponse {
    fn from_release(r: &KeyRelease) -> Self {
        KeyReleaseResponse {
            grant_id: r.grant.0,
            grantor_id: r.grantor.0,
            kind: r.kind,
            sealed_key: b64url::encode(&r.sealed_key),
        }
    }
}

/// A live item of the grantor's own vault, sealed.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmergencyItemDto {
    pub(crate) id: Uuid,
    pub(crate) kind: String,
    pub(crate) revision: u64,
    pub(crate) key_version: u32,
    /// `nonce ‖ ciphertext ‖ tag`, base64url.
    pub(crate) ciphertext: String,
    /// The wrapped item key, base64url.
    pub(crate) item_key: String,
    pub(crate) updated_at: String,
}

impl EmergencyItemDto {
    fn from_item(item: &Item) -> Option<Self> {
        Some(EmergencyItemDto {
            id: item.id.0,
            kind: item.kind.as_str().to_owned(),
            revision: item.revision.0,
            key_version: item.key_version,
            ciphertext: b64url::encode(item.ciphertext.as_deref()?),
            item_key: b64url::encode(item.item_key.as_deref()?),
            updated_at: iso(item.updated_at),
        })
    }
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EmergencyItemsResponse {
    pub(crate) items: Vec<EmergencyItemDto>,
    /// The `cursor` of the next page; null after the last one.
    pub(crate) next: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmergencyItemsQuery {
    cursor: Option<String>,
    limit: Option<u32>,
}

/// The longest cursor this server makes is far shorter.
const MAX_CURSOR_CHARS: usize = 8 * 1024;

fn items_cursor(raw: &str) -> Result<VersionVector, Problem> {
    let bad = || Problem::bad_request("the cursor isn't one this server gave");
    if raw.len() > MAX_CURSOR_CHARS {
        return Err(bad());
    }
    let bytes = b64url::decode(raw).ok_or_else(bad)?;
    VersionVector::from_cursor_bytes(&bytes).map_err(|_| bad())
}

// ---------------------------------------------------------------------------------------------
// Handlers.

impl<S: Store + EmergencyRepo, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    pub(crate) fn emergency_access(&self) -> EmergencyAccess<S, S, Notices, P, S> {
        EmergencyAccess {
            users: self.store.clone(),
            grants: self.store.clone(),
            notices: self.hub.notices(),
            env: self.crypto.clone(),
            events: self.store.clone(),
        }
    }

    /// `GET /kem/v1/emergency`: the account's contacts and the accounts that named it.
    pub(crate) async fn handle_emergency_overview(
        State(api): State<Self>,
        authed: Authed,
    ) -> Result<Json<OverviewResponse>, Problem> {
        let overview = api.emergency_access().list(&authed.actor).await?;
        Ok(Json(OverviewResponse::from_overview(
            &overview,
            api.hub.notices().mails(),
        )))
    }

    /// `POST /kem/v1/emergency/grants`: names a contact.
    pub(crate) async fn handle_emergency_invite(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<(StatusCode, Json<EmergencyGrantDto>), Problem> {
        let request: EmergencyInviteRequest = body.json()?;
        // The invitation is mailed to an address the grantor chose, so it is counted per grantor
        // and per address. A try is counted before the mail goes and given back when the
        // invitation is refused (a duplicate, a bad wait), so only mailed ones use the budget.
        let now = api.now();
        let by_grantor = format!("emergency-invite:{}", authed.actor.user);
        let by_address = Email::parse(&request.email)
            .ok()
            .map(|email| format!("emergency-target:{}", email.as_str()));
        api.limits
            .emergency_invite
            .flat(&by_grantor, now)
            .map_err(rate_limited)?;
        if let Some(key) = &by_address
            && let Err(wait) = api.limits.emergency_target.flat(key, now)
        {
            api.limits.emergency_invite.refund(&by_grantor, now);
            return Err(rate_limited(wait));
        }
        let invited = api
            .emergency_access()
            .invite(
                &authed.actor,
                &request.email,
                request.kind,
                request.wait_days,
            )
            .await;
        let grant = match invited {
            Ok(grant) => grant,
            Err(error) => {
                api.limits.emergency_invite.refund(&by_grantor, now);
                if let Some(key) = &by_address {
                    api.limits.emergency_target.refund(key, now);
                }
                return Err(error.into());
            }
        };
        Ok((
            StatusCode::CREATED,
            Json(EmergencyGrantDto::from_grant(&grant, None)),
        ))
    }

    /// `POST /kem/v1/emergency/grants/{id}/accept`: the contact accepts.
    pub(crate) async fn handle_emergency_accept(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
    ) -> Result<Json<EmergencyGrantDto>, Problem> {
        let grant = api
            .emergency_access()
            .accept(&authed.actor, grant_id(&id)?)
            .await?;
        Ok(Json(EmergencyGrantDto::from_grant(&grant, None)))
    }

    /// `POST /kem/v1/emergency/grants/{id}/confirm`: the grantor stores the sealed key.
    pub(crate) async fn handle_emergency_confirm(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
        body: Body,
    ) -> Result<Json<EmergencyGrantDto>, Problem> {
        let id = grant_id(&id)?;
        let request: EmergencyConfirmRequest = body.json()?;
        let grant = api
            .emergency_access()
            .confirm_at(
                &authed.actor,
                id,
                decode("sealedKey", &request.sealed_key)?,
                request.key_version,
            )
            .await?;
        Ok(Json(EmergencyGrantDto::from_grant(&grant, None)))
    }

    /// `POST /kem/v1/emergency/grants/{id}/initiate`: the contact asks; the wait starts.
    pub(crate) async fn handle_emergency_initiate(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
    ) -> Result<Json<EmergencyGrantDto>, Problem> {
        let id = grant_id(&id)?;
        // Each request mails the grantor: three a day per grant, counted when it is made and
        // given back when it is refused (the wrong party, the wrong state).
        let now = api.now();
        let key = format!("emergency-initiate:{id}");
        api.limits
            .emergency_initiate
            .flat(&key, now)
            .map_err(rate_limited)?;
        let asked = api.emergency_access().initiate(&authed.actor, id).await;
        let grant = match asked {
            Ok(grant) => grant,
            Err(error) => {
                api.limits.emergency_initiate.refund(&key, now);
                return Err(error.into());
            }
        };
        let warned_at = api.emergency_access().warned_at(&grant).await?;
        Ok(Json(EmergencyGrantDto::from_grant(&grant, warned_at)))
    }

    /// `POST /kem/v1/emergency/grants/{id}/approve`: the grantor says yes before the wait ends.
    /// It hands the root key over at once, so it takes the fresh proof replacing the Recovery Kit
    /// takes: a session alone can't skip the wait.
    pub(crate) async fn handle_emergency_approve(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
        body: Body,
    ) -> Result<Json<EmergencyGrantDto>, Problem> {
        guard(&api.limits.sign_in, &ip_key(authed.ip), api.now())?;
        let id = grant_id(&id)?;
        let request: ProofRequest = body.json()?;
        // What can be known to be wrong is said before the proof is spent.
        api.emergency_access()
            .check_approve(&authed.actor, id)
            .await?;
        require_proof_via_api(&api, &authed, authed.actor.user, &request.proof, true).await?;
        let grant = api.emergency_access().approve(&authed.actor, id).await?;
        Ok(Json(EmergencyGrantDto::from_grant(&grant, None)))
    }

    /// `POST /kem/v1/emergency/grants/{id}/reject`: the grantor refuses.
    pub(crate) async fn handle_emergency_reject(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
    ) -> Result<Json<EmergencyGrantDto>, Problem> {
        let grant = api
            .emergency_access()
            .reject(&authed.actor, grant_id(&id)?)
            .await?;
        Ok(Json(EmergencyGrantDto::from_grant(&grant, None)))
    }

    /// `GET /kem/v1/emergency/grants/{id}/key`: the sealed key, for the contact, once approved.
    pub(crate) async fn handle_emergency_key(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
    ) -> Result<Json<KeyReleaseResponse>, Problem> {
        let release = api
            .emergency_access()
            .release_key(&authed.actor, grant_id(&id)?)
            .await?;
        Ok(Json(KeyReleaseResponse::from_release(&release)))
    }

    /// `GET /kem/v1/emergency/grants/{id}/items`: the sealed items of the grantor's own vault,
    /// a page at a time, for the contact while the key is released.
    pub(crate) async fn handle_emergency_items(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
        query: Result<Query<EmergencyItemsQuery>, QueryRejection>,
    ) -> Result<Json<EmergencyItemsResponse>, Problem> {
        let Query(query) = query.map_err(|e| Problem::bad_request(e.body_text()))?;
        let id = grant_id(&id)?;
        let cursor = query.cursor.as_deref().map(items_cursor).transpose()?;
        let page = api
            .emergency_access()
            .released_items(&api.store, &authed.actor, id, cursor, query.limit)
            .await?;
        Ok(Json(EmergencyItemsResponse {
            items: page
                .items
                .iter()
                .filter_map(EmergencyItemDto::from_item)
                .collect(),
            next: page
                .next
                .map(|next| b64url::encode(&next.to_cursor_bytes())),
        }))
    }

    /// `DELETE /kem/v1/emergency/grants/{id}`: either party ends the grant.
    pub(crate) async fn handle_emergency_revoke(
        State(api): State<Self>,
        authed: Authed,
        Path(id): Path<String>,
    ) -> Result<StatusCode, Problem> {
        api.emergency_access()
            .revoke(&authed.actor, grant_id(&id)?)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }
}

/// The routes of this module. Merged into the main router by `service::router`.
pub(crate) fn router<S, P, K>() -> Router<Api<S, P, K>>
where
    S: Store + EmergencyRepo,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
{
    type A<S, P, K> = Api<S, P, K>;
    Router::new()
        .route(
            "/kem/v1/emergency",
            get(A::<S, P, K>::handle_emergency_overview),
        )
        .route(
            "/kem/v1/emergency/grants",
            post(A::<S, P, K>::handle_emergency_invite),
        )
        .route(
            "/kem/v1/emergency/grants/{id}",
            delete(A::<S, P, K>::handle_emergency_revoke),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/accept",
            post(A::<S, P, K>::handle_emergency_accept),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/confirm",
            post(A::<S, P, K>::handle_emergency_confirm),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/initiate",
            post(A::<S, P, K>::handle_emergency_initiate),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/approve",
            post(A::<S, P, K>::handle_emergency_approve),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/reject",
            post(A::<S, P, K>::handle_emergency_reject),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/key",
            get(A::<S, P, K>::handle_emergency_key),
        )
        .route(
            "/kem/v1/emergency/grants/{id}/items",
            get(A::<S, P, K>::handle_emergency_items),
        )
}

// ---------------------------------------------------------------------------------------------
// OpenAPI.

#[utoipa::path(
    get, path = "/kem/v1/emergency", tag = "emergency-access",
    security(("dpop" = [])),
    responses((status = 200, description = "Both lists of the account", body = OverviewResponse))
)]
#[allow(dead_code)]
fn doc_overview() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants", tag = "emergency-access",
    security(("dpop" = [])),
    request_body = EmergencyInviteRequest,
    responses(
        (status = 201, description = "The contact is invited", body = EmergencyGrantDto),
        (status = 409, description = "That contact is already named", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_invite() {}

#[utoipa::path(
    delete, path = "/kem/v1/emergency/grants/{id}", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    responses((status = 204, description = "The grant is deleted, sealed key and all"))
)]
#[allow(dead_code)]
fn doc_revoke() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants/{id}/accept", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    responses((status = 200, description = "Accepted by the contact", body = EmergencyGrantDto))
)]
#[allow(dead_code)]
fn doc_accept() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants/{id}/confirm", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    request_body = EmergencyConfirmRequest,
    responses(
        (status = 200, description = "Confirmed; the sealed key is stored", body = EmergencyGrantDto),
        (status = 409, description = "`key-version-stale`: the wrap is for another key version than the account's (`currentKeyVersion`)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_confirm() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants/{id}/initiate", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    responses((status = 200, description = "The wait has started", body = EmergencyGrantDto))
)]
#[allow(dead_code)]
fn doc_initiate() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants/{id}/approve", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    request_body = ProofRequest,
    responses(
        (status = 200, description = "Approved before the wait ended", body = EmergencyGrantDto),
        (status = 400, description = "No fresh proof, or a wrong one", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_approve() {}

#[utoipa::path(
    post, path = "/kem/v1/emergency/grants/{id}/reject", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    responses((status = 200, description = "Refused; the contact may ask again", body = EmergencyGrantDto))
)]
#[allow(dead_code)]
fn doc_reject() {}

#[utoipa::path(
    get, path = "/kem/v1/emergency/grants/{id}/key", tag = "emergency-access",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The grant id")),
    responses(
        (status = 200, description = "The sealed key", body = KeyReleaseResponse),
        (status = 403, description = "The grant isn't approved", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_key() {}

#[utoipa::path(
    get, path = "/kem/v1/emergency/grants/{id}/items", tag = "emergency-access",
    security(("dpop" = [])),
    params(
        ("id" = String, Path, description = "The grant id"),
        ("cursor" = Option<String>, Query, description = "`next` of the page before"),
        ("limit" = Option<u32>, Query, description = "Items in the page: 100, at most 200"),
    ),
    responses(
        (status = 200, description = "Live items of the grantor's own vault", body = EmergencyItemsResponse),
        (status = 403, description = "The grant's key isn't released", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_items() {}

#[utoipa::path(
    get, path = "/kem/v1/emergency/grants/{id}/files/{file}", tag = "emergency-access",
    security(("dpop" = [])),
    params(
        ("id" = String, Path, description = "The grant id"),
        ("file" = String, Path, description = "The file's id"),
    ),
    responses(
        (status = 200, description = "The file's sealed bytes", content_type = "application/octet-stream"),
        (status = 403, description = "The grant's key isn't released", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such file in the grantor's own vault", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_file() {}

/// The documented routes of this module.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(
        doc_overview,
        doc_invite,
        doc_revoke,
        doc_accept,
        doc_confirm,
        doc_initiate,
        doc_approve,
        doc_reject,
        doc_key,
        doc_items,
        doc_file
    ),
    components(schemas(
        EmergencyInviteRequest,
        EmergencyConfirmRequest,
        EmergencyGrantDto,
        ContactKeysDto,
        GrantViewDto,
        OverviewResponse,
        KeyReleaseResponse,
        ProofRequest,
        EmergencyItemDto,
        EmergencyItemsResponse
    ))
)]
struct EmergencyDoc;

pub(crate) fn document() -> utoipa::openapi::OpenApi {
    EmergencyDoc::openapi()
}
