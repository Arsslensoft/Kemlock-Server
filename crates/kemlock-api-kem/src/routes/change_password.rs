//! Change-password requests of a space (docs/security-reports.md, "Space reports").
//!
//! ```text
//! POST   /kem/v1/spaces/{id}/items/{item}/change-password-request   ask the item's editors to change it
//! DELETE /kem/v1/spaces/{id}/items/{item}/change-password-request   take the request back, or mark it done
//! GET    /kem/v1/spaces/{id}/change-password-requests               the requests the caller can see
//! ```
//!
//! A space Owner or Admin, or a member with `manage` on the item's collection, asks. Those and the
//! members with edit on the collection clear. A second ask keeps the first. The server learns
//! nothing but that a request exists: the members with edit on the item's collection get a
//! content-free "sync now" nudge (a push, and a message on an open socket), and clients read
//! `GET .../change-password-requests` when they sync. Times are Unix seconds.
//!
//! The routes need a store of requests beside the space store, so they are a router of their own,
//! merged beside the spaces router. The requests live at a federated space's home only: the two
//! writes and the list answer `409` at a replica (see `kemlock_api_fed::home_gate`). A space holds
//! at most 1000 open requests.

use crate::extract::{Authed, DPOP_NONCE};
use crate::openapi::ProblemDoc;
use crate::problem::Problem;
use crate::routes::{guard, space_report_write_key};
use crate::state::{Api, Crypto, Store};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get};
use axum::{Json, Router};
use kemlock_app::Actor;
use kemlock_app::ports::TokenSigner;
use kemlock_app::spaces::{
    ChangePasswordError, ChangePasswordRepo, ChangePasswordRequest, ChangePasswordRequests,
    SpaceRepo,
};
use kemlock_domain::{ItemId, Owner, SpaceId};
use serde::Serialize;
use serde_json::json;
use utoipa::{OpenApi, ToSchema};
use uuid::Uuid;

// ---- wire types ----

/// A live request.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChangePasswordRequestDto {
    /// The item whose password is to be changed.
    item_id: Uuid,
    /// When the server took the request (Unix seconds).
    requested_at: i64,
    /// The member who asked.
    requested_by: Uuid,
}

impl ChangePasswordRequestDto {
    fn of(request: &ChangePasswordRequest) -> Self {
        ChangePasswordRequestDto {
            item_id: request.item.0,
            requested_at: request.requested_at.unix_timestamp(),
            requested_by: request.requested_by.0,
        }
    }
}

/// The requests the caller can see, oldest first.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ChangePasswordRequestsDto {
    requests: Vec<ChangePasswordRequestDto>,
}

// ---- state ----

/// The router's state: the API's, the space store and the store of requests.
struct Env<S, P, K, R, Q> {
    api: Api<S, P, K>,
    spaces: R,
    requests: Q,
}

impl<S, P, K, R: Clone, Q: Clone> Clone for Env<S, P, K, R, Q> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            spaces: self.spaces.clone(),
            requests: self.requests.clone(),
        }
    }
}

/// An authenticated request: `Authed`, extracted from this router's state.
struct Caller(Authed);

impl Caller {
    fn actor(&self) -> Actor {
        self.0.actor
    }
}

impl<S, P, K, R, Q> FromRequestParts<Env<S, P, K, R, Q>> for Caller
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: Send + Sync + 'static,
    Q: Send + Sync + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut Parts,
        env: &Env<S, P, K, R, Q>,
    ) -> Result<Self, Problem> {
        Authed::from_request_parts(parts, &env.api)
            .await
            .map(Caller)
    }
}

fn space_id(text: &str) -> Result<SpaceId, Problem> {
    text.parse()
        .map_err(|_| Problem::bad_request("the space id isn't a UUID"))
}

fn problem_of(error: ChangePasswordError) -> Problem {
    match error {
        ChangePasswordError::Space(e) => e.into(),
        ChangePasswordError::TooMany { limit } => Problem::new(
            StatusCode::CONFLICT,
            "too-many-change-password-requests",
            "The space has too many open change-password requests",
        )
        .detail("clear some of them before asking for more")
        .with("limit", json!(limit)),
    }
}

fn item_id(text: &str) -> Result<ItemId, Problem> {
    text.parse()
        .map_err(|_| Problem::bad_request("the item id isn't a UUID"))
}

impl<S, P, K, R, Q> Env<S, P, K, R, Q>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    Q: ChangePasswordRepo + Clone + 'static,
{
    fn use_case(&self) -> ChangePasswordRequests<R, S, Q, S, P> {
        ChangePasswordRequests {
            spaces: self.spaces.clone(),
            items: self.api.store.clone(),
            requests: self.requests.clone(),
            events: self.api.store.clone(),
            clock: self.api.crypto.clone(),
        }
    }

    /// One more write of the caller's: a 429 past 120 an hour.
    fn limit_write(&self, caller: &Caller) -> Result<(), Problem> {
        guard(
            &self.api.limits.space_requests,
            &space_report_write_key(caller.actor().user),
            self.api.now(),
        )
    }
}

// ---- handlers ----

/// `POST /kem/v1/spaces/{id}/items/{item}/change-password-request`: `201` with the request when it
/// is new, `200` with the one that stands when the item had one.
async fn request_change<S, P, K, R, Q>(
    State(env): State<Env<S, P, K, R, Q>>,
    caller: Caller,
    Path((id, item)): Path<(String, String)>,
) -> Result<(StatusCode, Json<ChangePasswordRequestDto>), Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    Q: ChangePasswordRepo + Clone + 'static,
{
    let (space, item) = (space_id(&id)?, item_id(&item)?);
    env.limit_write(&caller)?;
    let asked = env
        .use_case()
        .request(&caller.actor(), space, item)
        .await
        .map_err(problem_of)?;
    // Content-free: the same nudge a sync gets, to each editor's own account.
    for editor in &asked.editors {
        env.api.hub.wake(Owner::User(*editor));
    }
    let status = if asked.created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(ChangePasswordRequestDto::of(&asked.request))))
}

/// `DELETE /kem/v1/spaces/{id}/items/{item}/change-password-request`: `204`, whether or not the
/// item had a request.
async fn clear_change<S, P, K, R, Q>(
    State(env): State<Env<S, P, K, R, Q>>,
    caller: Caller,
    Path((id, item)): Path<(String, String)>,
) -> Result<StatusCode, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    Q: ChangePasswordRepo + Clone + 'static,
{
    let (space, item) = (space_id(&id)?, item_id(&item)?);
    env.limit_write(&caller)?;
    env.use_case().clear(&caller.actor(), space, item).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /kem/v1/spaces/{id}/change-password-requests`.
async fn list_changes<S, P, K, R, Q>(
    State(env): State<Env<S, P, K, R, Q>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<Json<ChangePasswordRequestsDto>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    Q: ChangePasswordRepo + Clone + 'static,
{
    let requests = env.use_case().list(&caller.actor(), space_id(&id)?).await?;
    Ok(Json(ChangePasswordRequestsDto {
        requests: requests.iter().map(ChangePasswordRequestDto::of).collect(),
    }))
}

// ---- the router ----

/// Every response carries the current DPoP nonce, as the main router's do.
async fn nonce_header<S, P, K, R, Q>(
    State(env): State<Env<S, P, K, R, Q>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: Send + Sync + 'static,
    Q: Send + Sync + 'static,
{
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&env.api.dpop.current_nonce(env.api.now())) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// The change-password routes. Merge them beside the spaces router; they have no fallback.
pub fn router<S, P, K, R, Q>(api: Api<S, P, K>, spaces: R, requests: Q) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    Q: ChangePasswordRepo + Clone + 'static,
{
    let env = Env {
        api,
        spaces,
        requests,
    };
    Router::new()
        .route(
            "/kem/v1/spaces/{id}/items/{item}/change-password-request",
            delete(clear_change::<S, P, K, R, Q>).post(request_change::<S, P, K, R, Q>),
        )
        .route(
            "/kem/v1/spaces/{id}/change-password-requests",
            get(list_changes::<S, P, K, R, Q>),
        )
        .layer(middleware::from_fn_with_state(
            env.clone(),
            nonce_header::<S, P, K, R, Q>,
        ))
        .with_state(env)
}

// ---- OpenAPI ----

#[utoipa::path(
    post, path = "/kem/v1/spaces/{id}/items/{item}/change-password-request", tag = "space-reports",
    security(("dpop" = [])),
    params(
        ("id" = String, Path, description = "The space's UUID"),
        ("item" = String, Path, description = "The item's UUID: a live item of the space"),
    ),
    responses(
        (status = 200, description = "The item already had a request: the first one stands, and nobody is nudged again", body = ChangePasswordRequestDto),
        (status = 201, description = "The request is made, and the confirmed members with edit on the item's collection get a content-free nudge", body = ChangePasswordRequestDto),
        (status = 400, description = "An id isn't a UUID", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "The caller is neither an Owner or Admin of the space nor a member with manage on the item's collection", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such space or the caller isn't a confirmed member, or the item isn't a live item of this space", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`home-only`: a federated space's home takes this write; the problem names it, and `X-Kemlock-Home` carries its address. Or `too-many-change-password-requests`: the space already holds 1000 open requests (the problem carries `limit`)", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_request_change() {}

#[utoipa::path(
    delete, path = "/kem/v1/spaces/{id}/items/{item}/change-password-request", tag = "space-reports",
    security(("dpop" = [])),
    params(
        ("id" = String, Path, description = "The space's UUID"),
        ("item" = String, Path, description = "The item's UUID: a live item of the space"),
    ),
    responses(
        (status = 204, description = "No request stands for the item now, whether or not there was one, and whether or not the item still exists in the space"),
        (status = 400, description = "An id isn't a UUID", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "The caller may neither ask for a change nor edit the item's collection (for an item that is gone: is neither the requester, an Owner or Admin, nor a member with edit or manage on a collection of the space)", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such space or the caller isn't a confirmed member", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`home-only`: a federated space's home takes this write", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_clear_change() {}

#[utoipa::path(
    get, path = "/kem/v1/spaces/{id}/change-password-requests", tag = "space-reports",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The space's UUID")),
    responses(
        (status = 200, description = "The requests on items of the collections the caller holds (all of them for an Owner or Admin), oldest first", body = ChangePasswordRequestsDto),
        (status = 400, description = "The id isn't a UUID", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such space, or the caller isn't a confirmed member", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`home-only`: a federated space keeps its requests at its home; at a replica the problem names the home, and `X-Kemlock-Home` carries its address", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_list_changes() {}

/// The change-password routes' part of the OpenAPI document.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(doc_request_change, doc_clear_change, doc_list_changes),
    components(schemas(ChangePasswordRequestDto, ChangePasswordRequestsDto))
)]
pub struct ChangePasswordApiDoc;
