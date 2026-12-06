//! A space's sealed report data (docs/security-reports.md, "Space reports").
//!
//! ```text
//! GET /kem/v1/spaces/{id}/report-meta   the blob, for any confirmed member
//! PUT /kem/v1/spaces/{id}/report-meta   replace it, for an Owner or Admin
//! ```
//!
//! The space reports run on clients, and the sites a space marks as critical must reach every
//! manager. They are kept here as one opaque blob a client seals under the space key: the server
//! checks its size (at most 64 KiB) and who writes it, and never opens it. A write names the
//! revision it replaces (`0` for the first write) and the key version it is sealed under, which
//! must be the space key's current one. Binary values are base64url without padding.
//!
//! The data is home-only for a federated space, reads and writes: see `kemlock_api_fed::home_gate`. The routes
//! need a store beside the space store, so they are a router of their own.

use crate::dto::decode;
use crate::extract::{Authed, Body, DPOP_NONCE};
use crate::openapi::ProblemDoc;
use crate::problem::Problem;
use crate::routes::{guard, space_report_write_key};
use crate::state::{Api, Crypto, Store};
use axum::extract::{FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use kemlock_app::ports::TokenSigner;
use kemlock_app::spaces::{
    ReportMeta, ReportMetaError, ReportMetaRepo, SpaceRepo, SpaceReportMeta,
};
use kemlock_app::{Actor, b64url};
use kemlock_domain::SpaceId;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{OpenApi, ToSchema};

// ---- wire types ----

/// A replacement of the blob.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct PutReportMetaRequest {
    /// The sealed data, base64url without padding: 1 byte to 64 KiB. The server never opens it.
    sealed: String,
    /// The version of the space key it is sealed under: the space's current one.
    key_version: u32,
    /// The revision this replaces: `0` when the space has none, else the `revision` last read.
    expected_revision: u64,
}

/// A space's sealed report data. A space that has none reads as revision `0` and no data.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ReportMetaDto {
    /// The sealed data, base64url; absent for none.
    sealed: Option<String>,
    /// The space key version it is sealed under; absent for none.
    key_version: Option<u32>,
    /// `0` for none, `1` for the first write, then one more each time.
    revision: u64,
    /// When it was written (Unix seconds); absent for none.
    updated_at: Option<i64>,
}

impl ReportMetaDto {
    fn of(meta: Option<&ReportMeta>) -> Self {
        match meta {
            Some(meta) => ReportMetaDto {
                sealed: Some(b64url::encode(&meta.sealed)),
                key_version: Some(meta.key_version),
                revision: meta.revision,
                updated_at: Some(meta.updated_at.unix_timestamp()),
            },
            None => ReportMetaDto {
                sealed: None,
                key_version: None,
                revision: 0,
                updated_at: None,
            },
        }
    }
}

fn stale(current: u64) -> Problem {
    Problem::new(
        StatusCode::CONFLICT,
        "stale-revision",
        "The space's report data changed",
    )
    .detail("read it again and write over the revision you read")
    .with("currentRevision", json!(current))
}

fn problem_of(error: ReportMetaError) -> Problem {
    match error {
        ReportMetaError::Space(e) => e.into(),
        ReportMetaError::Stale { current } => stale(current),
    }
}

// ---- state ----

/// The router's state: the API's, the space store and the store of report data.
struct Env<S, P, K, R, M> {
    api: Api<S, P, K>,
    spaces: R,
    meta: M,
}

impl<S, P, K, R: Clone, M: Clone> Clone for Env<S, P, K, R, M> {
    fn clone(&self) -> Self {
        Env {
            api: self.api.clone(),
            spaces: self.spaces.clone(),
            meta: self.meta.clone(),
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

impl<S, P, K, R, M> FromRequestParts<Env<S, P, K, R, M>> for Caller
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: Send + Sync + 'static,
    M: Send + Sync + 'static,
{
    type Rejection = Problem;

    async fn from_request_parts(
        parts: &mut Parts,
        env: &Env<S, P, K, R, M>,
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

impl<S, P, K, R, M> Env<S, P, K, R, M>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    M: ReportMetaRepo + Clone + 'static,
{
    fn use_case(&self) -> SpaceReportMeta<R, M, S, P> {
        SpaceReportMeta {
            spaces: self.spaces.clone(),
            meta: self.meta.clone(),
            events: self.api.store.clone(),
            clock: self.api.crypto.clone(),
        }
    }
}

// ---- handlers ----

/// `GET /kem/v1/spaces/{id}/report-meta`.
async fn get_meta<S, P, K, R, M>(
    State(env): State<Env<S, P, K, R, M>>,
    caller: Caller,
    Path(id): Path<String>,
) -> Result<Json<ReportMetaDto>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    M: ReportMetaRepo + Clone + 'static,
{
    let meta = env.use_case().get(&caller.actor(), space_id(&id)?).await?;
    Ok(Json(ReportMetaDto::of(meta.as_ref())))
}

/// `PUT /kem/v1/spaces/{id}/report-meta`.
async fn put_meta<S, P, K, R, M>(
    State(env): State<Env<S, P, K, R, M>>,
    caller: Caller,
    Path(id): Path<String>,
    body: Body,
) -> Result<Json<ReportMetaDto>, Problem>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    M: ReportMetaRepo + Clone + 'static,
{
    let space = space_id(&id)?;
    guard(
        &env.api.limits.space_requests,
        &space_report_write_key(caller.actor().user),
        env.api.now(),
    )?;
    let request: PutReportMetaRequest = body.json()?;
    let sealed = decode("sealed", &request.sealed)?;
    let meta = env
        .use_case()
        .put(
            &caller.actor(),
            space,
            sealed,
            request.key_version,
            request.expected_revision,
        )
        .await
        .map_err(problem_of)?;
    Ok(Json(ReportMetaDto::of(Some(&meta))))
}

// ---- the router ----

/// Every response carries the current DPoP nonce, as the main router's do.
async fn nonce_header<S, P, K, R, M>(
    State(env): State<Env<S, P, K, R, M>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: Send + Sync + 'static,
    M: Send + Sync + 'static,
{
    let mut response = next.run(request).await;
    if let Ok(value) = HeaderValue::from_str(&env.api.dpop.current_nonce(env.api.now())) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// The report-data routes. Merge them beside the spaces router; they have no fallback.
pub fn router<S, P, K, R, M>(api: Api<S, P, K>, spaces: R, meta: M) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: SpaceRepo + Clone + 'static,
    M: ReportMetaRepo + Clone + 'static,
{
    let env = Env { api, spaces, meta };
    Router::new()
        .route(
            "/kem/v1/spaces/{id}/report-meta",
            get(get_meta::<S, P, K, R, M>).put(put_meta::<S, P, K, R, M>),
        )
        .layer(middleware::from_fn_with_state(
            env.clone(),
            nonce_header::<S, P, K, R, M>,
        ))
        .with_state(env)
}

// ---- OpenAPI ----

#[utoipa::path(
    get, path = "/kem/v1/spaces/{id}/report-meta", tag = "space-reports",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The space's UUID")),
    responses(
        (status = 200, description = "The sealed report data; revision 0 and no data when none was written", body = ReportMetaDto),
        (status = 400, description = "The id isn't a UUID", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such space, or the caller isn't a confirmed member", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`home-only`: a federated space keeps its report data at its home; at a replica the problem names the home, and `X-Kemlock-Home` carries its address", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_get_meta() {}

#[utoipa::path(
    put, path = "/kem/v1/spaces/{id}/report-meta", tag = "space-reports",
    security(("dpop" = [])),
    params(("id" = String, Path, description = "The space's UUID")),
    request_body = PutReportMetaRequest,
    responses(
        (status = 200, description = "Stored, as a new revision", body = ReportMetaDto),
        (status = 400, description = "Not unpadded base64url, empty, or over 64 KiB once decoded", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 403, description = "Only an Owner or Admin writes", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 404, description = "No such space, or the caller isn't a confirmed member", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 409, description = "`stale-revision` (the problem carries `currentRevision`), `stale-key-version` (`currentKeyVersion`), or `home-only`: a federated space's home takes this write", body = ProblemDoc, content_type = "application/problem+json"),
        (status = 423, description = "`space-keys-pending`: the space waits for its keys to be replaced", body = ProblemDoc, content_type = "application/problem+json"),
    )
)]
#[allow(dead_code)]
fn doc_put_meta() {}

/// The report-data routes' part of the OpenAPI document.
#[derive(Debug, OpenApi)]
#[openapi(
    paths(doc_get_meta, doc_put_meta),
    components(schemas(PutReportMetaRequest, ReportMetaDto))
)]
pub struct ReportMetaApiDoc;
