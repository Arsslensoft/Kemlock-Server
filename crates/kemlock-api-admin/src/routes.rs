//! The handlers, as associated functions of the router's state so one impl block states the port
//! bounds, and the router that wires them to paths.

use crate::dto::*;
use crate::error::ApiError;
use crate::extract::{Caller, Writer};
use crate::state::{AdminRuntime, Env};
use axum::body::{Body as HttpBody, Bytes};
use axum::extract::rejection::QueryRejection;
use axum::extract::{Path, Query, RawQuery, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use kemlock_api_kem::dto::decode;
use kemlock_api_kem::extract::{Body, DPOP_NONCE};
use kemlock_api_kem::problem::rate_limited;
use kemlock_api_kem::ratelimit::{ip_key, ip_key_64};
use kemlock_api_kem::replay::Full;
use kemlock_api_kem::{
    Api, Crypto, CustomFieldDto, CustomFieldsDto, Problem, Store, forget_step_up, reserve_step_up,
};
use kemlock_app::admin::events::{cursor_text, filter as event_filter, parse_cursor};
use kemlock_app::admin::{
    AdminError, AdminRepos, Change, FieldInput, Mailer, NewRequest, PushRelayControl, RequestKind,
    RequestStatus, RequestUpdate, SecretChange, SsoInput, UserQuery,
};
use kemlock_app::admin::{AdminEvent, Missing};
use kemlock_app::b64url;
use kemlock_app::notices::{Notice, TwoStepRecoveredNotice};
use kemlock_app::ports::TokenSigner;
use kemlock_app::spaces::SpaceRepo;
use kemlock_app::sso::{SsoRepos, TxtLookup};
use kemlock_domain::{CustomFieldId, FieldType, Owner, SpaceId, UserId};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};
use time::OffsetDateTime;
use uuid::Uuid;

// ---------------------------------------------------------------------------------------------
// Small helpers

/// Whether the audit trail names `key` and leaves its value out: a setting that holds a secret, and
/// every setting of the security reports (the breach lookup and its key), whose values say what
/// the operator lets the server send to a third party.
fn audits_by_name_only(key: &str) -> bool {
    kemlock_app::admin::settings::definition(key).is_some_and(|d| {
        d.kind == kemlock_app::admin::settings::Kind::Secret || d.group == "reports"
    })
}

/// `text` cut to at most `max` characters, with an ellipsis when it was cut.
fn truncated(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let mut cut: String = text.chars().take(max.saturating_sub(3)).collect();
    cut.push_str("...");
    cut
}

fn bad(why: impl Into<String>) -> ApiError {
    ApiError(Problem::bad_request(why))
}

fn uuid(text: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(text).map_err(|_| bad("the id in the path isn't a UUID"))
}

fn query<T>(parsed: Result<Query<T>, QueryRejection>) -> Result<T, ApiError> {
    parsed
        .map(|Query(value)| value)
        .map_err(|_| bad("the query string isn't valid"))
}

fn time_of(secs: i64, name: &str) -> Result<OffsetDateTime, ApiError> {
    OffsetDateTime::from_unix_timestamp(secs).map_err(|_| bad(format!("{name} isn't a time")))
}

/// Whose guesses at the admin's password a step-up counts: the admin's, from this address.
fn step_up_source(caller: &Caller) -> String {
    format!("stepup:{}|{}", caller.actor.user, ip_key_64(caller.ip))
}

fn json_ok<T: serde::Serialize>(value: T) -> Result<Json<T>, ApiError> {
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
struct UsersQuery {
    search: Option<String>,
    limit: Option<u32>,
    offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct PageQuery {
    limit: Option<u32>,
    offset: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    actor: Option<Uuid>,
    action: Option<String>,
    target: Option<String>,
    from: Option<i64>,
    to: Option<i64>,
    limit: Option<u32>,
    cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RequestsQuery {
    open: Option<bool>,
}

/// The query of the account report: `missing` (repeatable), `staleDays`, `limit` and `offset`.
/// Parsed by hand because a repeated key doesn't fit a struct. Other keys are ignored.
#[derive(Debug, Default)]
struct AccountsQuery {
    missing: Vec<Missing>,
    stale_days: Option<u32>,
    limit: Option<u32>,
    offset: Option<u64>,
}

impl AccountsQuery {
    fn parse(raw: Option<&str>) -> Result<AccountsQuery, ApiError> {
        let mut out = AccountsQuery::default();
        for pair in raw.unwrap_or_default().split('&').filter(|p| !p.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "missing" => {
                    let what = Missing::parse(value)
                        .ok_or_else(|| bad("missing is twoStep, recoveryKit or stale"))?;
                    if !out.missing.contains(&what) {
                        out.missing.push(what);
                    }
                }
                "staleDays" => {
                    out.stale_days = Some(
                        value
                            .parse()
                            .map_err(|_| bad("staleDays isn't a number of days"))?,
                    );
                }
                "limit" => {
                    out.limit = Some(value.parse().map_err(|_| bad("limit isn't a number"))?);
                }
                "offset" => {
                    out.offset = Some(value.parse().map_err(|_| bad("offset isn't a number"))?);
                }
                _ => {}
            }
        }
        Ok(out)
    }
}

impl CustomFieldRequest {
    /// What the admin typed, or why it is refused.
    fn into_input(self) -> Result<FieldInput, ApiError> {
        let field_type = FieldType::parse(&self.field_type)
            .ok_or_else(|| bad("type is text, hidden or checkbox"))?;
        Ok(FieldInput {
            name: self.name,
            field_type,
            kinds: self.kinds.into_kinds()?,
        })
    }
}

impl EventsQuery {
    fn filter(&self) -> Result<kemlock_app::admin::EventFilter, ApiError> {
        let from = self.from.map(|s| time_of(s, "from")).transpose()?;
        let to = self.to.map(|s| time_of(s, "to")).transpose()?;
        Ok(event_filter(
            self.actor,
            self.action.as_deref(),
            self.target.as_deref(),
            from,
            to,
        )?)
    }
}

// ---------------------------------------------------------------------------------------------
// Handlers

impl<S, P, K, R, Sp, So, D, M> Env<S, P, K, R, Sp, So, D, M>
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: AdminRepos,
    Sp: SpaceRepo + Clone + 'static,
    So: SsoRepos,
    D: TxtLookup + Clone + 'static,
    M: Mailer + Clone + 'static,
{
    // ---- who am I, step-up ----

    /// `GET /admin/v1/me`: the caller is an admin (anyone else gets 403), and how long a step-up
    /// token lasts.
    async fn me(caller: Caller) -> Result<Json<MeResponse>, ApiError> {
        json_ok(MeResponse {
            user_id: caller.actor.user.0,
            device_id: caller.actor.device.0,
            step_up_ttl_seconds: kemlock_app::admin::step_up::TOKEN_TTL.whole_seconds(),
        })
    }

    /// `POST /admin/v1/step-up/password/start`: the first message of the admin's own OPAQUE login,
    /// run again.
    async fn step_up_password_start(
        State(env): State<Self>,
        caller: Caller,
        body: Body,
    ) -> Result<Json<StepUpStartResponse>, ApiError> {
        let request: StepUpStartRequest = body.json()?;
        let now = env.now();
        env.api
            .limits
            .sign_in
            .check(&ip_key(caller.ip), now)
            .map_err(rate_limited)?;
        let message = decode("request", &request.request)?;
        // Each start answered is a guess at the password until a right one follows, as at sign-in,
        // and counts for the address it came from.
        let guesses = &env.api.limits.guesses;
        let source = step_up_source(&caller);
        guesses.reserve(&source, now).map_err(rate_limited)?;
        let started = env.step_up().password_start(&caller.actor, &message).await;
        if started.is_err() {
            guesses.refund(&source, now);
        }
        let started = started?;
        json_ok(StepUpStartResponse {
            response: b64url::encode(&started.response),
            login_state: b64url::encode(&started.login_state),
        })
    }

    /// `POST /admin/v1/step-up/password/finish`: the last message; a step-up token when the
    /// password was right. A wrong password counts against the account, as at sign-in.
    async fn step_up_password_finish(
        State(env): State<Self>,
        caller: Caller,
        body: Body,
    ) -> Result<Json<StepUpResponse>, ApiError> {
        let request: StepUpFinishRequest = body.json()?;
        let now = env.now();
        let account = format!("stepup:{}", caller.actor.user);
        // Reserved before the password is looked at, so parallel guesses can't all pass the limit.
        env.api
            .limits
            .account
            .reserve(&account, now)
            .map_err(rate_limited)?;
        let login_state = decode("loginState", &request.login_state)?;
        let finalization = decode("finalization", &request.finalization)?;
        let step_up = env.step_up();
        // A state belongs to the admin who started it; another admin finishing it burns nothing.
        // A genuine, fresh state finishes once, right or wrong, and only then is it remembered.
        if step_up.login_state_user(&login_state)? != caller.actor.user {
            return Err(AdminError::StepUpFailed.into());
        }
        match env.api.spend_state(&login_state, now) {
            Ok(true) => {}
            Ok(false) => return Err(bad("the login state was already used")),
            Err(Full) => return Err(ApiError(Problem::overloaded())),
        }
        let finished = step_up
            .password_finish(&caller.actor, &login_state, &finalization)
            .await;
        if finished.is_ok() {
            env.api.limits.account.clear(&account);
            env.api.limits.guesses.clear(&step_up_source(&caller));
        }
        let issued = finished?;
        json_ok(StepUpResponse {
            token: issued.token,
            expires_at: issued.expires_at,
        })
    }

    /// `POST /admin/v1/step-up/totp`: a step-up token for a code from the authenticator app. Wrong
    /// codes count against the account together with sign-in's (5 in 15 minutes).
    async fn step_up_totp(
        State(env): State<Self>,
        caller: Caller,
        body: Body,
    ) -> Result<Json<StepUpResponse>, ApiError> {
        let request: StepUpTotpRequest = body.json()?;
        let now = env.now();
        env.api
            .limits
            .sign_in
            .check(&ip_key(caller.ip), now)
            .map_err(rate_limited)?;
        // Reserved before the code is looked at, so parallel guesses can't all pass the limit,
        // and in the store, on the step-up count the account's proofs share (not the sign-in
        // second step's).
        reserve_step_up(&env.api, caller.actor.user, now).await?;
        let finished = env.step_up().totp(&caller.actor, &request.code).await;
        if finished.is_ok() {
            forget_step_up(&env.api, caller.actor.user).await;
        }
        let issued = finished?;
        json_ok(StepUpResponse {
            token: issued.token,
            expires_at: issued.expires_at,
        })
    }

    /// `POST /admin/v1/step-up/passkey/options`: the options for an assertion over the admin's own
    /// passkeys (user verification required) and security keys, and the sealed challenge.
    async fn step_up_passkey_options(
        State(env): State<Self>,
        caller: Caller,
    ) -> Result<Json<StepUpPasskeyOptionsResponse>, ApiError> {
        env.api
            .limits
            .sign_in
            .check(&ip_key(caller.ip), env.now())
            .map_err(rate_limited)?;
        let started = env.passkey_stepper()?.options(&caller.actor).await?;
        json_ok(StepUpPasskeyOptionsResponse {
            options: started.options,
            challenge: b64url::encode(&started.challenge),
        })
    }

    /// `POST /admin/v1/step-up/passkey/finish`: the authenticator's answer, for a step-up token.
    /// A challenge is good once, right answer or wrong. Wrong answers count against the account
    /// together with wrong codes (5 in 15 minutes).
    async fn step_up_passkey_finish(
        State(env): State<Self>,
        caller: Caller,
        body: Body,
    ) -> Result<Json<StepUpResponse>, ApiError> {
        let request: StepUpPasskeyRequest = body.json()?;
        let now = env.now();
        env.api
            .limits
            .sign_in
            .check(&ip_key(caller.ip), now)
            .map_err(rate_limited)?;
        // Reserved before the answer is looked at, so parallel guesses can't all pass the limit,
        // and in the store, on the step-up count the account's proofs share (not the sign-in
        // second step's).
        reserve_step_up(&env.api, caller.actor.user, now).await?;
        let stepper = env.passkey_stepper()?;
        let challenge = decode("challenge", &request.challenge)?;
        let response = serde_json::to_vec(&request.credential)
            .map_err(|_| bad("the credential can't be read"))?;
        // Only a genuine, fresh challenge for this admin and device is remembered as used, so
        // made-up ones take no room.
        stepper.check_challenge(&caller.actor, &challenge)?;
        match env.api.used_states.insert(&challenge, now) {
            Ok(true) => {}
            Ok(false) => return Err(bad("the passkey challenge was already used")),
            Err(Full) => return Err(ApiError(Problem::overloaded())),
        }
        let finished = stepper.finish(&caller.actor, &challenge, &response).await;
        if finished.is_ok() {
            forget_step_up(&env.api, caller.actor.user).await;
        }
        let issued = finished?;
        json_ok(StepUpResponse {
            token: issued.token,
            expires_at: issued.expires_at,
        })
    }

    // ---- overview ----

    /// `GET /admin/v1/overview`.
    async fn overview(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<OverviewDto>, ApiError> {
        json_ok(OverviewDto::from(env.overview_case().execute().await?))
    }

    // ---- users ----

    /// `GET /admin/v1/users?search&limit&offset`.
    async fn users_list(
        State(env): State<Self>,
        _caller: Caller,
        parsed: Result<Query<UsersQuery>, QueryRejection>,
    ) -> Result<Json<UsersPageDto>, ApiError> {
        let q = query(parsed)?;
        let page = env
            .users()
            .list(UserQuery {
                search: q.search,
                limit: q.limit.unwrap_or(50),
                offset: q.offset.unwrap_or(0),
            })
            .await?;
        json_ok(UsersPageDto {
            users: page.users.iter().map(AdminUserDto::from).collect(),
            total: page.total,
        })
    }

    /// `POST /admin/v1/users/{id}/sign-out`: ends every session of the account.
    async fn user_sign_out(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .sign_out(&writer.actor, Some(writer.ip), user)
            .await?;
        // Its open apps and pages ask for changes at once, and learn that their session is over
        env.api.hub.wake(Owner::User(user));
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/disable`.
    async fn user_disable(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .disable(&writer.actor, Some(writer.ip), user)
            .await?;
        // Its open apps and pages ask for changes at once, and learn that their session is over
        env.api.hub.wake(Owner::User(user));
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/enable`.
    async fn user_enable(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        env.users()
            .enable(&writer.actor, Some(writer.ip), UserId(uuid(&id)?))
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/allow`: an account kept from another server may now set a
    /// password, a passkey or single sign-on here.
    async fn user_allow(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .allow(&writer.actor, Some(writer.ip), user)
            .await?;
        // Its open apps and pages read their profile again
        env.api.hub.wake(Owner::User(user));
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/give-back`: the server an account was kept from looks after it
    /// again, while no admin allowed it here.
    async fn user_give_back(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .give_back(&writer.actor, Some(writer.ip), user)
            .await?;
        env.api.hub.wake(Owner::User(user));
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/cancel-erasure`: the account's owner deleted it and its grace
    /// period is running; this takes it off the schedule. Nothing else cancels it: signing in is
    /// refused while it is pending.
    async fn user_cancel_erasure(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        env.users()
            .cancel_erasure(&writer.actor, Some(writer.ip), UserId(uuid(&id)?))
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /admin/v1/users/{id}/reset-two-step`.
    async fn user_reset_two_step(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .reset_two_step(&writer.actor, Some(writer.ip), user)
            .await?;
        // Its open apps and pages ask for changes at once, and learn that their session is over
        env.api.hub.wake(Owner::User(user));
        // The owner is told. The reset has happened, so nothing here fails the call.
        if let Ok(Some(target)) = env.api.store.by_id(user).await {
            env.api
                .hub
                .notices()
                .send(Notice::TwoStepRecovered(TwoStepRecoveredNotice {
                    to: target.email,
                    at: env.api.crypto.now(),
                    by_admin: true,
                }))
                .await;
        }
        Ok(StatusCode::NO_CONTENT)
    }

    /// `DELETE /admin/v1/users/{id}`.
    async fn user_delete(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        let user = UserId(uuid(&id)?);
        env.users()
            .delete(&writer.actor, Some(writer.ip), user)
            .await?;
        // Its open apps and pages ask for changes at once, and learn that their session is over
        env.api.hub.wake(Owner::User(user));
        Ok(StatusCode::NO_CONTENT)
    }

    // ---- invitations ----

    /// `GET /admin/v1/invitations`.
    async fn invites_list(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<Vec<InviteDto>>, ApiError> {
        let now = env.now();
        let invites = env.users().invites().await?;
        json_ok(invites.iter().map(|i| InviteDto::new(i, now)).collect())
    }

    /// `POST /admin/v1/invitations`.
    async fn invite_create(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<(StatusCode, Json<InviteIssuedDto>), ApiError> {
        let request: InviteRequest = body.json()?;
        let issued = env
            .users()
            .invite(&writer.actor, Some(writer.ip), &request.email)
            .await?;
        Ok((
            StatusCode::CREATED,
            Json(InviteIssuedDto::new(&issued, env.now())),
        ))
    }

    /// `POST /admin/v1/invitations/{id}/resend`.
    async fn invite_resend(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<Json<InviteIssuedDto>, ApiError> {
        let issued = env
            .users()
            .resend(&writer.actor, Some(writer.ip), uuid(&id)?)
            .await?;
        json_ok(InviteIssuedDto::new(&issued, env.now()))
    }

    /// `DELETE /admin/v1/invitations/{id}`.
    async fn invite_revoke(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        env.users()
            .revoke_invite(&writer.actor, Some(writer.ip), uuid(&id)?)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    // ---- spaces ----

    /// `GET /admin/v1/spaces?limit&offset`.
    async fn spaces_list(
        State(env): State<Self>,
        _caller: Caller,
        parsed: Result<Query<PageQuery>, QueryRejection>,
    ) -> Result<Json<SpacesPageDto>, ApiError> {
        let q = query(parsed)?;
        let page = env
            .spaces()
            .list(q.limit.unwrap_or(50), q.offset.unwrap_or(0))
            .await?;
        json_ok(SpacesPageDto {
            spaces: page.spaces.iter().map(AdminSpaceDto::from).collect(),
            total: page.total,
        })
    }

    /// `GET /admin/v1/spaces/{id}`.
    async fn space_get(
        State(env): State<Self>,
        _caller: Caller,
        Path(id): Path<String>,
    ) -> Result<Json<AdminSpaceDto>, ApiError> {
        let row = env.spaces().get(SpaceId(uuid(&id)?)).await?;
        json_ok(AdminSpaceDto::from(&row))
    }

    /// `PUT /admin/v1/spaces/{id}/owner`: the new owner must be a confirmed member. On a space with
    /// a chain the change is only queued for the space's admins to sign, and the answer says so
    /// (`ownerChangeQueued`).
    async fn space_change_owner(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
        body: Body,
    ) -> Result<Json<AdminSpaceDto>, ApiError> {
        let request: ChangeOwnerRequest = body.json()?;
        let changed = env
            .spaces()
            .change_owner(
                &writer.actor,
                Some(writer.ip),
                SpaceId(uuid(&id)?),
                UserId(request.new_owner),
                request.demote_previous,
            )
            .await?;
        let mut dto = AdminSpaceDto::from(&changed.row);
        dto.owner_change_queued = changed.queued;
        json_ok(dto)
    }

    // ---- custom fields ----

    /// `GET /admin/v1/custom-fields`: the fields and the switch, as clients read them.
    async fn custom_fields_list(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<CustomFieldsDto>, ApiError> {
        let definitions = env.custom_fields().list().await?;
        json_ok(CustomFieldsDto::from_definitions(&definitions))
    }

    /// `POST /admin/v1/custom-fields`: adds a field. A name another field has is a 409.
    async fn custom_field_create(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<(StatusCode, Json<CustomFieldDto>), ApiError> {
        let request: CustomFieldRequest = body.json()?;
        let field = env
            .custom_fields()
            .create(&writer.actor, Some(writer.ip), request.into_input()?)
            .await?;
        Ok((
            StatusCode::CREATED,
            Json(CustomFieldDto::from_field(&field)),
        ))
    }

    /// `PUT /admin/v1/custom-fields/{id}`: changes a field's name, type and kinds.
    async fn custom_field_update(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
        body: Body,
    ) -> Result<Json<CustomFieldDto>, ApiError> {
        let request: CustomFieldRequest = body.json()?;
        let field = env
            .custom_fields()
            .update(
                &writer.actor,
                Some(writer.ip),
                CustomFieldId(uuid(&id)?),
                request.into_input()?,
            )
            .await?;
        json_ok(CustomFieldDto::from_field(&field))
    }

    /// `DELETE /admin/v1/custom-fields/{id}`.
    async fn custom_field_delete(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        env.custom_fields()
            .delete(&writer.actor, Some(writer.ip), CustomFieldId(uuid(&id)?))
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `PUT /admin/v1/custom-fields/allow-own`: whether people may add fields of their own.
    async fn custom_fields_allow_own(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<Json<AllowOwnDto>, ApiError> {
        let request: AllowOwnRequest = body.json()?;
        let allow_own = env
            .custom_fields()
            .set_allow_own(&writer.actor, Some(writer.ip), request.allow)
            .await?;
        json_ok(AllowOwnDto { allow_own })
    }

    // ---- events ----

    /// `GET /admin/v1/events`: filters `actor`, `action` (a name, or a prefix ending in `*`),
    /// `target`, `from` and `to` (Unix seconds), pages by `limit` and `cursor`.
    async fn events_list(
        State(env): State<Self>,
        _caller: Caller,
        parsed: Result<Query<EventsQuery>, QueryRejection>,
    ) -> Result<Json<EventsPageDto>, ApiError> {
        let q = query(parsed)?;
        let filter = q.filter()?;
        let after = q.cursor.as_deref().map(parse_cursor).transpose()?;
        let page = env
            .events()
            .page(&filter, after.as_ref(), q.limit.unwrap_or(50))
            .await?;
        json_ok(EventsPageDto {
            events: page.events.iter().map(EventDto::from).collect(),
            next: page.next.as_ref().map(cursor_text),
        })
    }

    /// `GET /admin/v1/reports/accounts`: which accounts lack two-step sign-in or a Recovery Kit, or
    /// hold a stale device; a page, with counts over all accounts. Viewing is recorded in the
    /// event log (no mail goes to the other admins for a read), and the answer is never cached.
    async fn accounts_report(
        State(env): State<Self>,
        caller: Caller,
        RawQuery(raw): RawQuery,
    ) -> Result<Response, ApiError> {
        let q = AccountsQuery::parse(raw.as_deref())?;
        let page = env
            .accounts()
            .page(
                &q.missing,
                q.stale_days,
                q.limit.unwrap_or(50),
                q.offset.unwrap_or(0),
            )
            .await?;
        let event = AdminEvent {
            actor: Some(caller.actor.user),
            device: Some(caller.actor.device),
            action: "admin.reports.accounts.view".to_owned(),
            target: None,
            ip: Some(kemlock_domain::unlock::truncate_ip(caller.ip)),
            at: env.api.crypto.now(),
        };
        if let Err(e) = env.rt.repos.record_admin_event(event).await {
            tracing::warn!(error = %e, "couldn't record a view of the account report");
        }
        let mut response = Json(AccountReportDto::from(&page)).into_response();
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    /// `GET /admin/v1/reports/accounts.csv`: the same accounts, as CSV (at most 100,000 rows;
    /// the `X-Export-Truncated` header says when it was cut short). Like the event export it is
    /// a write for the step-up check, is recorded and mailed to the other admins, and is never
    /// cached. Cells a spreadsheet would run as formulas are neutralised.
    async fn accounts_csv(
        State(env): State<Self>,
        writer: Writer,
        RawQuery(raw): RawQuery,
    ) -> Result<Response, ApiError> {
        let q = AccountsQuery::parse(raw.as_deref())?;
        let (csv, truncated) = env.accounts().export_csv(&q.missing, q.stale_days).await?;
        env.audit()
            .record(
                &writer.actor,
                Some(writer.ip),
                "admin.reports.accounts.export",
                None,
                "exported the account report",
            )
            .await;
        let mut response = Response::new(HttpBody::from(csv));
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"klavidor-accounts.csv\""),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if truncated {
            headers.insert(
                HeaderName::from_static("x-export-truncated"),
                HeaderValue::from_static("true"),
            );
        }
        Ok(response)
    }

    /// `GET /admin/v1/events.csv`: the same filters, as CSV (at most 100,000 rows; the
    /// `X-Export-Truncated` header says when it was cut short). An export is a write for the
    /// step-up check, and is recorded.
    async fn events_csv(
        State(env): State<Self>,
        writer: Writer,
        parsed: Result<Query<EventsQuery>, QueryRejection>,
    ) -> Result<Response, ApiError> {
        let q = query(parsed)?;
        let filter = q.filter()?;
        let (csv, truncated) = env.events().export_csv(&filter).await?;
        env.audit()
            .record(
                &writer.actor,
                Some(writer.ip),
                "admin.events.export",
                None,
                "exported the event log",
            )
            .await;
        let mut response = Response::new(HttpBody::from(csv));
        let headers = response.headers_mut();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        headers.insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"klavidor-events.csv\""),
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if truncated {
            headers.insert(
                HeaderName::from_static("x-export-truncated"),
                HeaderValue::from_static("true"),
            );
        }
        Ok(response)
    }

    /// The settings as the console shows them. `KEMLOCK_SIGNUPS_VERIFY=true` in the environment does
    /// nothing while no mail server is set up (the server logs it and holds nobody back), so it is
    /// shown as off: the value in effect, not the one asked for.
    fn setting_dtos(&self, views: &[kemlock_app::admin::SettingView]) -> Vec<SettingDto> {
        views
            .iter()
            .map(|view| {
                let mut dto = SettingDto::from(view);
                if view.definition.key == "signups_verify"
                    && dto.value.as_deref() == Some("true")
                    && !self.rt.mail.configured()
                {
                    dto.value = Some("false".to_owned());
                }
                dto
            })
            .collect()
    }

    /// The settings and what the console needs beside them: whether this server can send mail, and
    /// whether the breach lookup is on without it (a server anyone can sign up to would then send
    /// the addresses of strangers to a third party).
    fn settings_response(&self, views: &[kemlock_app::admin::SettingView]) -> SettingsResponse {
        let smtp_configured = self.rt.mail.configured();
        let lookup_on = views
            .iter()
            .find(|view| view.definition.key == "breach_lookup_enabled")
            .and_then(|view| view.value.as_deref())
            .is_some_and(|value| {
                matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "on"
                )
            });
        SettingsResponse {
            settings: self.setting_dtos(views),
            smtp_configured,
            breach_lookup_warning: lookup_on && !smtp_configured,
        }
    }

    // ---- settings ----

    /// `GET /admin/v1/settings`.
    async fn settings_get(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<SettingsResponse>, ApiError> {
        let views = env.settings().list().await?;
        json_ok(env.settings_response(&views))
    }

    /// `PUT /admin/v1/settings`.
    async fn settings_put(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<Json<SettingsResponse>, ApiError> {
        let request: SettingsRequest = body.json()?;
        if request.changes.is_empty() || request.changes.len() > 64 {
            return Err(bad("changes must hold 1 to 64 settings"));
        }
        let changes: BTreeMap<String, Change> = request
            .changes
            .into_iter()
            .map(|(key, value)| {
                (
                    key,
                    match value {
                        Some(v) => Change::Set(v),
                        None => Change::Reset,
                    },
                )
            })
            .collect();
        let settings = env.settings();
        // What each setting was before, for the audit trail: a value may be a secret, so a secret
        // is named and never shown, as are the security reports' settings; any other is recorded as
        // it was and as it is.
        let mut before: BTreeMap<String, String> = BTreeMap::new();
        for key in changes.keys() {
            if audits_by_name_only(key) {
                continue;
            }
            if let Ok(Some(value)) = settings.get(key).await {
                before.insert(key.clone(), value);
            }
        }
        settings.apply(&changes).await?;
        // This replica re-reads at once; the others at their next poll.
        if let Some(saved) = &env.rt.settings_saved {
            saved();
        }
        let mut described: Vec<String> = Vec::with_capacity(changes.len());
        for key in changes.keys() {
            if audits_by_name_only(key) {
                described.push(key.clone());
                continue;
            }
            let was = before.get(key).map_or("(unset)", String::as_str);
            let now = settings.get(key).await.ok().flatten().unwrap_or_default();
            let now = if now.is_empty() {
                "(unset)"
            } else {
                now.as_str()
            };
            described.push(format!("{key}: {was} -> {now}"));
        }
        env.audit()
            .record(
                &writer.actor,
                Some(writer.ip),
                "admin.settings.update",
                Some(truncated(&described.join("; "), 1000)),
                "changed the server settings",
            )
            .await;
        let views = settings.list().await?;
        json_ok(env.settings_response(&views))
    }

    // ---- SSO ----

    /// `GET /admin/v1/sso`.
    async fn sso_get(State(env): State<Self>, _caller: Caller) -> Result<Json<SsoDto>, ApiError> {
        json_ok(SsoDto::from(&env.sso_admin().get().await?))
    }

    /// `PUT /admin/v1/sso`.
    async fn sso_put(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<Json<SsoDto>, ApiError> {
        let request: SsoRequest = body.json()?;
        let group_rules = request
            .group_rules
            .iter()
            .map(GroupRuleDto::to_rule)
            .collect::<Result<Vec<_>, String>>()
            .map_err(bad)?;
        let client_secret = match (request.client_secret, request.clear_client_secret) {
            (Some(secret), _) => SecretChange::Set(secret),
            (None, true) => SecretChange::Clear,
            (None, false) => SecretChange::Keep,
        };
        let view = env
            .sso_admin()
            .put(
                &writer.actor,
                Some(writer.ip),
                SsoInput {
                    enabled: request.enabled,
                    display_name: request.display_name,
                    issuer: request.issuer,
                    client_id: request.client_id,
                    client_secret,
                    scopes: request.scopes,
                    allow_unknown_email_verification: request.allow_unknown_email_verification,
                    link_by_email: request.link_by_email,
                    create_accounts: request.create_accounts,
                    require_verified_domain: request.require_verified_domain,
                    group_rules,
                },
            )
            .await?;
        json_ok(SsoDto::from(&view))
    }

    /// `GET /admin/v1/sso/domains`.
    async fn sso_domains(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<Vec<DomainDto>>, ApiError> {
        let domains = env.sso_admin().domains().await?;
        json_ok(domains.iter().map(DomainDto::from).collect())
    }

    /// `POST /admin/v1/sso/domains`: claims a domain, or returns the claim that is there.
    async fn sso_domain_add(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<(StatusCode, Json<DomainDto>), ApiError> {
        let request: DomainRequest = body.json()?;
        let claim = env
            .sso_admin()
            .add_domain(&writer.actor, Some(writer.ip), &request.domain)
            .await?;
        Ok((StatusCode::CREATED, Json(DomainDto::from(&claim))))
    }

    /// `POST /admin/v1/sso/domains/{domain}/verify`: looks for the DNS record; 409 until it is
    /// there.
    async fn sso_domain_verify(
        State(env): State<Self>,
        writer: Writer,
        Path(domain): Path<String>,
    ) -> Result<Json<DomainDto>, ApiError> {
        let claim = env
            .sso_admin()
            .check_domain(&writer.actor, Some(writer.ip), &domain)
            .await?;
        json_ok(DomainDto::from(&claim))
    }

    /// `DELETE /admin/v1/sso/domains/{domain}`.
    async fn sso_domain_remove(
        State(env): State<Self>,
        writer: Writer,
        Path(domain): Path<String>,
    ) -> Result<StatusCode, ApiError> {
        env.sso_admin()
            .remove_domain(&writer.actor, Some(writer.ip), &domain)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    }

    // ---- address ----

    /// `GET /admin/v1/server-address`: the address in use next to the one recorded at setup.
    async fn server_address(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<ServerAddressDto>, ApiError> {
        let recorded = kemlock_app::admin::SettingsRepo::settings_with_prefix(
            &env.rt.repos,
            kemlock_app::RECORDED_DOMAIN_KEY,
        )
        .await?
        .into_iter()
        .find(|(key, _)| key == kemlock_app::RECORDED_DOMAIN_KEY)
        .map(|(_, value)| value);
        let domain = env.api.config.domain.clone();
        let differs = recorded.as_deref().is_some_and(|r| {
            !r.trim_end_matches('/')
                .eq_ignore_ascii_case(domain.trim_end_matches('/'))
        });
        json_ok(ServerAddressDto {
            domain,
            recorded_domain: recorded,
            differs,
            data_folder: env.rt.data_folder.clone(),
        })
    }

    // ---- push relay ----

    /// The relay the console controls, or 409 when this server has none.
    fn push_relay(&self) -> Result<&Arc<dyn PushRelayControl>, ApiError> {
        self.rt.push_relay.as_ref().ok_or_else(|| {
            AdminError::NotConfigured("this server has no push relay to turn on or off").into()
        })
    }

    /// `GET /admin/v1/push-relay`. A server with no relay wired in reports it as off, so a read
    /// answers; only turning it on or off is refused.
    async fn push_relay_get(
        State(env): State<Self>,
        _caller: Caller,
    ) -> Result<Json<PushRelayDto>, ApiError> {
        let Some(relay) = env.rt.push_relay.as_ref() else {
            return json_ok(PushRelayDto {
                enabled: false,
                installation_id: None,
                relay_url: None,
                apns_configured: false,
                apns_sandbox: false,
                unified_push: true,
            });
        };
        let status = relay.status().await?;
        json_ok(PushRelayDto::from(&status))
    }

    /// `POST /admin/v1/push-relay/enable`: registers this server with the relay.
    async fn push_relay_enable(
        State(env): State<Self>,
        writer: Writer,
    ) -> Result<Json<PushRelayDto>, ApiError> {
        let status = env.push_relay()?.enable().await?;
        env.audit()
            .record(
                &writer.actor,
                Some(writer.ip),
                "admin.push-relay.enable",
                status.installation_id.clone(),
                "turned the push relay on",
            )
            .await;
        json_ok(PushRelayDto::from(&status))
    }

    /// `POST /admin/v1/push-relay/disable`: erases the installation at the relay and here.
    async fn push_relay_disable(
        State(env): State<Self>,
        writer: Writer,
    ) -> Result<Json<PushRelayDto>, ApiError> {
        let status = env.push_relay()?.disable().await?;
        // Switched off here, it stays off after a restart: the saved switch is cleared, unless the
        // environment sets it (then it is the operator's to change).
        let mut forget = BTreeMap::new();
        forget.insert("kemlock_push_relay".to_owned(), Change::Reset);
        if env.settings().apply(&forget).await.is_ok()
            && let Some(saved) = &env.rt.settings_saved
        {
            saved();
        }
        env.audit()
            .record(
                &writer.actor,
                Some(writer.ip),
                "admin.push-relay.disable",
                None,
                "turned the push relay off",
            )
            .await;
        json_ok(PushRelayDto::from(&status))
    }

    // ---- compliance ----

    /// `GET /admin/v1/compliance/requests?open`.
    async fn compliance_list(
        State(env): State<Self>,
        _caller: Caller,
        parsed: Result<Query<RequestsQuery>, QueryRejection>,
    ) -> Result<Json<ComplianceListDto>, ApiError> {
        let q = query(parsed)?;
        let now = env.now();
        let requests = env.compliance().list(q.open.unwrap_or(true)).await?;
        json_ok(ComplianceListDto {
            requests: requests
                .iter()
                .map(|r| ComplianceRequestDto::new(r, now))
                .collect(),
        })
    }

    /// `POST /admin/v1/compliance/requests`: logs a request that arrived.
    async fn compliance_log(
        State(env): State<Self>,
        writer: Writer,
        body: Body,
    ) -> Result<(StatusCode, Json<ComplianceRequestDto>), ApiError> {
        let request: LogRequestRequest = body.json()?;
        let kind = RequestKind::parse(&request.kind)
            .ok_or_else(|| bad("kind must be access, erasure, correction, opt-out or other"))?;
        let logged = env
            .compliance()
            .log(
                &writer.actor,
                Some(writer.ip),
                NewRequest {
                    kind,
                    requester: request.requester,
                    user: request.user_id.map(UserId),
                    received_at: request
                        .received_at
                        .map(|s| time_of(s, "receivedAt"))
                        .transpose()?,
                    due_at: request.due_at.map(|s| time_of(s, "dueAt")).transpose()?,
                    note: request.note,
                },
            )
            .await?;
        Ok((
            StatusCode::CREATED,
            Json(ComplianceRequestDto::new(&logged, env.now())),
        ))
    }

    /// `PATCH /admin/v1/compliance/requests/{id}`: answer, close, reopen or extend.
    async fn compliance_update(
        State(env): State<Self>,
        writer: Writer,
        Path(id): Path<String>,
        body: Body,
    ) -> Result<Json<ComplianceRequestDto>, ApiError> {
        let request: UpdateRequestRequest = body.json()?;
        let status = request
            .status
            .as_deref()
            .map(|s| {
                RequestStatus::parse(s)
                    .ok_or_else(|| bad("status must be open, in-progress, done or rejected"))
            })
            .transpose()?;
        let updated = env
            .compliance()
            .update(
                &writer.actor,
                Some(writer.ip),
                uuid(&id)?,
                RequestUpdate {
                    status,
                    note: request.note,
                    extend: request.extend,
                },
            )
            .await?;
        json_ok(ComplianceRequestDto::new(&updated, env.now()))
    }
}

// ---------------------------------------------------------------------------------------------
// The router

/// The same `DPoP-Nonce` header every `/kem/v1` response carries.
#[allow(
    clippy::type_complexity,
    reason = "the state names every port the admin routes use"
)]
async fn nonce_header<S, P, K, R, Sp, So, D, M>(
    State(env): State<Env<S, P, K, R, Sp, So, D, M>>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: AdminRepos,
    Sp: SpaceRepo + Clone + 'static,
    So: SsoRepos,
    D: TxtLookup + Clone + 'static,
    M: Mailer + Clone + 'static,
{
    let mut response = next.run(request).await;
    let now = env.api.crypto.now().unix_timestamp();
    if let Ok(value) = HeaderValue::from_str(&env.api.dpop.current_nonce(now)) {
        response.headers_mut().insert(DPOP_NONCE, value);
    }
    response
}

/// `GET /admin/v1/openapi.json`: the contract, public like `/kem/v1/openapi.json`.
async fn openapi_json() -> Response {
    // Anyone may ask, so the document is put together once and served from then on.
    static DOCUMENT: OnceLock<Bytes> = OnceLock::new();
    let json = DOCUMENT.get_or_init(|| {
        Bytes::from(serde_json::to_vec(&crate::openapi::openapi()).unwrap_or_default())
    });
    ([(header::CONTENT_TYPE, "application/json")], json.clone()).into_response()
}

/// The `/admin/v1` router. Merge it into the server's router beside `/kem/v1`:
///
/// ```ignore
/// router.merge(admin_router(api.clone(), AdminRuntime::new(store, store, store, dns, mail, env)))
/// ```
///
/// Every route but the OpenAPI document needs an admin's DPoP-bound access token; every write
/// also needs a step-up token (see `step_up`). It has no fallback, so merging keeps the main
/// router's.
pub fn admin_router<S, P, K, R, Sp, So, D, M>(
    api: Api<S, P, K>,
    runtime: AdminRuntime<R, Sp, So, D, M>,
) -> Router
where
    S: Store,
    P: Crypto,
    K: TokenSigner + Clone + 'static,
    R: AdminRepos,
    Sp: SpaceRepo + Clone + 'static,
    So: SsoRepos,
    D: TxtLookup + Clone + 'static,
    M: Mailer + Clone + 'static,
{
    macro_rules! h {
        ($name:ident) => {
            Env::<S, P, K, R, Sp, So, D, M>::$name
        };
    }
    let env = Env {
        api,
        rt: Arc::new(runtime),
    };
    Router::new()
        .route("/admin/v1/openapi.json", get(openapi_json))
        .route("/admin/v1/me", get(h!(me)))
        .route(
            "/admin/v1/step-up/password/start",
            post(h!(step_up_password_start)),
        )
        .route(
            "/admin/v1/step-up/password/finish",
            post(h!(step_up_password_finish)),
        )
        .route("/admin/v1/step-up/totp", post(h!(step_up_totp)))
        .route(
            "/admin/v1/step-up/passkey/options",
            post(h!(step_up_passkey_options)),
        )
        .route(
            "/admin/v1/step-up/passkey/finish",
            post(h!(step_up_passkey_finish)),
        )
        .route("/admin/v1/overview", get(h!(overview)))
        .route("/admin/v1/users", get(h!(users_list)))
        .route("/admin/v1/users/{id}", delete(h!(user_delete)))
        .route("/admin/v1/users/{id}/sign-out", post(h!(user_sign_out)))
        .route("/admin/v1/users/{id}/disable", post(h!(user_disable)))
        .route("/admin/v1/users/{id}/enable", post(h!(user_enable)))
        .route("/admin/v1/users/{id}/allow", post(h!(user_allow)))
        .route("/admin/v1/users/{id}/give-back", post(h!(user_give_back)))
        .route(
            "/admin/v1/users/{id}/cancel-erasure",
            post(h!(user_cancel_erasure)),
        )
        .route(
            "/admin/v1/users/{id}/reset-two-step",
            post(h!(user_reset_two_step)),
        )
        .route(
            "/admin/v1/invitations",
            get(h!(invites_list)).post(h!(invite_create)),
        )
        .route("/admin/v1/invitations/{id}", delete(h!(invite_revoke)))
        .route("/admin/v1/invitations/{id}/resend", post(h!(invite_resend)))
        .route("/admin/v1/spaces", get(h!(spaces_list)))
        .route("/admin/v1/spaces/{id}", get(h!(space_get)))
        .route("/admin/v1/spaces/{id}/owner", put(h!(space_change_owner)))
        .route(
            "/admin/v1/custom-fields",
            get(h!(custom_fields_list)).post(h!(custom_field_create)),
        )
        .route(
            "/admin/v1/custom-fields/allow-own",
            put(h!(custom_fields_allow_own)),
        )
        .route(
            "/admin/v1/custom-fields/{id}",
            put(h!(custom_field_update)).delete(h!(custom_field_delete)),
        )
        .route("/admin/v1/events", get(h!(events_list)))
        .route("/admin/v1/events.csv", get(h!(events_csv)))
        .route("/admin/v1/reports/accounts", get(h!(accounts_report)))
        .route("/admin/v1/reports/accounts.csv", get(h!(accounts_csv)))
        .route(
            "/admin/v1/settings",
            get(h!(settings_get)).put(h!(settings_put)),
        )
        .route("/admin/v1/sso", get(h!(sso_get)).put(h!(sso_put)))
        .route(
            "/admin/v1/sso/domains",
            get(h!(sso_domains)).post(h!(sso_domain_add)),
        )
        .route(
            "/admin/v1/sso/domains/{domain}",
            delete(h!(sso_domain_remove)),
        )
        .route(
            "/admin/v1/sso/domains/{domain}/verify",
            post(h!(sso_domain_verify)),
        )
        .route("/admin/v1/server-address", get(h!(server_address)))
        .route("/admin/v1/push-relay", get(h!(push_relay_get)))
        .route("/admin/v1/push-relay/enable", post(h!(push_relay_enable)))
        .route("/admin/v1/push-relay/disable", post(h!(push_relay_disable)))
        .route(
            "/admin/v1/compliance/requests",
            get(h!(compliance_list)).post(h!(compliance_log)),
        )
        .route(
            "/admin/v1/compliance/requests/{id}",
            axum::routing::patch(h!(compliance_update)),
        )
        .layer(middleware::from_fn_with_state(
            env.clone(),
            nonce_header::<S, P, K, R, Sp, So, D, M>,
        ))
        .with_state(env)
}
