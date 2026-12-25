//! Accounts and sign-in: prelogin, registration, OPAQUE login, the second step, refresh, TOTP.

use super::attempts;
use super::guard;
use super::new_device::announce;
use crate::dto::{
    EmailRequest, KdfDto, MethodsResponse, Opaque2LoginFinishRequest, Opaque2LoginStartRequest,
    Opaque2LoginStartResponse, Opaque2RegisterFinishRequest, Opaque2RegisterStartRequest,
    Opaque2RegisterStartResponse, OpaqueFinishRequest, OpaqueStartRequest, OpaqueStartResponse,
    PreloginResponse, RecoveryCodeRequest, RecoveryCodeResponse, RefreshRequest,
    RegisterFinishRequest, RegisterFinishResponse, RegisterStartRequest, RegisterStartResponse,
    SignInResponse, SsoOffer, TokenResponse, TotpConfirmRequest, TotpEnrolResponse,
    TwoFactorRequest, decode,
};
use crate::extract::{Authed, Body, ClientIp, Proof, RefreshProof, SecureConnection};
use crate::problem::{Problem, rate_limited};
use crate::ratelimit::ip_key;
use crate::replay::Full;
use crate::signlog::{signed_in_ids, token_ids};
use crate::state::{Api, Crypto, Store};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use kemlock_app::notices::{Notice, RecoveryCodeShownNotice};
use kemlock_app::ports::{Clock, TokenSigner, TwoFactorMethod, TwoFactorRepo, UserRepo};
use kemlock_app::sign_in::credential_id;
use kemlock_app::{
    AppError, OpaqueFinishInput, OpaqueStartInput, RegisterInput, RegisterStartInput,
    SecondStepInput, SignedIn, TokenPair, b64url,
};
use kemlock_crypto::hash;
use kemlock_domain::{Email, SetupError, UserId};

/// Registering with a setup grant makes the first admin, so it needs the same secure connection
/// the setup code did (HTTPS, or a browser on this machine). Ordinary sign-ups are not held to it.
fn require_secure_for_setup(setup_grant: Option<&str>, secure: bool) -> Result<(), Problem> {
    if setup_grant.is_some() && !secure {
        return Err(AppError::Setup(SetupError::InsecureContext).into());
    }
    Ok(())
}

/// Refuses an email longer than any address can be, before anything is keyed or stored by it.
fn check_email_len(email: &str) -> Result<(), Problem> {
    if email.len() > Email::MAX_LEN {
        return Err(Problem::bad_request("the email is too long"));
    }
    Ok(())
}

fn method_name(method: TwoFactorMethod) -> &'static str {
    method.as_str()
}

pub(super) fn token_response(tokens: &TokenPair, now: i64) -> TokenResponse {
    TokenResponse {
        token_type: "DPoP".to_owned(),
        access_token: tokens.access_token.clone(),
        expires_in: (tokens.access_expires_at.unix_timestamp() - now).max(0),
        refresh_token: tokens.refresh_token.clone(),
        refresh_expires_in: (tokens.refresh_expires_at.unix_timestamp() - now).max(0),
        user_id: tokens.user.0,
        device_id: tokens.device.0,
        admin: tokens.admin,
    }
}

impl<S: Store, P: Crypto, K: TokenSigner + Clone + 'static> Api<S, P, K> {
    /// `POST /kem/v1/auth/prelogin`: the KDF settings and salt for an email.
    pub(crate) async fn handle_prelogin(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        body: Body,
    ) -> Result<Json<PreloginResponse>, Problem> {
        // Its own bucket on the sign-in limit, per address: asking about many emails is how one finds
        // the accounts whose settings are not the default, and a person asks once per sign-in.
        guard(
            &api.limits.sign_in,
            &format!("prelogin:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: EmailRequest = body.json()?;
        let default_sk = u8::from(api.live.require_2skd());
        let active_epoch = api.crypto.active_epoch();
        // What an unknown email is said to use is what a real account does: clients register with
        // version 1, so any other answer would say the email has no account. It changes when
        // they register with another.
        let info = api
            .prelogin()
            .execute_with_protocol(&request.email, default_sk, active_epoch, 1)
            .await?;
        let (server_kx1_public, server_kx1_sig, oprf_suite) =
            match api.crypto.opaque2_server_key(info.opaque_epoch) {
                Some((pk, sig, suite)) => {
                    (Some(b64url::encode(&pk)), Some(b64url::encode(&sig)), suite)
                }
                None => (None, None, 1),
            };
        let server_identity_public = api
            .crypto
            .server_sig2_public()
            .map(|pk| b64url::encode(&pk));
        Ok(Json(PreloginResponse {
            kdf: KdfDto::from_params(&info.kdf),
            secret_key_version: info.secret_key_version,
            opaque_epoch: info.opaque_epoch,
            auth_protocol_version: info.auth_protocol_version,
            oprf_suite,
            server_kx1_public,
            server_kx1_sig,
            server_identity_public,
        }))
    }

    /// `POST /kem/v1/auth/methods`: the ways in for an email: the password, and `"sso"` when a
    /// provider is set up for the email's domain. The answer never depends on whether the account
    /// exists.
    pub(crate) async fn handle_methods(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        body: Body,
    ) -> Result<Json<MethodsResponse>, Problem> {
        // Each call reads the database, and needs no sign-in.
        guard(&api.limits.proof, &ip_key(ip), api.now())?;
        let request: EmailRequest = body.json()?;
        let mut methods = vec!["password".to_owned()];
        let sso = api
            .sign_in_methods()
            .sso_provider(&request.email)
            .await?
            .map(|provider_name| SsoOffer { provider_name });
        if sso.is_some() {
            methods.push("sso".to_owned());
        }
        Ok(Json(MethodsResponse { methods, sso }))
    }

    /// `POST /kem/v1/accounts/register/start`: OPAQUE registration, first message.
    pub(crate) async fn handle_register_start(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<Json<RegisterStartResponse>, Problem> {
        guard(&api.limits.register, &ip_key(ip), api.now())?;
        let request: RegisterStartRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        // Read before the start, so a change in between is refused at the finish.
        let opaque_epoch = api.crypto.active_epoch();
        let message = decode("request", &request.request)?;
        // The answer for an address that has an account tests one password of it.
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, ip)?;
        let response = api
            .register_for(&request.email, invitation.is_some())
            .start(RegisterStartInput {
                email: request.email,
                request: message,
                setup_grant: request.setup_grant,
            })
            .await;
        attempts::settle_guess(&api, &credential, ip, &response);
        let response = response?;
        Ok(Json(RegisterStartResponse {
            response: b64url::encode(&response),
            opaque_epoch,
        }))
    }

    /// `POST /kem/v1/accounts/register/finish`: stores the account. Rate limited per IP like the
    /// start, under a key of its own so a registration costs one try of each.
    pub(crate) async fn handle_register_finish(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<(StatusCode, Json<RegisterFinishResponse>), Problem> {
        guard(
            &api.limits.register,
            &format!("finish:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: RegisterFinishRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let invited = invitation.is_some();
        // "Verify the email of a new account": one made on a sign-up is held until the link mailed to
        // its address is opened. Not the first admin (made at setup), and not one that came by an
        // invitation, which was mailed to the address and so proved it. The hold is written in the
        // same transaction as the account, so there is no moment in which the account exists and
        // isn't held; the mail goes out afterwards, and a mail that fails leaves a held account whose
        // owner asks for a new link from the sign-in screen.
        let link = (api.live.signups_verify() && request.setup_grant.is_none() && !invited)
            .then(|| api.signup_verify().prepare());
        let address = Email::parse(&request.email).ok();
        let registered = api
            .register_for(&request.email, invited)
            .finish_with(
                RegisterInput {
                    user: UserId(request.user_id),
                    email: request.email,
                    name: request.name,
                    upload: decode("upload", &request.upload)?,
                    kdf: request.kdf.to_params()?,
                    public_bundle: decode("publicBundle", &request.public_bundle)?,
                    bundle_signature: decode("bundleSignature", &request.bundle_signature)?,
                    sealed_private_keys: decode("sealedPrivateKeys", &request.sealed_private_keys)?,
                    wrapped_root_key: decode("wrappedRootKey", &request.wrapped_root_key)?,
                    setup_grant: request.setup_grant,
                    secret_key_version: request.secret_key_version,
                    opaque_epoch: request.opaque_epoch,
                },
                link.as_ref().map(|link| link.hold),
            )
            .await?;
        let held = link.is_some();
        if let (Some(link), Some(address)) = (link, address) {
            api.signup_verify().mail(&address, link.token).await;
        }
        // The account exists: the invitation is spent. A failure here leaves it pending, which
        // can't let anyone register again (the address is taken), so it is only logged.
        if let Some(invitation) = invitation {
            invitation.consume().await;
        }
        Ok((
            StatusCode::CREATED,
            Json(RegisterFinishResponse {
                user_id: registered.user.0,
                admin: registered.admin,
                email_confirmation_required: held,
            }),
        ))
    }

    /// `POST /kem/v1/auth/opaque/start`: OPAQUE login, first message. Every password guess needs
    /// one of these, and only this: the answer already tells the client whether the password is
    /// right. So it is limited per IP, and counted per account and IP until a right password
    /// follows (10 in 15 minutes, then doubling delays). Never per account alone: anyone can start
    /// a login for any email, and would lock its owner out.
    pub(crate) async fn handle_opaque_start(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<OpaqueStartResponse>, Problem> {
        let request: OpaqueStartRequest = body.json()?;
        check_email_len(&request.email)?;
        guard(&api.limits.sign_in, &ip_key(proof.ip), api.now())?;
        let message = decode("request", &request.request)?;
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, proof.ip)?;
        // The login state is bound to the DPoP key that asks for it.
        let started = api
            .sign_in()
            .start(OpaqueStartInput {
                email: request.email,
                request: message,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_guess(&api, &credential, proof.ip, &started);
        let started = started?;
        Ok(Json(OpaqueStartResponse {
            response: b64url::encode(&started.response),
            login_state: b64url::encode(&started.login_state),
        }))
    }

    /// `POST /kem/v1/auth/opaque/finish`: OPAQUE login, last message, with a DPoP proof whose key
    /// the device and its tokens are bound to. A wrong password counts against the account as seen
    /// from the address that sent it (10 in 15 minutes, then doubling delays, reserved before the
    /// password is looked at), so a stranger sending wrong passwords for someone's email only
    /// locks themselves out; what all addresses add up to only slows the account by a few
    /// seconds, and a right password always gets in from an address that hasn't run out. A right
    /// one clears the counts.
    pub(crate) async fn handle_opaque_finish(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: OpaqueFinishRequest = body.json()?;
        check_email_len(&request.email)?;
        let login_state = decode("loginState", &request.login_state)?;
        let finalization = decode("finalization", &request.finalization)?;
        let device = request.device.into_info()?;
        let address = Email::parse(&request.email).ok();
        // Only a genuine, fresh login state for this very email gets as far as being counted or
        // remembered, so made-up ones, and ones made for another account, spend nobody's
        // attempts and take no room.
        api.sign_in()
            .check_login_state_v1_for(&login_state, &request.email)?;
        // A login state finishes once, whether the password was right or not, and is spent before
        // the request takes a place in the account's line: a replayed one costs nobody anything.
        match api.spend_open_state(proof.ip, &login_state, api.now()) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::bad_request("the login state was already used")),
            Err(Full) => return Err(Problem::overloaded()),
        }
        // Wrong passwords count per account and source address, reserved before the password is
        // looked at: the name comes from the request, so a count on the name alone would let
        // anyone lock the owner out.
        let attempt = attempts::begin_password_attempt(
            &api,
            "acct",
            &credential_id(&request.email),
            proof.ip,
        )
        .await?;
        let finished = api
            .sign_in()
            .finish(OpaqueFinishInput {
                email: request.email,
                login_state,
                finalization,
                device,
                jkt: proof.jkt,
            })
            .await;
        attempts::end_password_attempt(&api, &attempt, &finished);
        // The password was right but the address of a new account isn't confirmed: a new link is
        // mailed when one is due, so the person isn't left with a mail that ran out.
        if matches!(&finished, Err(AppError::EmailNotConfirmed))
            && let Some(address) = address
            && let Err(error) = api.signup_verify().resend(&address).await
        {
            tracing::warn!(%error, "couldn't send a new link to confirm an address");
        }
        api.log_attempt(api.attempt("password", None, &finished, proof.ip, signed_in_ids))
            .await;
        let signed_in = finished?;
        if let SignedIn::SecondStep(step) = &signed_in {
            // A challenge is sealed, not stored, so nothing counts the open ones: an account is
            // given only so many in a while, or whoever holds the password could pile them up
            // to guess codes on.
            let user = api.sign_in().challenge_user(&step.challenge)?;
            api.limits
                .challenges
                .check(&format!("challenges:{user}"), api.now())
                .map_err(rate_limited)?;
        }
        if let SignedIn::Tokens(tokens) = &signed_in {
            announce(&api, tokens, proof.ip).await;
        }
        let rekey_opaque_epoch = match &signed_in {
            SignedIn::Tokens(tokens) => api.sign_in().needed_opaque_rekey(tokens.user).await?,
            SignedIn::SecondStep(step) => {
                let u = api.sign_in().challenge_user(&step.challenge)?;
                api.sign_in().needed_opaque_rekey(u).await?
            }
        };
        Ok(Json(match signed_in {
            SignedIn::Tokens(tokens) => SignInResponse {
                status: "signed_in".to_owned(),
                tokens: Some(token_response(&tokens, api.now())),
                challenge: None,
                methods: None,
                rekey_opaque_epoch,
            },
            SignedIn::SecondStep(step) => SignInResponse {
                status: "two_factor_required".to_owned(),
                tokens: None,
                challenge: Some(b64url::encode(&step.challenge)),
                methods: Some(
                    step.methods
                        .into_iter()
                        .map(|m| method_name(m).to_owned())
                        .collect(),
                ),
                rekey_opaque_epoch,
            },
        }))
    }

    /// `POST /kem/v2/auth/register/start`: `opaque2` PQ registration, first message.
    pub(crate) async fn handle_opaque2_register_start(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<Json<Opaque2RegisterStartResponse>, Problem> {
        guard(&api.limits.register, &ip_key(ip), api.now())?;
        let request: Opaque2RegisterStartRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let wire_req = request.wire_request(api.crypto.active_epoch())?;
        // The answer for an address that has an account tests one password of it.
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, ip)?;
        let started = api
            .register_for(&request.email, invitation.is_some())
            .start_v2(RegisterStartInput {
                email: request.email,
                request: wire_req,
                setup_grant: request.setup_grant,
            })
            .await;
        attempts::settle_guess(&api, &credential, ip, &started);
        let (epoch, response) = started?;
        let encoded = b64url::encode(&response);
        Ok(Json(Opaque2RegisterStartResponse {
            epoch,
            sealed_oprf_resp: encoded.clone(),
            response: encoded,
        }))
    }

    /// `POST /kem/v2/auth/register/finish`: stores an `opaque2` (`authProtocolVersion = 2`) account.
    pub(crate) async fn handle_opaque2_register_finish(
        State(api): State<Self>,
        ClientIp(ip): ClientIp,
        SecureConnection(secure): SecureConnection,
        body: Body,
    ) -> Result<(StatusCode, Json<RegisterFinishResponse>), Problem> {
        guard(
            &api.limits.register,
            &format!("finish:{}", ip_key(ip)),
            api.now(),
        )?;
        let request: Opaque2RegisterFinishRequest = body.json()?;
        require_secure_for_setup(request.setup_grant.as_deref(), secure)?;
        let invitation = api
            .accept_invitation(&request.email, request.invite_token.as_deref())
            .await?;
        let invited = invitation.is_some();
        let upload = request.record_bytes()?;
        let link = (api.live.signups_verify() && request.setup_grant.is_none() && !invited)
            .then(|| api.signup_verify().prepare());
        let address = Email::parse(&request.email).ok();
        let registered = api
            .register_for(&request.email, invited)
            .finish_v2_with(
                RegisterInput {
                    user: UserId(request.user_id),
                    email: request.email,
                    name: request.name,
                    upload,
                    kdf: request.kdf.to_params()?,
                    public_bundle: decode("publicBundle", &request.public_bundle)?,
                    bundle_signature: decode("bundleSignature", &request.bundle_signature)?,
                    sealed_private_keys: decode("sealedPrivateKeys", &request.sealed_private_keys)?,
                    wrapped_root_key: decode("wrappedRootKey", &request.wrapped_root_key)?,
                    setup_grant: request.setup_grant,
                    secret_key_version: request.secret_key_version,
                    opaque_epoch: request.opaque_epoch,
                },
                link.as_ref().map(|link| link.hold),
            )
            .await?;
        let held = link.is_some();
        if let (Some(link), Some(address)) = (link, address) {
            api.signup_verify().mail(&address, link.token).await;
        }
        if let Some(invitation) = invitation {
            invitation.consume().await;
        }
        Ok((
            StatusCode::CREATED,
            Json(RegisterFinishResponse {
                user_id: registered.user.0,
                admin: registered.admin,
                email_confirmation_required: held,
            }),
        ))
    }

    /// `POST /kem/v2/auth/login/start`: `opaque2` 3-KEM PQ login, first message.
    pub(crate) async fn handle_opaque2_login_start(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<Opaque2LoginStartResponse>, Problem> {
        let request: Opaque2LoginStartRequest = body.json()?;
        check_email_len(&request.email)?;
        guard(&api.limits.sign_in, &ip_key(proof.ip), api.now())?;
        let wire_req = request.wire_request(api.crypto.active_epoch())?;
        let credential = credential_id(&request.email);
        attempts::begin_guess(&api, &credential, proof.ip)?;
        let started = api
            .sign_in()
            .start_v2(OpaqueStartInput {
                email: request.email,
                request: wire_req,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_guess(&api, &credential, proof.ip, &started);
        let started = started?;
        let resp = &started.response;
        if resp.len() != kemlock_crypto::opaque2::LOGIN_RESPONSE_LEN {
            return Err(AppError::Store("malformed opaque2 login response".to_owned()).into());
        }
        let server_nonce = b64url::encode(&resp[..32]);
        let ct_e = b64url::encode(&resp[32..1632]);
        let ct_c = b64url::encode(&resp[1632..3232]);
        let sealed_oprf_and_envelope = b64url::encode(&resp[3232..3544]);
        let server_mac = b64url::encode(&resp[3544..3608]);
        let state_b64 = b64url::encode(&started.login_state);
        Ok(Json(Opaque2LoginStartResponse {
            login_state_token: state_b64.clone(),
            login_state: state_b64,
            server_nonce,
            ct_e,
            ct_c,
            sealed_oprf_and_envelope,
            server_mac,
            response: b64url::encode(resp),
        }))
    }

    /// `POST /kem/v2/auth/login/finish`: `opaque2` 3-KEM PQ login, final message.
    pub(crate) async fn handle_opaque2_login_finish(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<SignInResponse>, Problem> {
        let request: Opaque2LoginFinishRequest = body.json()?;
        check_email_len(&request.email)?;
        let login_state = request.state_bytes()?;
        let finalization = request.mac_bytes()?;
        let device = request.device.into_info()?;
        let address = Email::parse(&request.email).ok();
        api.sign_in()
            .check_login_state_v2_for(&login_state, &request.email)?;
        match api.spend_open_state(proof.ip, &login_state, api.now()) {
            Ok(true) => {}
            Ok(false) => return Err(Problem::bad_request("the login state was already used")),
            Err(Full) => return Err(Problem::overloaded()),
        }
        let attempt = attempts::begin_password_attempt(
            &api,
            "acct",
            &credential_id(&request.email),
            proof.ip,
        )
        .await?;
        let finished = api
            .sign_in()
            .finish_v2(OpaqueFinishInput {
                email: request.email,
                login_state,
                finalization,
                device,
                jkt: proof.jkt,
            })
            .await;
        attempts::end_password_attempt(&api, &attempt, &finished);
        if matches!(&finished, Err(AppError::EmailNotConfirmed))
            && let Some(address) = address
            && let Err(error) = api.signup_verify().resend(&address).await
        {
            tracing::warn!(%error, "couldn't send a new link to confirm an address");
        }
        api.log_attempt(api.attempt("password", None, &finished, proof.ip, signed_in_ids))
            .await;
        let signed_in = finished?;
        if let SignedIn::SecondStep(step) = &signed_in {
            let user = api.sign_in().challenge_user(&step.challenge)?;
            api.limits
                .challenges
                .check(&format!("challenges:{user}"), api.now())
                .map_err(rate_limited)?;
        }
        if let SignedIn::Tokens(tokens) = &signed_in {
            announce(&api, tokens, proof.ip).await;
        }
        let rekey_opaque_epoch = match &signed_in {
            SignedIn::Tokens(tokens) => api.sign_in().needed_opaque_rekey(tokens.user).await?,
            SignedIn::SecondStep(step) => {
                let u = api.sign_in().challenge_user(&step.challenge)?;
                api.sign_in().needed_opaque_rekey(u).await?
            }
        };
        Ok(Json(match signed_in {
            SignedIn::Tokens(tokens) => SignInResponse {
                status: "signed_in".to_owned(),
                tokens: Some(token_response(&tokens, api.now())),
                challenge: None,
                methods: None,
                rekey_opaque_epoch,
            },
            SignedIn::SecondStep(step) => SignInResponse {
                status: "two_factor_required".to_owned(),
                tokens: None,
                challenge: Some(b64url::encode(&step.challenge)),
                methods: Some(
                    step.methods
                        .into_iter()
                        .map(|m| method_name(m).to_owned())
                        .collect(),
                ),
                rekey_opaque_epoch,
            },
        }))
    }

    /// `POST /kem/v1/auth/two-factor`: the second step, with the same DPoP key as the first.
    /// Limited per IP, per challenge and per account: a wrong code counts against the account
    /// (5 in 15 minutes, then doubling delays) however many challenges or addresses it uses.
    pub(crate) async fn handle_two_factor(
        State(api): State<Self>,
        proof: Proof,
        body: Body,
    ) -> Result<Json<TokenResponse>, Problem> {
        let request: TwoFactorRequest = body.json()?;
        let challenge = decode("challenge", &request.challenge)?;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(proof.ip), now)?;
        let digest = hash::sha256(&challenge);
        guard(
            &api.limits.sign_in,
            &format!("challenge:{}", b64url::encode(&digest[..12])),
            now,
        )?;
        let method = match request.method.as_str() {
            "totp" => TwoFactorMethod::Totp,
            _ => return Err(Problem::bad_request("method must be \"totp\"")),
        };
        // A genuine, fresh challenge names the account its codes count against. The attempt is
        // reserved before the code is looked at, so parallel guesses can't all get past the limit.
        let user = api.sign_in().challenge_user(&challenge)?;
        attempts::reserve_second_step(&api, user, now).await?;
        let finished = api
            .sign_in()
            .second_step(SecondStepInput {
                challenge,
                method,
                code: request.code,
                jkt: proof.jkt,
            })
            .await;
        attempts::settle_second_step(&api, user, &finished).await;
        api.log_attempt(api.attempt("two-factor", Some(user), &finished, proof.ip, token_ids))
            .await;
        let tokens = finished?;
        announce(&api, &tokens, proof.ip).await;
        Ok(Json(token_response(&tokens, now)))
    }

    /// `POST /kem/v1/auth/token`: refresh. The refresh token rotates at every use. The proof is
    /// remembered only once the refresh token has worked, so proofs that lead nowhere take no
    /// room in the replay sets and can't be used to fill them.
    pub(crate) async fn handle_token(
        State(api): State<Self>,
        proof: RefreshProof,
        body: Body,
    ) -> Result<Json<TokenResponse>, Problem> {
        let request: RefreshRequest = body.json()?;
        if request.grant_type != "refresh_token" {
            return Err(Problem::bad_request("grantType must be \"refresh_token\""));
        }
        let refreshed = api
            .refresh()
            .execute(&request.refresh_token, &proof.jkt)
            .await;
        if let Ok(tokens) = &refreshed {
            // A proof raced to the same end is refused here, and the refresh token's rotation
            // already decides which of two refreshes with one token wins. It counts against the
            // refreshed account's share of the set, as a request's proof does (`extract.rs`), so
            // no number of devices can fill it for everybody else.
            let _ = api.dpop.record_for_account(
                &proof.pending,
                format!("user:{}", tokens.user).as_bytes(),
                api.now(),
            );
        }
        api.log_attempt(api.attempt("refresh", None, &refreshed, proof.ip, token_ids))
            .await;
        let tokens = refreshed?;
        Ok(Json(token_response(&tokens, api.now())))
    }

    /// `POST /kem/v1/account/two-factor/totp`: starts a TOTP enrolment.
    pub(crate) async fn handle_totp_enrol(
        State(api): State<Self>,
        authed: Authed,
    ) -> Result<Json<TotpEnrolResponse>, Problem> {
        let enrolment = api.enrol_totp().execute(authed.actor.user).await?;
        Ok(Json(TotpEnrolResponse {
            secret: enrolment.secret,
            uri: enrolment.uri,
        }))
    }

    /// `POST /kem/v1/account/two-factor/totp/confirm`: enables it with a code from the app.
    pub(crate) async fn handle_totp_confirm(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<StatusCode, Problem> {
        let request: TotpConfirmRequest = body.json()?;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(
            &api.limits.sign_in,
            &format!("totp:{}", authed.actor.user),
            now,
        )?;
        // Replacing a method that is on is refused before checking the code or spending a proof.
        super::two_step::refuse_if_on(&api, authed.actor.user, TwoFactorMethod::Totp).await?;
        // Check the code first so a wrong entry leaves the fresh proof usable on retry.
        let confirm = api.confirm_totp();
        let checked = confirm
            .check(authed.actor.user, &request.code)
            .await
            .map_err(Problem::from_code_check)?;
        // Beside another second step that is on, the recovery code proves it is the owner.
        super::two_step::require_proof_to_add_via_api(
            &api,
            &authed,
            authed.actor.user,
            Some(TwoFactorMethod::Totp),
            super::two_step::Adding::SecondStep,
            request.proof.as_ref(),
        )
        .await?;
        // The first second step an account turns on gives it a recovery code;
        // a code made before then (with the master password alone) is replaced.
        api.recovery_codes()
            .ensure_for_first_step(authed.actor.user)
            .await?;
        confirm.enable(checked).await?;
        super::two_step::announce_change(&api, &authed, "totp", true).await;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `DELETE /kem/v1/account/two-factor/totp`: turns the authenticator app off, with a fresh
    /// proof of the owner (a code, the recovery code, a mailed code, a security key or the master
    /// password) as the other methods take.
    pub(crate) async fn handle_totp_off(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<StatusCode, Problem> {
        let request: super::two_step::ProofRequest = body.json()?;
        let user = authed.actor.user;
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(&api.limits.sign_in, &format!("totp:{user}"), now)?;
        // Nothing to turn off is said before the proof is spent.
        let on = TwoFactorRepo::list(&api.store, user)
            .await
            .map_err(AppError::from)?
            .into_iter()
            .any(|row| row.method == TwoFactorMethod::Totp && row.enabled);
        if !on {
            return Err(AppError::NotFound.into());
        }
        super::two_step::require_proof_via_api(&api, &authed, user, &request.proof, true).await?;
        TwoFactorRepo::remove(&api.store, user, TwoFactorMethod::Totp)
            .await
            .map_err(AppError::from)?;
        super::two_step::announce_change(&api, &authed, "totp", false).await;
        Ok(StatusCode::NO_CONTENT)
    }

    /// `POST /kem/v1/account/two-factor/recovery-code`: the account's recovery code, for a signed-in
    /// device that proves it is the owner with a fresh proof that is not the recovery code (it
    /// proves removals and additions, so a session alone must not be able to read it): a code, a
    /// security key's answer or the master password, which is how an account with no mail and no
    /// second step proves it. An account with no code gets one made after the proof checks, so an
    /// owner can always have one.
    pub(crate) async fn handle_recovery_code(
        State(api): State<Self>,
        authed: Authed,
        body: Body,
    ) -> Result<Json<RecoveryCodeResponse>, Problem> {
        let request: RecoveryCodeRequest = if body.0.is_empty() {
            RecoveryCodeRequest::default()
        } else {
            body.json()?
        };
        let now = api.now();
        guard(&api.limits.sign_in, &ip_key(authed.ip), now)?;
        guard(
            &api.limits.sign_in,
            &format!("recovery-code:{}", authed.actor.user),
            now,
        )?;
        super::two_step::require_proof_for_recovery_code(
            &api,
            &authed,
            authed.actor.user,
            request.proof.as_ref(),
        )
        .await?;
        let mut code = api.recovery_codes().show(authed.actor.user).await?;
        let mut action = "account.recovery_code_shown";
        if code.is_none() {
            api.recovery_codes().ensure(authed.actor.user).await?;
            code = api.recovery_codes().show(authed.actor.user).await?;
            action = "account.recovery_code_made";
        }
        // The code is a proof that works without the owner's second step, so a read of it is on
        // the log, and the owner is mailed. A mail that can't be sent never fails the call.
        let sessions = api.sessions();
        sessions
            .record(action, authed.actor.user, Some(authed.actor.device))
            .await;
        if let Ok(Some(user)) = UserRepo::by_id(&api.store, authed.actor.user).await {
            api.hub
                .notices()
                .send(Notice::RecoveryCodeShown(RecoveryCodeShownNotice {
                    to: user.email,
                    at: Clock::now(&sessions.env),
                    made: action == "account.recovery_code_made",
                }))
                .await;
        }
        Ok(Json(RecoveryCodeResponse { code }))
    }
}
