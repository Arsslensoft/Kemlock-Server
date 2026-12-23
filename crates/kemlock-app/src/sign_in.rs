//! Sign in: OPAQUE login (two messages), an optional second step, then a device and tokens.
//!
//! The server keeps no login state. The OPAQUE state goes to the client sealed under `server.key`
//! (purpose `"opaque-login"`) with a 5-minute expiry, and comes back with the client's last
//! message. The same trick carries the account between the password and a second step (purpose
//! `"two-factor-challenge"`), bound to the DPoP key that passed the password.

use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{
    DeviceRepo, EventLog, PasswordAuth, SecretSeal, TokenRepo, TokenSigner, Totp, TwoFactor,
    TwoFactorMethod, TwoFactorRepo, UserRepo, Zeroizing,
};
use crate::privacy::ensure_not_pending;
use crate::sealed::{
    Challenge, LoginState, NO_ACCOUNT_MARK, PURPOSE_CHALLENGE, PURPOSE_LOGIN, PURPOSE_LOGIN_V2,
    PURPOSE_TOTP, account_mark, open_bound, seal_bound,
};
use crate::session::{DeviceInfo, Sessions, TokenPair};
use crate::sso::{MembershipFacts, RequireSso, SignInMethod};
use crate::two_step::StepFilter;
use kemlock_domain::{Device, DeviceKind, Email, User, UserId};
use subtle::ConstantTimeEq;

#[derive(Debug)]
/// `sso` is the Require SSO check: an account that a space requires to use single sign-on gets no
/// tokens here, once its password has proved to be right.
pub struct SignIn<U, D, T, F, P, S, O, K, E, V, M> {
    pub users: U,
    pub two_factor: F,
    pub auth: P,
    pub seal: S,
    pub totp: O,
    pub sessions: Sessions<D, T, K, E, V, F>,
    pub sso: RequireSso<M>,
    /// Which of an account's two-step methods the answer lists: the ones this server can answer.
    pub steps: StepFilter,
}

#[derive(Clone, Debug)]
pub struct OpaqueStartInput {
    pub email: String,
    /// OPAQUE's `CredentialRequest`.
    pub request: Vec<u8>,
    /// The thumbprint of the DPoP key that signed this request. The login state is bound to it:
    /// only the same key can finish the login.
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueStarted {
    /// OPAQUE's `CredentialResponse`, for the client.
    pub response: Vec<u8>,
    /// The sealed server state; the client sends it back unread with its last message.
    pub login_state: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct OpaqueFinishInput {
    pub email: String,
    pub login_state: Vec<u8>,
    /// OPAQUE's `CredentialFinalization`.
    pub finalization: Vec<u8>,
    pub device: DeviceInfo,
    /// The thumbprint of the DPoP key that signed this request.
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecondStep {
    /// A sealed challenge to send back with the code.
    pub challenge: Vec<u8>,
    pub methods: Vec<TwoFactorMethod>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedIn {
    Tokens(TokenPair),
    SecondStep(SecondStep),
}

#[derive(Clone, Debug)]
pub struct SecondStepInput {
    pub challenge: Vec<u8>,
    pub method: TwoFactorMethod,
    pub code: String,
    /// The thumbprint of the DPoP key that signed this request; must be the one that passed the
    /// password.
    pub jkt: String,
}

/// The credential identifier OPAQUE binds: the email, trimmed and lower-cased.
pub fn credential_id(email: &str) -> String {
    email.trim().to_lowercase()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl<U, D, T, F, P, S, O, K, E, V, M> SignIn<U, D, T, F, P, S, O, K, E, V, M>
where
    U: UserRepo,
    D: DeviceRepo,
    T: TokenRepo,
    F: TwoFactorRepo,
    P: PasswordAuth,
    S: SecretSeal,
    O: Totp,
    K: TokenSigner,
    E: Platform,
    V: EventLog,
    M: MembershipFacts,
{
    /// OPAQUE login, first message. An unknown email gets a response that looks real.
    pub async fn start(&self, input: OpaqueStartInput) -> Result<OpaqueStarted, AppError> {
        if input.email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let credential = credential_id(&input.email);
        let user = match Email::parse(&input.email) {
            Ok(email) => self.users.by_email(&email).await?,
            Err(_) => None,
        };
        let (record, epoch) = match &user {
            Some(u) => {
                let res = self.users.resilience(u.id).await?;
                // Anti-downgrade: an `opaque2` account cannot sign in over `opaque1`; evaluate the
                // dummy path (`record = None`) so no account or protocol state leaks before finish.
                let rec = if res.auth_protocol_version == 1 {
                    u.opaque_record.as_deref()
                } else {
                    None
                };
                (rec, res.opaque_epoch)
            }
            None => (None, self.auth.active_epoch()),
        };
        let account = user.as_ref().map_or(NO_ACCOUNT_MARK, account_mark);
        let (state, response) =
            self.auth
                .login_start_at(epoch, credential.as_bytes(), record, &input.request)?;
        let expires_at =
            (self.sessions.env.now() + self.sessions.config.challenge_ttl).unix_timestamp();
        let login_state = self.seal.seal(
            PURPOSE_LOGIN,
            &LoginState {
                expires_at,
                credential_id: credential,
                jkt: input.jkt,
                account,
                opaque: Zeroizing::new(state),
            }
            .encode(),
        );
        Ok(OpaqueStarted {
            response,
            login_state,
        })
    }

    /// `opaque2` 3-KEM PQ login, first message (`POST /kem/v2/auth/login/start`).
    /// Unknown emails and `opaque1` accounts run the deterministic `fake_record_seed` dummy path.
    pub async fn start_v2(&self, input: OpaqueStartInput) -> Result<OpaqueStarted, AppError> {
        if input.email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        let credential = credential_id(&input.email);
        let req_epoch = input
            .request
            .get(..4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        let fallback_epoch = if req_epoch > 0 && self.auth.opaque2_has_epoch(req_epoch) {
            req_epoch
        } else {
            self.auth.active_epoch()
        };
        let user = match Email::parse(&input.email) {
            Ok(email) => self.users.by_email(&email).await?,
            Err(_) => None,
        };
        let (record, epoch) = match &user {
            Some(u) => {
                let res = self.users.resilience(u.id).await?;
                if res.auth_protocol_version == 2 {
                    (u.opaque_record.as_deref(), res.opaque_epoch)
                } else {
                    (None, fallback_epoch)
                }
            }
            None => (None, fallback_epoch),
        };
        let account = user.as_ref().map_or(NO_ACCOUNT_MARK, account_mark);
        let (state, response) = self.auth.opaque2_login_start_at(
            epoch,
            credential.as_bytes(),
            record,
            &input.request,
        )?;
        let expires_at =
            (self.sessions.env.now() + self.sessions.config.challenge_ttl).unix_timestamp();
        let login_state = self.seal.seal(
            PURPOSE_LOGIN_V2,
            &LoginState {
                expires_at,
                credential_id: credential,
                jkt: input.jkt,
                account,
                opaque: Zeroizing::new(state),
            }
            .encode(),
        );
        Ok(OpaqueStarted {
            response,
            login_state,
        })
    }

    /// OPAQUE login, last message. Tokens on success, or a second step the account requires.
    pub async fn finish(&self, input: OpaqueFinishInput) -> Result<SignedIn, AppError> {
        self.finish_protocol(input, 1).await
    }

    /// `opaque2` PQ login, last message (`POST /kem/v2/auth/login/finish`).
    pub async fn finish_v2(&self, input: OpaqueFinishInput) -> Result<SignedIn, AppError> {
        self.finish_protocol(input, 2).await
    }

    async fn finish_protocol(
        &self,
        input: OpaqueFinishInput,
        protocol: u8,
    ) -> Result<SignedIn, AppError> {
        let purpose = if protocol == 2 {
            PURPOSE_LOGIN_V2
        } else {
            PURPOSE_LOGIN
        };
        let state = self.open_login_state_with(&input.login_state, purpose)?;
        if !constant_time_eq(&state.credential_id, &credential_id(&input.email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        // A login state is bound to the DPoP key that asked for it: a state captured from one
        // device is no use to another key.
        if !constant_time_eq(&state.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        if protocol == 2 {
            self.auth
                .opaque2_login_finish(&state.opaque, &input.finalization)
                .map_err(|_| AppError::Unauthorized)?;
        } else {
            self.auth
                .login_finish(&state.opaque, &input.finalization)
                .map_err(|_| AppError::Unauthorized)?;
        }
        let email = Email::parse(&input.email).map_err(|_| AppError::Unauthorized)?;
        let user = self
            .users
            .by_email(&email)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let resilience = self.users.resilience(user.id).await?;
        if resilience.auth_protocol_version.max(1) != protocol {
            return Err(AppError::Unauthorized);
        }
        // The password proved is the one the login was started with: it, or the account's
        // sessions, may have been replaced since.
        if state.account != account_mark(&user) {
            return Err(AppError::Unauthorized);
        }
        // Also only now: an account that is disabled says so to whoever holds its password, and
        // to nobody else.
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        // Said only to whoever proved the password: a new account whose address isn't confirmed.
        if self.sessions.config.signups_verify && self.users.email_unconfirmed(user.id).await? {
            return Err(AppError::EmailNotConfirmed);
        }
        ensure_not_pending(&self.users, user.id).await?;
        // Only now, with the password proved: the answer never tells a stranger which accounts
        // a space has locked to single sign-on.
        self.sso.check(&user, SignInMethod::Password).await?;
        if input.device.kind == DeviceKind::KemlockWeb
            && (!self.sessions.config.allow_web_vault || !resilience.allow_web_vault)
        {
            return Err(AppError::WebVaultDisabled);
        }

        // Any method that is on makes a second step, even one this server can't answer (email with
        // no mailer, say): the list then comes out empty, and the recovery code is the way in.
        let rows: Vec<TwoFactor> = self
            .two_factor
            .list(user.id)
            .await?
            .into_iter()
            .filter(|t| t.enabled)
            .collect();
        if rows.is_empty() {
            let device = self
                .sessions
                .register_device(user.id, &input.device, &input.jkt)
                .await?;
            return self
                .complete(&user, device, &input.jkt)
                .await
                .map(SignedIn::Tokens);
        }

        // The device is registered only after the second step, so a stolen password alone
        // leaves no trace on the account's device list.
        let id = input.device.resolve(&self.sessions.env);
        let methods = self.steps.methods(&self.seal, &rows);
        let ttl = self
            .steps
            .challenge_ttl(&methods, self.sessions.config.challenge_ttl);
        let challenge = Challenge {
            expires_at: (self.sessions.env.now() + ttl).unix_timestamp(),
            user: user.id,
            device: id,
            device_name: input.device.name,
            device_kind: input.device.kind,
            jkt: input.jkt,
            stamp: user.security_stamp,
            via_sso: false,
            sso: None,
        };
        Ok(SignedIn::SecondStep(SecondStep {
            challenge: self.seal.seal(PURPOSE_CHALLENGE, &challenge.encode()),
            methods,
        }))
    }

    /// The account a two-step challenge is for, if the challenge is genuine and fresh. The API
    /// uses it to count second-step failures per account before the code is looked at.
    pub fn challenge_user(&self, challenge: &[u8]) -> Result<UserId, AppError> {
        Ok(self.open_challenge(challenge)?.user)
    }

    /// What every finish of a second step must pass before its answer is looked at, whichever
    /// method it is: the account still exists, is not disabled, is not waiting out an erasure,
    /// and, for a challenge a password's first step made, no space it is an ordinary member of
    /// has turned Require SSO on since (the second step of an SSO sign-in is not held to it).
    /// [`SignIn::second_step`] runs the same checks for the authenticator app.
    pub async fn check_second_step_allowed(&self, challenge: &[u8]) -> Result<(), AppError> {
        let challenge = self.open_challenge(challenge)?;
        let user = self
            .users
            .by_id(challenge.user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        challenge.require_current(&user)?;
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        ensure_not_pending(&self.users, user.id).await?;
        if !challenge.via_sso {
            self.sso.check(&user, SignInMethod::Password).await?;
        }
        if challenge.device_kind == DeviceKind::KemlockWeb {
            let resilience = self.users.resilience(user.id).await?;
            if !self.sessions.config.allow_web_vault || !resilience.allow_web_vault {
                return Err(AppError::WebVaultDisabled);
            }
        }
        Ok(())
    }

    /// Returns `Some(active_epoch)` when `user` has an OPAQUE record registered under an older
    /// OPRF epoch than the server's active epoch, prompting lazy client re-registration.
    pub async fn needed_opaque_rekey(&self, user: UserId) -> Result<Option<u32>, AppError> {
        let Some(account) = self.users.by_id(user).await? else {
            return Ok(None);
        };
        if account.opaque_record.is_none() {
            return Ok(None);
        }
        let resilience = self.users.resilience(user).await?;
        let active = self.auth.active_epoch();
        Ok((resilience.opaque_epoch != active).then_some(active))
    }

    fn open_challenge(&self, challenge: &[u8]) -> Result<Challenge, AppError> {
        let plain = self
            .seal
            .open(PURPOSE_CHALLENGE, challenge)
            .map_err(|_| AppError::Invalid("the challenge is invalid"))?;
        let challenge =
            Challenge::decode(&plain).ok_or(AppError::Invalid("the challenge is invalid"))?;
        if self.sessions.env.now().unix_timestamp() >= challenge.expires_at {
            return Err(AppError::ChallengeExpired);
        }
        Ok(challenge)
    }

    /// The second step: a code for one of the account's enabled methods.
    pub async fn second_step(&self, input: SecondStepInput) -> Result<TokenPair, AppError> {
        let challenge = self.open_challenge(&input.challenge)?;
        let now = self.sessions.env.now();
        if !constant_time_eq(&challenge.jkt, &input.jkt) {
            return Err(AppError::Unauthorized);
        }
        let user = self
            .users
            .by_id(challenge.user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        challenge.require_current(&user)?;
        // The password was proved with the challenge, so saying why is safe; an account disabled
        // since then gets no code looked at.
        if self.users.account_disabled(user.id).await? {
            return Err(AppError::AccountDisabled);
        }
        ensure_not_pending(&self.users, user.id).await?;
        // The second step of an SSO sign-in is not a way round Require SSO: only a password's is
        // held to it.
        let first_step = if challenge.via_sso {
            SignInMethod::Sso
        } else {
            SignInMethod::Password
        };
        self.sso.check(&user, first_step).await?;
        if challenge.device_kind == DeviceKind::KemlockWeb {
            let resilience = self.users.resilience(user.id).await?;
            if !self.sessions.config.allow_web_vault || !resilience.allow_web_vault {
                return Err(AppError::WebVaultDisabled);
            }
        }
        let factor = self
            .two_factor
            .list(user.id)
            .await?
            .into_iter()
            .find(|t| t.enabled && t.method == input.method)
            .ok_or(AppError::Unauthorized)?;
        match factor.method {
            TwoFactorMethod::Totp => {
                let opened = open_bound(&self.seal, PURPOSE_TOTP, user.id, &factor.sealed_secret)
                    .map_err(|_| {
                    AppError::Store("a stored TOTP secret doesn't open".to_owned())
                })?;
                let step = self
                    .totp
                    .verify_step(&opened.value, input.code.trim(), now)
                    .ok_or(AppError::Unauthorized)?;
                // The same step can be accepted once: a code seen over a shoulder or in a
                // proxy log is useless for the rest of its window.
                if !self.two_factor.accept_totp_step(user.id, step).await? {
                    return Err(AppError::Unauthorized);
                }
                if opened.legacy {
                    // Stored before secrets were bound to accounts: sealed again, bound, while the
                    // row still holds what was read (an enrolment removed or replaced meanwhile is
                    // not undone). Failing to write it back loses nothing, the next sign-in tries
                    // again.
                    let bound = TwoFactor {
                        sealed_secret: seal_bound(&self.seal, PURPOSE_TOTP, user.id, &opened.value),
                        ..factor.clone()
                    };
                    if let Err(error) = self
                        .two_factor
                        .replace_if_sealed(&factor.sealed_secret, &bound)
                        .await
                    {
                        tracing::warn!(%error, "couldn't seal a TOTP secret to its account");
                    }
                }
            }
            // These have their own calls: a security key answers a challenge of its own
            // (`SecurityKeyStep`), and an emailed code needs the mailer or
            // an outside service (`TwoStepSignIn`).
            TwoFactorMethod::WebAuthn
            | TwoFactorMethod::Email
            | TwoFactorMethod::YubiKey
            | TwoFactorMethod::Duo => {
                return Err(AppError::Invalid(
                    "this method is answered at its own endpoint",
                ));
            }
        }
        let device = self
            .sessions
            .register_device(
                user.id,
                &DeviceInfo {
                    id: Some(challenge.device),
                    name: challenge.device_name,
                    kind: challenge.device_kind,
                },
                &input.jkt,
            )
            .await?;
        self.sessions
            .start_sso_session(challenge.sso.as_ref(), user.id, &device)
            .await?;
        self.complete(&user, device, &input.jkt).await
    }

    /// Whether `sealed` is a genuine, unexpired login state. The API checks this before it
    /// remembers the state as used, so made-up states take no room in that memory.
    pub fn check_login_state(&self, sealed: &[u8]) -> Result<(), AppError> {
        self.open_login_state(sealed).map(|_| ())
    }

    /// [`SignIn::check_login_state`], and the state must be the one started for `email`. The API
    /// checks this before it counts a try against the account, so a state made for another
    /// account (or for nobody) spends nobody's attempts.
    pub fn check_login_state_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state(sealed)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    /// Checks a `v1` (`opaque1`) login state specifically for `email`.
    pub fn check_login_state_v1_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state_with(sealed, PURPOSE_LOGIN)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    /// Checks a `v2` (`opaque2`) login state specifically for `email`.
    pub fn check_login_state_v2_for(&self, sealed: &[u8], email: &str) -> Result<(), AppError> {
        let state = self.open_login_state_with(sealed, PURPOSE_LOGIN_V2)?;
        if !constant_time_eq(&state.credential_id, &credential_id(email)) {
            return Err(AppError::Invalid(
                "the login state belongs to another email",
            ));
        }
        Ok(())
    }

    fn open_login_state(&self, sealed: &[u8]) -> Result<LoginState, AppError> {
        self.open_login_state_with(sealed, PURPOSE_LOGIN)
            .or_else(|_| self.open_login_state_with(sealed, PURPOSE_LOGIN_V2))
    }

    fn open_login_state_with(&self, sealed: &[u8], purpose: &str) -> Result<LoginState, AppError> {
        let plain = self
            .seal
            .open(purpose, sealed)
            .map_err(|_| AppError::Invalid("the login state is invalid"))?;
        let state =
            LoginState::decode(&plain).ok_or(AppError::Invalid("the login state is invalid"))?;
        if self.sessions.env.now().unix_timestamp() >= state.expires_at {
            return Err(AppError::Invalid("the login has expired"));
        }
        Ok(state)
    }

    async fn complete(
        &self,
        user: &User,
        device: Device,
        jkt: &str,
    ) -> Result<TokenPair, AppError> {
        let tokens = self.sessions.issue(user, &device, jkt, None).await?;
        self.sessions
            .record("auth.sign_in", user.id, Some(device.id))
            .await;
        Ok(tokens)
    }
}
