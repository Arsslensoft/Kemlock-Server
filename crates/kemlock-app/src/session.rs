//! Devices and tokens: what `sign_in` and `refresh` share. A device is registered or updated with
//! its DPoP key thumbprint, then an access token (10 minutes, bound to that key) and a refresh
//! token (30 days, random, stored as its SHA-256) are issued.

use crate::authenticate::is_effective_admin;
use crate::b64url;
use crate::config::AuthConfig;
use crate::error::AppError;
use crate::platform::{Platform, random_uuid};
use crate::ports::{
    AccessClaims, DeviceRepo, Event, EventLog, RefreshToken, StoreError, TokenRepo, TokenSigner,
    TwoFactorRepo, UserRepo,
};
use kemlock_domain::{Device, DeviceId, DeviceKind, User, UserId};
use time::OffsetDateTime;
use uuid::Uuid;

/// What a client says about the device it signs in from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The id the device kept from an earlier sign-in; `None` on the first.
    pub id: Option<DeviceId>,
    pub name: String,
    pub kind: DeviceKind,
}

impl DeviceInfo {
    /// The id this device has: the id it kept, else a new random one.
    pub fn resolve<E: Platform>(&self, env: &E) -> DeviceId {
        self.id.unwrap_or_else(|| DeviceId(random_uuid(env)))
    }
}

/// A rotation the new tokens continue: the family of the refresh token that was just used, when
/// the sign-in that family descends from happened, and the token's successor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Continued {
    pub family: Uuid,
    pub signed_in_at: OffsetDateTime,
    /// The refresh token to issue. The same one may be issued again, see `Refresh`.
    pub token: [u8; 32],
}

impl std::fmt::Debug for Continued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the token.
        f.debug_struct("Continued")
            .field("family", &self.family)
            .field("signed_in_at", &self.signed_in_at)
            .finish_non_exhaustive()
    }
}

/// A signed-in session: the tokens and who they are for.
#[derive(Clone, PartialEq, Eq)]
pub struct TokenPair {
    pub access_token: String,
    pub access_expires_at: OffsetDateTime,
    /// The refresh token as sent to the client (unpadded base64url of 32 random bytes).
    pub refresh_token: String,
    pub refresh_expires_at: OffsetDateTime,
    pub user: UserId,
    pub device: DeviceId,
    pub admin: bool,
}

impl std::fmt::Debug for TokenPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenPair")
            .field("user", &self.user)
            .field("device", &self.device)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Sessions<D, T, K, E, V, F> {
    pub devices: D,
    pub tokens: T,
    pub signer: K,
    pub env: E,
    pub events: V,
    /// Read to tell whether an admin has the two-step method that admin access needs.
    pub two_factor: F,
    pub config: AuthConfig,
}

impl<D: DeviceRepo, T: TokenRepo, K: TokenSigner, E: Platform, V: EventLog, F: TwoFactorRepo>
    Sessions<D, T, K, E, V, F>
{
    /// Refuses the sign-in of a web vault (`kind` is `KemlockWeb`) when the server or the account
    /// has turned the web vault off. Every way of signing in asks it before it registers a
    /// device: the password, a passkey, an approval from another device and single sign-on alike,
    /// or the account's switch would stop only the password.
    pub async fn ensure_web_vault<U: UserRepo>(
        &self,
        users: &U,
        user: UserId,
        kind: DeviceKind,
    ) -> Result<(), AppError> {
        if kind != DeviceKind::KemlockWeb {
            return Ok(());
        }
        let resilience = users.resilience(user).await?;
        if !self.config.allow_web_vault || !resilience.allow_web_vault {
            return Err(AppError::WebVaultDisabled);
        }
        Ok(())
    }

    /// Registers a new device or updates a known one. A device id that belongs to another
    /// account is not used: that row is left alone and this account gets a device with a new id,
    /// which the tokens name. A changed DPoP key ends the device's old refresh tokens.
    pub async fn register_device(
        &self,
        user: UserId,
        info: &DeviceInfo,
        jkt: &str,
    ) -> Result<Device, AppError> {
        let now = self.env.now();
        let mut id = info.resolve(&self.env);
        let mut known = self.devices.get(id).await?;
        // A browser or app that another account has used may send that account's id. Refusing
        // it would shut this account out of that browser for good, and after a second step the
        // code or the approval is already spent.
        if known.as_ref().is_some_and(|d| d.user != user) {
            id = DeviceId(random_uuid(&self.env));
            known = None;
        }
        let device = match known {
            Some(d) => {
                // A key that replaces another ends the old key's tokens.
                if d.dpop_jkt.as_deref().is_some_and(|old| old != jkt) {
                    self.tokens.revoke_device(id).await?;
                }
                Device {
                    name: Device::clean_name(&info.name),
                    kind: info.kind,
                    dpop_jkt: Some(jkt.to_owned()),
                    last_seen_at: now,
                    ..d
                }
            }
            None => {
                // A device never expires, so private windows and cleared storage would lock an
                // account out of new ones if the cap refused them: past it the device used
                // longest ago goes instead.
                self.make_room(user).await?;
                Device {
                    id,
                    user,
                    name: Device::clean_name(&info.name),
                    kind: info.kind,
                    dpop_jkt: Some(jkt.to_owned()),
                    created_at: now,
                    last_seen_at: now,
                }
            }
        };
        self.devices.register(&device).await?;
        // However this device was signed in before, this sign-in is a new one: it is an SSO session
        // only when [`Sessions::start_sso_session`] says so after.
        self.devices.forget_sso_session(id).await?;
        Ok(device)
    }

    /// With the account at its cap of devices (`AuthConfig::max_devices`), signs out and removes
    /// the ones used longest ago, so that one more fits: their tokens, their key copies and the
    /// devices themselves go. The account never has more devices than the cap, so what its
    /// devices take of the server (replay entries, rows, tokens) is bounded, and a sign-in is
    /// never refused for the cap.
    async fn make_room(&self, user: UserId) -> Result<(), AppError> {
        let max = self.config.max_devices;
        if max == 0 {
            return Ok(());
        }
        let mut devices = self.devices.list(user).await?;
        if devices.len() < max {
            return Ok(());
        }
        devices.sort_by_key(|device| device.last_seen_at);
        let excess = devices.len() + 1 - max;
        for old in devices.into_iter().take(excess) {
            // Tokens first, so the device can't refresh while the rest is deleted.
            self.tokens.revoke_device(old.id).await?;
            self.devices.remove(old.id).await?;
            self.record("device.evicted", user, Some(old.id)).await;
        }
        Ok(())
    }

    /// Records that an SSO sign-in (named by the sealed challenge a second step finishes) started
    /// `device`, so a back-channel logout for that identity or `sid` ends it. Nothing for a sign-in
    /// that did not begin with SSO. A failed write fails the sign-in: a session no logout could end
    /// is not one to hand out.
    pub(crate) async fn start_sso_session(
        &self,
        origin: Option<&crate::sealed::SsoOrigin>,
        user: UserId,
        device: &Device,
    ) -> Result<(), AppError> {
        let Some(origin) = origin else {
            return Ok(());
        };
        self.devices
            .record_sso_session(&crate::sso::SsoSession {
                device: device.id,
                user,
                issuer: origin.issuer.clone(),
                subject: origin.subject.clone(),
                session_id: origin.session_id.clone(),
                started_at: self.env.now(),
            })
            .await?;
        Ok(())
    }

    /// Issues an access token and a new refresh token for `device`. `continuing` carries a
    /// rotation on, keeping the time of its sign-in; `None` starts a new family for an interactive
    /// sign-in (password, passkey, SSO) at `now`. Non-interactive ways in (device approval,
    /// device-key sign-in) must use [`Sessions::issue_at`] so they never mint a fresh `auth_time`.
    pub async fn issue(
        &self,
        user: &User,
        device: &Device,
        jkt: &str,
        continuing: Option<Continued>,
    ) -> Result<TokenPair, AppError> {
        let now = self.env.now();
        let signed_in_at = continuing.map_or(now, |c| c.signed_in_at);
        self.issue_with(user, device, jkt, continuing, signed_in_at, now)
            .await?
            .ok_or(AppError::SessionEnded("refresh-token-reuse"))
    }

    /// [`issue`](Sessions::issue) for a rotation. `None`: another renewal retired this successor
    /// after it was chosen, and put its own in its place.
    pub(crate) async fn issue_successor(
        &self,
        user: &User,
        device: &Device,
        jkt: &str,
        continuing: Continued,
    ) -> Result<Option<TokenPair>, AppError> {
        let now = self.env.now();
        let signed_in_at = continuing.signed_in_at;
        self.issue_with(user, device, jkt, Some(continuing), signed_in_at, now)
            .await
    }

    /// Issues an access token and a new refresh token in a new family, carrying `signed_in_at` as
    /// `auth_time` (and as the refresh token's `created_at` so future refreshes keep it). Use this
    /// for non-interactive sign-ins that must not look fresher than the authentication they derive
    /// from.
    pub async fn issue_at(
        &self,
        user: &User,
        device: &Device,
        jkt: &str,
        signed_in_at: OffsetDateTime,
    ) -> Result<TokenPair, AppError> {
        let now = self.env.now();
        self.issue_with(user, device, jkt, None, signed_in_at, now)
            .await?
            .ok_or(AppError::SessionEnded("refresh-token-reuse"))
    }

    async fn issue_with(
        &self,
        user: &User,
        device: &Device,
        jkt: &str,
        continuing: Option<Continued>,
        signed_in_at: OffsetDateTime,
        now: OffsetDateTime,
    ) -> Result<Option<TokenPair>, AppError> {
        let admin = is_effective_admin(user, &self.two_factor).await?;
        let family = continuing.map_or_else(|| random_uuid(&self.env), |c| c.family);
        let claims = AccessClaims {
            user: user.id,
            device: device.id,
            jkt: jkt.to_owned(),
            security_stamp: user.security_stamp,
            admin,
            auth_time: signed_in_at,
            family: Some(family),
            issued_at: now,
            expires_at: now + self.config.access_ttl,
        };
        let access_token = self.signer.sign(&claims);
        let raw = continuing.map_or_else(|| self.env.bytes::<32>(), |c| c.token);
        let hash = self.env.sha256(&raw);
        let mut refresh_expires_at = now + self.config.refresh_ttl;
        let inserted = self
            .tokens
            .insert(&RefreshToken {
                hash,
                family,
                user: user.id,
                device: device.id,
                security_stamp: user.security_stamp,
                created_at: signed_in_at,
                expires_at: refresh_expires_at,
                used_at: None,
                successor_salt: None,
            })
            .await;
        match inserted {
            Ok(()) => {}
            // The family was revoked while this rotation ran: the same token was used twice, and
            // the other use was caught. This rotation was the racing half; its session is over.
            Err(StoreError::NotFound) if continuing.is_some() => {
                return Err(AppError::SessionEnded("refresh-token-reuse"));
            }
            // The successor asked for again, or by two renewals at once: it is stored already,
            // and what is stored stays as it is.
            Err(StoreError::Duplicate) if continuing.is_some() => {
                let stored = self
                    .tokens
                    .find(hash)
                    .await?
                    .ok_or(AppError::SessionEnded("refresh-token-reuse"))?;
                // Used and with no successor of its own: it was retired. Handing it out would
                // make its first use reuse.
                if stored.used_at.is_some() && stored.successor_salt.is_none() {
                    return Ok(None);
                }
                refresh_expires_at = stored.expires_at;
            }
            Err(e) => return Err(e.into()),
        }
        Ok(Some(TokenPair {
            access_token,
            access_expires_at: claims.expires_at,
            refresh_token: b64url::encode(&raw),
            refresh_expires_at,
            user: user.id,
            device: device.id,
            admin,
        }))
    }

    /// Writes an event; a failure is logged, never raised, because what the event describes has
    /// already happened.
    pub async fn record(&self, action: &'static str, user: UserId, device: Option<DeviceId>) {
        let event = Event {
            actor: Some(user),
            device,
            action,
            target: None,
            at: self.env.now(),
        };
        if let Err(e) = self.events.record(event).await {
            tracing::warn!(action, error = %e, "couldn't record an event");
        }
    }
}
