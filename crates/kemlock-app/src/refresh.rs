//! Refresh: rotation. Every refresh returns a new refresh token, the successor of the one sent.
//! A token also carries the security stamp of the account when it was issued; once the account's
//! stamp changed, no refresh is allowed.
//!
//! A used token comes back for one of two reasons: the answer that carried its successor never
//! arrived, or someone holds a copy of it. It is answered again only for the device and DPoP key
//! it belongs to, within its own lifetime, and after every check a first use passes:
//!
//! - For [`REUSE_GRACE`] after it was used, with the same successor, so renewals that race or are
//!   retried at once all end up on one chain.
//! - Later, only while the successor has not been used. Another successor takes its place, and
//!   the one replaced is retired: using it is reuse.
//!
//! Anything else is reuse (design, "API and sync"): the family and the device's tokens are revoked,
//! because two parties hold the chain.
//!
//! The successor of a token is a digest of the token and a random salt stored on it as it is
//! used. So it can be answered again without being stored, and whether it was used is read from
//! its own row. The token alone doesn't give it, and neither does a copy of the database.

use crate::b64url;
use crate::error::AppError;
use crate::platform::{Hasher, Platform};
use crate::ports::{
    DeviceRepo, EventLog, RefreshToken, TokenRepo, TokenSigner, TwoFactorRepo, UserRepo,
};
use crate::session::{Continued, Sessions, TokenPair};
use time::{Duration, OffsetDateTime};

/// How long after its use a refresh token is answered with the same successor again, whether that
/// successor was used or not.
pub const REUSE_GRACE: Duration = Duration::seconds(60);

/// Sets a successor's digest apart from every other use of SHA-256.
const SUCCESSOR_DOMAIN: &[u8] = b"kemlock refresh successor v1";

/// The token that follows `raw`, made with the salt stored on it.
fn successor<H: Hasher>(hasher: &H, salt: &[u8; 32], raw: &[u8]) -> [u8; 32] {
    hasher.sha256(&[SUCCESSOR_DOMAIN, salt.as_slice(), raw].concat())
}

/// How a used token is answered again, by the salt of the successor it has.
#[derive(Clone, Copy)]
enum Again {
    /// With that successor.
    Same([u8; 32]),
    /// With another in its place: that one has not been used.
    Replace([u8; 32]),
}

#[derive(Debug)]
pub struct Refresh<U, D, T, K, E, V, F> {
    pub users: U,
    pub sessions: Sessions<D, T, K, E, V, F>,
}

impl<
    U: UserRepo,
    D: DeviceRepo,
    T: TokenRepo,
    K: TokenSigner,
    E: Platform,
    V: EventLog,
    F: TwoFactorRepo,
> Refresh<U, D, T, K, E, V, F>
{
    /// `refresh_token` is what the client holds; `jkt` the thumbprint of the DPoP key that signed
    /// this request, which must be the device's key.
    pub async fn execute(&self, refresh_token: &str, jkt: &str) -> Result<TokenPair, AppError> {
        let raw = b64url::decode(refresh_token)
            .filter(|b| b.len() == 32)
            .ok_or(AppError::Unauthorized)?;
        let now = self.sessions.env.now();
        // Stored on the token if this is its first use.
        let salt = self.sessions.env.bytes::<32>();
        let token = self
            .sessions
            .tokens
            .take(self.sessions.env.sha256(&raw), now, salt)
            .await?
            .ok_or(AppError::Unauthorized)?;

        let again = match token.used_at {
            None => None,
            Some(used_at) => {
                let again = if self.holds_key(&token, jkt).await? {
                    self.again(&token, used_at, &raw, now).await?
                } else {
                    None
                };
                let Some(again) = again else {
                    self.reused(&token).await?;
                    return Err(AppError::SessionEnded("refresh-token-reuse"));
                };
                Some(again)
            }
        };
        if token.expires_at <= now {
            return Err(AppError::SessionEnded("expired"));
        }
        let mut device = self
            .sessions
            .devices
            .get(token.device)
            .await?
            .ok_or(AppError::SessionEnded("signed-out"))?;
        if device.user != token.user || device.dpop_jkt.as_deref() != Some(jkt) {
            // A refresh token presented by a key that isn't the device's: it was copied.
            self.sessions.tokens.revoke_family(token.family).await?;
            self.sessions
                .record("auth.refresh_key_mismatch", token.user, Some(token.device))
                .await;
            return Err(AppError::SessionEnded("dpop-key-mismatch"));
        }
        let user = self
            .users
            .by_id(token.user)
            .await?
            .ok_or(AppError::SessionEnded("signed-out"))?;
        if self.users.account_disabled(user.id).await? {
            // The account was disabled after this token was issued. Disabling from the admin
            // console also changes the stamp, but a disabled account is refused whatever its
            // stamp.
            self.sessions.tokens.revoke_family(token.family).await?;
            self.sessions
                .record("auth.refresh_disabled", token.user, Some(token.device))
                .await;
            return Err(AppError::SessionEnded("account-disabled"));
        }
        if self.users.erasure_pending(user.id).await?.is_some() {
            // The account was deleted after this token was issued: the grace period ends its
            // sessions, as the new stamp does, with a reason the device can show.
            self.sessions.tokens.revoke_family(token.family).await?;
            return Err(AppError::SessionEnded("account-being-deleted"));
        }
        if user.security_stamp != token.security_stamp {
            // The account ended its sessions (a password change, a key replacement) after this
            // token was issued; a refresh must not carry the session over the change.
            self.sessions.tokens.revoke_family(token.family).await?;
            self.sessions
                .record("auth.refresh_stamp_changed", token.user, Some(token.device))
                .await;
            return Err(AppError::SessionEnded("security-stamp-changed"));
        }

        // Only the time is written, and only while the device still has this key: sessions may
        // have been ended since it was read, and writing the whole row back would put its key back.
        if !self
            .sessions
            .devices
            .touch_seen(device.id, jkt, now)
            .await?
        {
            self.sessions.tokens.revoke_family(token.family).await?;
            return Err(AppError::SessionEnded("signed-out"));
        }
        device.last_seen_at = now;
        // Only now, with every check passed, does another successor take the old one's place.
        let salt = match again {
            None => salt,
            Some(Again::Same(held)) => held,
            Some(Again::Replace(held)) => self.replace(&token, &raw, held, salt, now).await?,
        };
        let rotation = |salt: &[u8; 32]| Continued {
            family: token.family,
            signed_in_at: token.created_at,
            token: successor(&self.sessions.env, salt, &raw),
        };
        if let Some(pair) = self
            .sessions
            .issue_successor(&user, &device, jkt, rotation(&salt))
            .await?
        {
            return Ok(pair);
        }
        // Another renewal replaced the successor between the look and the write: this one joins
        // it, on the successor the token has now.
        let theirs = self
            .sessions
            .tokens
            .find(token.hash)
            .await?
            .and_then(|current| current.successor_salt)
            .ok_or(AppError::SessionEnded("refresh-token-reuse"))?;
        self.sessions
            .issue_successor(&user, &device, jkt, rotation(&theirs))
            .await?
            .ok_or(AppError::SessionEnded("refresh-token-reuse"))
    }

    /// Whether `jkt` is the key of the device the token was issued to.
    async fn holds_key(&self, token: &RefreshToken, jkt: &str) -> Result<bool, AppError> {
        Ok(self
            .sessions
            .devices
            .get(token.device)
            .await?
            .is_some_and(|device| {
                device.user == token.user && device.dpop_jkt.as_deref() == Some(jkt)
            }))
    }

    /// How a used token may be answered again, or `None`: presenting it is reuse.
    async fn again(
        &self,
        token: &RefreshToken,
        used_at: OffsetDateTime,
        raw: &[u8],
        now: OffsetDateTime,
    ) -> Result<Option<Again>, AppError> {
        // Without a salt the token has no successor to answer with: it was retired when another
        // took its place, its family was revoked, or it was used before salts were kept.
        let Some(salt) = token.successor_salt else {
            return Ok(None);
        };
        if now - used_at < REUSE_GRACE {
            return Ok(Some(Again::Same(salt)));
        }
        let next = successor(&self.sessions.env, &salt, raw);
        let used = self
            .sessions
            .tokens
            .find(self.sessions.env.sha256(&next))
            .await?
            // A successor that never reached the store was never handed out, let alone used.
            .is_some_and(|next| next.used_at.is_some());
        Ok((!used).then_some(Again::Replace(salt)))
    }

    /// Retires the successor made with `held` and puts the one made with `salt` in its place.
    /// Returns the salt of the successor to answer with.
    async fn replace(
        &self,
        token: &RefreshToken,
        raw: &[u8],
        held: [u8; 32],
        salt: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<[u8; 32], AppError> {
        let next = successor(&self.sessions.env, &held, raw);
        let retired = RefreshToken {
            hash: self.sessions.env.sha256(&next),
            used_at: Some(now),
            successor_salt: None,
            ..token.clone()
        };
        if self
            .sessions
            .tokens
            .replace_successor(token.hash, held, salt, &retired, now)
            .await?
        {
            return Ok(salt);
        }
        // Another request got there first: either it replaced the successor a moment ago, and
        // this one joins it, or the successor has been used since it was looked at.
        let current = self
            .sessions
            .tokens
            .find(token.hash)
            .await?
            .ok_or(AppError::SessionEnded("signed-out"))?;
        match (current.used_at, current.successor_salt) {
            (Some(used_at), Some(theirs)) if now - used_at < REUSE_GRACE => Ok(theirs),
            _ => {
                self.reused(token).await?;
                Err(AppError::SessionEnded("refresh-token-reuse"))
            }
        }
    }

    /// A refresh token used twice: its family and the device's tokens go.
    async fn reused(&self, token: &RefreshToken) -> Result<(), AppError> {
        self.sessions.tokens.revoke_family(token.family).await?;
        self.sessions.tokens.revoke_device(token.device).await?;
        // The device's key no longer vouches for anything until the next sign-in: this is
        // what open live sockets notice within a minute (they check it against their token).
        if let Some(device) = self.sessions.devices.get(token.device).await?
            && let Some(key) = device.dpop_jkt.as_deref()
        {
            self.sessions.devices.clear_key(token.device, key).await?;
        }
        self.sessions
            .record("auth.refresh_reuse", token.user, Some(token.device))
            .await;
        Ok(())
    }
}
