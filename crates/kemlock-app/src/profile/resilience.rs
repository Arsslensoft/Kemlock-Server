//! Post-breach resilience profile operations (`resilience-spec.md`):
//! - [`RemovePassword`]: safe password removal (`DELETE /kem/v1/account/password`) gated on 2+
//!   PRF-capable passkeys and a current Recovery Kit.
//! - [`RekeyOpaqueEpoch`]: zero-downtime lazy re-registration of `opaque_record` and
//!   `wrapped_root_key` under the server's active OPRF epoch.

use super::credentials::RegistrationStarted;
use super::ticket::Ticket;
use super::view::has_password;
use super::{ProfileError, account};
use crate::config::AuthConfig;
use crate::error::AppError;
use crate::passkeys::PasskeyRepo;
use crate::platform::{Platform, random_uuid};
use crate::ports::{PasswordAuth, SecretSeal, UserRepo};
use crate::recovery_kit::RecoveryKitRepo;
use crate::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_domain::{User, UserId};

/// Safe removal of the master password (`DELETE /kem/v1/account/password`, Pillar 5).
#[derive(Debug)]
pub struct RemovePassword<U, P, K, E> {
    pub users: U,
    pub passkeys: P,
    pub kits: K,
    pub env: E,
}

impl<U: UserRepo, P: PasskeyRepo, K: RecoveryKitRepo, E: Platform> RemovePassword<U, P, K, E> {
    pub async fn execute(&self, user: UserId) -> Result<User, ProfileError> {
        let before = account(&self.users, user).await?;
        if !has_password(&before) {
            return Err(ProfileError::NoPassword);
        }

        let prf_count = self
            .passkeys
            .passkeys_of(user)
            .await?
            .iter()
            .filter(|pk| {
                pk.prf_wrap
                    .as_ref()
                    .is_some_and(|w| w.key_version == before.key_version && w.is_well_formed())
            })
            .count();
        let has_current_kit = self
            .kits
            .recovery_kit(user)
            .await?
            .is_some_and(|kit| kit.key_version == before.key_version);
        if prf_count < 2 || !has_current_kit {
            return Err(ProfileError::PasswordlessNotReady);
        }

        let now = self.env.now();
        let after = User {
            opaque_record: None,
            wrapped_root_key: Vec::new(),
            security_stamp: random_uuid(&self.env),
            updated_at: now,
            ..before.clone()
        };
        if !self.users.remove_password(&before, &after).await? {
            return Err(ProfileError::AccountChanged);
        }
        Ok(after)
    }
}

/// Zero-downtime lazy migration of `opaque_record` and `wrapped_root_key` to `auth.active_epoch()`.
#[derive(Debug)]
pub struct RekeyOpaqueEpoch<U, P, S, E> {
    pub users: U,
    pub auth: P,
    pub seal: S,
    pub env: E,
    pub config: AuthConfig,
}

impl<U: UserRepo, P: PasswordAuth, S: SecretSeal, E: Platform> RekeyOpaqueEpoch<U, P, S, E> {
    pub async fn start(
        &self,
        user: UserId,
        request: &[u8],
        jkt: &str,
    ) -> Result<(u32, RegistrationStarted), ProfileError> {
        let current = account(&self.users, user).await?;
        if !has_password(&current) {
            return Err(ProfileError::NoPassword);
        }
        let resilience = self.users.resilience(user).await?;
        let active = self.auth.active_epoch();
        let credential = current.email.as_str().as_bytes();
        let response = if resilience.auth_protocol_version == 2 {
            self.auth
                .opaque2_registration_response_at(active, credential, request)?
        } else {
            self.auth
                .registration_response_at(active, credential, request)?
        };
        let ticket = Ticket {
            expires_at: (self.env.now() + self.config.challenge_ttl).unix_timestamp(),
            user,
            address: None,
            credential: self.env.sha256(credential),
            jkt: jkt.to_owned(),
        }
        .seal(&self.seal);
        Ok((active, RegistrationStarted { response, ticket }))
    }

    pub async fn finish(
        &self,
        user: UserId,
        upload: Vec<u8>,
        wrapped_root_key: Vec<u8>,
        ticket: &[u8],
        jkt: &str,
    ) -> Result<u32, ProfileError> {
        let before = account(&self.users, user).await?;
        if !has_password(&before) {
            return Err(ProfileError::NoPassword);
        }
        if wrapped_root_key.len() != WRAPPED_ROOT_KEY_LEN {
            return Err(AppError::Invalid("the wrapped root key is malformed").into());
        }
        let ticket = Ticket::open(&self.seal, ticket, self.env.now(), before.id, jkt)?;
        if ticket.address.is_some()
            || ticket.credential != self.env.sha256(before.email.as_str().as_bytes())
        {
            return Err(AppError::Invalid("the registration ticket is not valid").into());
        }
        let mut resilience = self.users.resilience(user).await?;
        let opaque_record = if resilience.auth_protocol_version == 2 {
            self.auth.opaque2_registration_record(&upload)?
        } else {
            self.auth.registration_record(&upload)?
        };
        let active = self.auth.active_epoch();
        resilience.opaque_epoch = active;
        let after = User {
            opaque_record: Some(opaque_record),
            wrapped_root_key,
            updated_at: self.env.now(),
            ..before.clone()
        };
        self.users.update(&after).await?;
        self.users.set_resilience(user, resilience).await?;
        Ok(active)
    }
}
