//! Post-breach resilience profile operations (`resilience-spec.md`):
//! - [`UpgradeMode`]: irreversible `Compatible -> KemlockOnly` transition with root-key rotation,
//!   2SKD (`secretKeyVersion = 1`) enrolment, and legacy Bitwarden hash erasure.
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
use crate::register::{
    SEALED_PRIVATE_KEYS_RANGE, WRAPPED_ROOT_KEY_LEN, check_bundle_and_signature,
};
use kemlock_domain::{AccountMode, KdfParams, User, UserId, UserResilience};

/// Input to `POST /kem/v1/account/upgrade-mode`.
#[derive(Clone, Debug)]
pub struct UpgradeModeInput {
    pub upload: Vec<u8>,
    pub kdf: KdfParams,
    pub wrapped_root_key: Vec<u8>,
    pub public_bundle: Vec<u8>,
    pub bundle_signature: Vec<u8>,
    pub sealed_private_keys: Vec<u8>,
    pub key_version: u32,
    pub secret_key_version: u8,
    pub auth_protocol_version: u8,
    pub ticket: Vec<u8>,
}

/// One-way upgrade from `AccountMode::Compatible` to `AccountMode::KemlockOnly`.
#[derive(Debug)]
pub struct UpgradeMode<U, P, S, E> {
    pub users: U,
    pub auth: P,
    pub seal: S,
    pub env: E,
    pub config: AuthConfig,
}

impl<U: UserRepo, P: PasswordAuth, S: SecretSeal, E: Platform> UpgradeMode<U, P, S, E> {
    /// Starts OPAQUE registration for a `Compatible` account preparing to upgrade to `KemlockOnly`.
    pub async fn start(
        &self,
        user: UserId,
        request: &[u8],
        jkt: &str,
    ) -> Result<RegistrationStarted, ProfileError> {
        self.start_with_protocol(user, request, jkt, 1).await
    }

    pub async fn start_with_protocol(
        &self,
        user: UserId,
        request: &[u8],
        jkt: &str,
        auth_protocol_version: u8,
    ) -> Result<RegistrationStarted, ProfileError> {
        let current = account(&self.users, user).await?;
        if current.mode != AccountMode::Compatible {
            return Err(ProfileError::AlreadyKemlockOnly);
        }
        if auth_protocol_version != 1 && auth_protocol_version != 2 {
            return Err(AppError::Invalid("unknown authProtocolVersion").into());
        }
        let credential = current.email.as_str().as_bytes();
        let active = self.auth.active_epoch();
        let response = if auth_protocol_version == 2 {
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
        Ok(RegistrationStarted { response, ticket })
    }

    /// Commits the `Compatible -> KemlockOnly` upgrade in one conditional write.
    pub async fn finish(
        &self,
        user: UserId,
        input: UpgradeModeInput,
        jkt: &str,
    ) -> Result<User, ProfileError> {
        let before = account(&self.users, user).await?;
        if before.mode != AccountMode::Compatible {
            return Err(ProfileError::AlreadyKemlockOnly);
        }
        if input.secret_key_version != 1 && input.secret_key_version != 2 {
            return Err(AppError::Invalid(
                "upgrading to Kemlock-only requires secretKeyVersion = 1 or 2",
            )
            .into());
        }
        let auth_ver = input.auth_protocol_version.max(1);
        if auth_ver != 1 && auth_ver != 2 {
            return Err(AppError::Invalid("unknown authProtocolVersion").into());
        }
        let expected_version = before
            .key_version
            .checked_add(1)
            .ok_or(AppError::Invalid("key version overflow"))?;
        if input.key_version != expected_version {
            return Err(AppError::StaleKeyVersion {
                current: before.key_version,
            }
            .into());
        }
        if !input.kdf.is_account_default() {
            return Err(AppError::Invalid(
                "the KDF settings must be the defaults with a 16-byte salt",
            )
            .into());
        }
        let ticket = Ticket::open(&self.seal, &input.ticket, self.env.now(), before.id, jkt)?;
        if ticket.address.is_some()
            || ticket.credential != self.env.sha256(before.email.as_str().as_bytes())
        {
            return Err(AppError::Invalid("the registration ticket is not valid").into());
        }

        check_bundle_and_signature(
            &input.public_bundle,
            &input.bundle_signature,
            before.id,
            expected_version,
        )?;
        if input.wrapped_root_key.len() != WRAPPED_ROOT_KEY_LEN {
            return Err(AppError::Invalid("the wrapped root key is malformed").into());
        }
        if !SEALED_PRIVATE_KEYS_RANGE.contains(&input.sealed_private_keys.len()) {
            return Err(AppError::Invalid("the sealed private keys are malformed").into());
        }

        let opaque_record = if auth_ver == 2 {
            self.auth.opaque2_registration_record(&input.upload)?
        } else {
            self.auth.registration_record(&input.upload)?
        };
        let prev_resilience = self.users.resilience(user).await?;
        let new_resilience = UserResilience {
            secret_key_version: input.secret_key_version,
            opaque_epoch: self.auth.active_epoch(),
            allow_web_vault: prev_resilience.allow_web_vault,
            auth_protocol_version: auth_ver,
        };
        let now = self.env.now();
        let after = User {
            mode: AccountMode::KemlockOnly,
            kdf: input.kdf,
            opaque_record: Some(opaque_record),
            wrapped_root_key: input.wrapped_root_key,
            public_bundle: input.public_bundle,
            bundle_signature: input.bundle_signature,
            sealed_private_keys: input.sealed_private_keys,
            key_version: expected_version,
            security_stamp: random_uuid(&self.env),
            updated_at: now,
            ..before.clone()
        };

        if !self
            .users
            .upgrade_to_kemlock_only(&before, &after, new_resilience)
            .await?
        {
            return Err(ProfileError::AccountChanged);
        }
        Ok(after)
    }
}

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
        if before.mode == AccountMode::Compatible {
            return Err(ProfileError::CompatibleAccount);
        }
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
