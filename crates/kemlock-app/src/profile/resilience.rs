//! Post-breach resilience profile operations (`resilience-spec.md`):
//! - [`RemovePassword`]: safe password removal (`DELETE /kem/v1/account/password`) gated on 2+
//!   PRF-capable passkeys and a current Recovery Kit.
//! - [`RekeyOpaqueEpoch`]: zero-downtime lazy re-registration of `opaque_record` and
//!   `wrapped_root_key` under the server's active OPRF epoch.

use super::credentials::RegistrationStarted;
use super::ticket::Ticket;
use super::view::has_password;
use super::{ProfileError, ProfileRepo, account};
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
    /// The account, when its password can be removed. [`execute`](Self::execute) checks this
    /// again; asked on its own before a one-time proof is spent on a removal that can't happen.
    pub async fn check(&self, user: UserId) -> Result<User, ProfileError> {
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
        Ok(before)
    }

    pub async fn execute(&self, user: UserId) -> Result<User, ProfileError> {
        let before = self.check(user).await?;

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

/// What re-keying the OPAQUE record did.
#[derive(Clone, PartialEq, Eq)]
pub struct RekeyedEpoch {
    /// The epoch the record is registered under now.
    pub epoch: u32,
    /// The account as it is now: its security stamp is new, so every session of the account ended
    /// with the write, and the caller gives the device that asked new ones.
    pub account: User,
}

impl std::fmt::Debug for RekeyedEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The account holds the record and the wrap.
        f.debug_struct("RekeyedEpoch")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Zero-downtime lazy migration of `opaque_record` and `wrapped_root_key` to `auth.active_epoch()`.
///
/// It replaces the account's sign-in record, so it is as much a change of the password's records as
/// [`super::Credentials::change_password`] is: the caller proves the password and the second step
/// first, the write is conditional on nobody having written the account since it was read, and the
/// security stamp is replaced, so every session ends (the caller's device gets new tokens). The
/// owner is not mailed "your password changed": it did not, the record is only made again under a
/// new OPRF key, and the audit log says it happened. Any pending change of address is dropped in
/// the same transaction so an older-epoch pending record cannot overwrite the re-keyed one.
#[derive(Debug)]
pub struct RekeyOpaqueEpoch<U, R, P, S, E> {
    pub users: U,
    pub repo: R,
    pub auth: P,
    pub seal: S,
    pub env: E,
    pub config: AuthConfig,
}

impl<U: UserRepo, R: ProfileRepo, P: PasswordAuth, S: SecretSeal, E: Platform>
    RekeyOpaqueEpoch<U, R, P, S, E>
{
    /// Whether the account has a password to re-key, its record is not under the active epoch
    /// already, and `ticket` is a good one. Asked before the password is spent, so a refusal that
    /// can be known costs the person nothing.
    pub async fn check(&self, user: UserId, ticket: &[u8], jkt: &str) -> Result<(), ProfileError> {
        let current = account(&self.users, user).await?;
        let resilience = self.refuse_unless_stale(&current).await?;
        self.open_ticket(&current, &resilience, ticket, jkt)?;
        Ok(())
    }

    pub async fn start(
        &self,
        user: UserId,
        request: &[u8],
        jkt: &str,
    ) -> Result<(u32, RegistrationStarted), ProfileError> {
        let current = account(&self.users, user).await?;
        let resilience = self.refuse_unless_stale(&current).await?;
        let active = self.auth.active_epoch();
        let protocol = resilience.auth_protocol_version.max(1);
        let credential = current.email.as_str().as_bytes();
        let response = if protocol == 2 {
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
            epoch: active,
            protocol,
        }
        .seal(&self.seal);
        Ok((active, RegistrationStarted { response, ticket }))
    }

    /// Replaces the account's OPAQUE record and root-key wrap, and stores the new epoch with them,
    /// in one transaction, conditional on nobody having written the account since it was read here
    /// ([`ProfileError::AccountChanged`] otherwise, with nothing written). The security stamp is
    /// replaced in the same write, which ends every session of the account at once. Nothing is
    /// mailed, and any pending change of address is dropped in the same transaction.
    pub async fn finish(
        &self,
        user: UserId,
        upload: Vec<u8>,
        wrapped_root_key: Vec<u8>,
        ticket: &[u8],
        jkt: &str,
    ) -> Result<RekeyedEpoch, ProfileError> {
        let before = account(&self.users, user).await?;
        let mut resilience = self.refuse_unless_stale(&before).await?;
        if wrapped_root_key.len() != WRAPPED_ROOT_KEY_LEN {
            return Err(AppError::Invalid("the wrapped root key is malformed").into());
        }
        let ticket = self.open_ticket(&before, &resilience, ticket, jkt)?;
        let opaque_record = if ticket.protocol == 2 {
            self.auth.opaque2_registration_record(&upload)?
        } else {
            self.auth.registration_record(&upload)?
        };
        let active = ticket.epoch;
        resilience.opaque_epoch = active;
        let now = self.env.now();
        let after = User {
            opaque_record: Some(opaque_record),
            wrapped_root_key,
            security_stamp: random_uuid(&self.env),
            updated_at: now,
            ..before.clone()
        };
        if !self
            .repo
            .rekey_credentials(&before, &after, resilience)
            .await?
        {
            return Err(ProfileError::AccountChanged);
        }
        Ok(RekeyedEpoch {
            epoch: active,
            account: after,
        })
    }

    /// The account's resilience record, when it has a password and that record is under an older
    /// epoch than the active one. Re-keying under the epoch the record has is a refusal: nothing is
    /// to be migrated, and the write would only end the account's sessions.
    async fn refuse_unless_stale(
        &self,
        account: &User,
    ) -> Result<kemlock_domain::UserResilience, ProfileError> {
        if !has_password(account) {
            return Err(ProfileError::NoPassword);
        }
        let resilience = self.users.resilience(account.id).await?;
        if resilience.opaque_epoch >= self.auth.active_epoch() {
            return Err(ProfileError::EpochCurrent);
        }
        Ok(resilience)
    }

    fn open_ticket(
        &self,
        account: &User,
        resilience: &kemlock_domain::UserResilience,
        ticket: &[u8],
        jkt: &str,
    ) -> Result<Ticket, ProfileError> {
        let ticket = Ticket::open(&self.seal, ticket, self.env.now(), account.id, jkt)?;
        if ticket.address.is_some()
            || ticket.credential != self.env.sha256(account.email.as_str().as_bytes())
        {
            return Err(AppError::Invalid("the registration ticket is not valid").into());
        }
        if ticket.epoch != self.auth.active_epoch()
            || ticket.protocol != resilience.auth_protocol_version.max(1)
        {
            return Err(ProfileError::SignInAgain);
        }
        Ok(ticket)
    }
}
