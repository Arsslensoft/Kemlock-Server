//! Prelogin: the KDF settings and salt a client needs before it can make its master key.
//!
//! An unknown email gets settings and a salt derived from an HMAC of the email under a server
//! secret, so the answer is the same every time and looks like a real account's (docs/crypto.md,
//! "Master key"). An unknown account can't be told from a known one by asking.
//!
//! That goes for the OPRF epoch too. A client needs it only for `opaque2`; with `opaque1` the
//! server takes the account's own epoch inside the exchange, so both kinds of email are told the
//! active one.

use crate::error::AppError;
use crate::platform::Hasher;
use crate::ports::UserRepo;
use kemlock_domain::{Email, KdfParams};

const FAKE_SALT_LABEL: &[u8] = b"kemlock/v1/prelogin-salt";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreloginInfo {
    pub kdf: KdfParams,
    pub secret_key_version: u8,
    pub opaque_epoch: u32,
    pub auth_protocol_version: u8,
}

#[derive(Debug)]
pub struct Prelogin<U, H> {
    pub users: U,
    pub hasher: H,
    /// A server secret for fake salts, derived from `server.key`.
    pub secret: [u8; 32],
}

impl<U: UserRepo, H: Hasher> Prelogin<U, H> {
    pub async fn execute(&self, email: &str) -> Result<KdfParams, AppError> {
        Ok(self.execute_full(email, 0, 1).await?.kdf)
    }

    /// Returns KDF parameters plus `secret_key_version`, `opaque_epoch` and `auth_protocol_version`.
    pub async fn execute_full(
        &self,
        email: &str,
        default_secret_key_version: u8,
        active_epoch: u32,
    ) -> Result<PreloginInfo, AppError> {
        self.execute_with_protocol(email, default_secret_key_version, active_epoch, 2)
            .await
    }

    /// Like [`Prelogin::execute_full`] with an explicit default `auth_protocol_version` for
    /// unknown emails so prelogin never leaks account existence.
    pub async fn execute_with_protocol(
        &self,
        email: &str,
        default_secret_key_version: u8,
        active_epoch: u32,
        default_auth_protocol_version: u8,
    ) -> Result<PreloginInfo, AppError> {
        if email.len() > Email::MAX_LEN * 2 {
            return Err(AppError::Invalid("the email is too long"));
        }
        if let Ok(parsed) = Email::parse(email)
            && let Some(user) = self.users.by_email(&parsed).await?
        {
            let resilience = self.users.resilience(user.id).await?;
            let auth_protocol_version = resilience.auth_protocol_version.max(1);
            // An account left on an older epoch after a rotation must not answer unlike an
            // unknown email. An `opaque2` client signs its first message for the epoch, so it
            // is told the account's own.
            let opaque_epoch = if auth_protocol_version == 1 {
                active_epoch.max(1)
            } else {
                resilience.opaque_epoch
            };
            return Ok(PreloginInfo {
                kdf: user.kdf,
                secret_key_version: resilience.secret_key_version,
                opaque_epoch,
                auth_protocol_version,
            });
        }
        Ok(PreloginInfo {
            kdf: self.fake(email),
            secret_key_version: default_secret_key_version,
            opaque_epoch: active_epoch.max(1),
            auth_protocol_version: default_auth_protocol_version.max(1),
        })
    }

    /// Settings for an email with no account (or none that parses): the defaults and a salt that
    /// depends only on the email and the server secret.
    pub fn fake(&self, email: &str) -> KdfParams {
        let normalised = email.trim().to_lowercase();
        let mut data = Vec::with_capacity(FAKE_SALT_LABEL.len() + normalised.len());
        data.extend_from_slice(FAKE_SALT_LABEL);
        data.extend_from_slice(normalised.as_bytes());
        let mac = self.hasher.hmac_sha256(&self.secret, &data);
        let mut salt = [0u8; KdfParams::SALT_LEN];
        salt.copy_from_slice(&mac[..KdfParams::SALT_LEN]);
        KdfParams::new_account(salt)
    }
}
