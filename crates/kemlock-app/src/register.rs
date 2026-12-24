//! Register: OPAQUE registration, start and finish, creating a Klavidor-only account with its
//! public bundle, bundle signature, sealed private keys and wrapped root key.
//!
//! Allowed while `KEMLOCK_SIGNUPS_ALLOWED`, or with a setup grant, which makes the account the first
//! admin to be: it stays a plain user until `finish_setup` sees a confirmed two-step method, and
//! only then becomes an admin. The client makes the account id and the salt (it needs them to
//! make the master key OPAQUE takes as its password); the KDF settings must be the defaults (64
//! MiB, 3 passes, 4 lanes) and the salt exactly 16 bytes, so that no account's prelogin answer
//! differs from the fake one an unknown email gets.
//! It checks the layout and length of every key blob (docs/crypto.md) and that the bundle's own
//! `sig1` signature verifies under the key the bundle carries, but can't open any of the sealed
//! blobs.

use crate::config::AuthConfig;
use crate::error::AppError;
use crate::first_admin::FirstAdminRepo;
use crate::first_run::SetupState;
use crate::platform::{Platform, random_uuid};
use crate::ports::{PasswordAuth, UserRepo};
use kemlock_domain::{Email, KdfParams, Role, SetupError, User, UserId, UserResilience};
use std::sync::Arc;
use time::OffsetDateTime;

/// `"kemlock/v1/bundle"`, the start of a `v1` public-key bundle.
pub const BUNDLE_PREFIX: &[u8] = b"kemlock/v1/bundle";
/// `"kemlock/v2/bundle"`, the start of a `v2` (`sig2`) public-key bundle.
pub const BUNDLE_V2_PREFIX: &[u8] = b"kemlock/v2/bundle";
/// A `v1` bundle is its prefix, account id (16), key version (4), kx1 public key (1600) and sig1
/// public key (1984).
pub const BUNDLE_LEN: usize = 17 + 16 + 4 + 1600 + 1984;
/// A `v2` bundle is its prefix, account id (16), key version (4), kx1 public key (1600) and sig2
/// public key (2624).
pub const BUNDLE_V2_LEN: usize = 17 + 16 + 4 + 1600 + 2624;
/// A `sig1` signature: ML-DSA-65 (3309) and Ed25519 (64).
pub const BUNDLE_SIGNATURE_LEN: usize = 3309 + 64;
/// A `sig2` signature: ML-DSA-87 (4627) and Ed25519 (64).
pub const BUNDLE_SIGNATURE_V2_LEN: usize = 4627 + 64;
/// The root key (64 bytes) wrapped with AES-256-GCM: nonce, key, tag.
pub const WRAPPED_ROOT_KEY_LEN: usize = 12 + 64 + 16;
/// The shortest sealed value, and the longest sealed private-key blob accepted.
pub const SEALED_PRIVATE_KEYS_RANGE: std::ops::RangeInclusive<usize> = 28..=64 * 1024;
/// The first key version of a new account.
pub const FIRST_KEY_VERSION: u32 = 1;
/// The longest display name kept.
pub const MAX_NAME_LEN: usize = 100;

#[derive(Debug)]
pub struct Register<U, P, E> {
    pub users: U,
    pub auth: P,
    pub env: E,
    pub setup: Arc<SetupState>,
    pub config: AuthConfig,
}

#[derive(Clone, Debug)]
pub struct RegisterStartInput {
    pub email: String,
    /// OPAQUE's `RegistrationRequest`.
    pub request: Vec<u8>,
    pub setup_grant: Option<String>,
}

#[derive(Clone, Debug)]
pub struct RegisterInput {
    /// Chosen by the client: the bundle and the root-key wrap are bound to it.
    pub user: UserId,
    pub email: String,
    pub name: Option<String>,
    /// OPAQUE's `RegistrationUpload`.
    pub upload: Vec<u8>,
    pub kdf: KdfParams,
    pub public_bundle: Vec<u8>,
    pub bundle_signature: Vec<u8>,
    pub sealed_private_keys: Vec<u8>,
    pub wrapped_root_key: Vec<u8>,
    pub setup_grant: Option<String>,
    /// `0` = `v1` password-only, `1` = `v2` 2SKD (`sk1`), `2` = `v3` 2SKD (`sk2` 256-bit).
    pub secret_key_version: u8,
    /// The OPRF epoch the registration started under, as the start answered it; `None` from a
    /// client that doesn't send it back.
    pub opaque_epoch: Option<u32>,
}

/// A hold to write with the account: it may not sign in or be used until the link whose token
/// has this SHA-256 is opened (see `signup_verify`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmailHold {
    pub token_hash: [u8; 32],
    /// When the link stops working.
    pub expires_at: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registered {
    pub user: UserId,
    /// Whether the account registered as the first admin: it becomes one when it finishes setup.
    pub admin: bool,
}

/// The claim on the first admin's registration. Dropping it releases a claim that is still held.
struct Claim<'a>(&'a SetupState);

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl<U: UserRepo + FirstAdminRepo, P: PasswordAuth, E: Platform> Register<U, P, E> {
    /// Registration, first message: the server's `RegistrationResponse`.
    pub async fn start(&self, input: RegisterStartInput) -> Result<Vec<u8>, AppError> {
        let email = Email::parse(&input.email).map_err(|_| AppError::Invalid("not an email"))?;
        let granted = input
            .setup_grant
            .as_deref()
            .is_some_and(|g| self.setup.has_grant(g, self.env.now()));
        if !granted && !self.config.signups_allowed {
            return Err(AppError::Forbidden);
        }
        let epoch = self.auth.active_epoch();
        Ok(self
            .auth
            .registration_response_at(epoch, email.as_str().as_bytes(), &input.request)?)
    }

    /// `opaque2` PQ registration, first message (`POST /kem/v2/auth/register/start`).
    pub async fn start_v2(&self, input: RegisterStartInput) -> Result<(u32, Vec<u8>), AppError> {
        let email = Email::parse(&input.email).map_err(|_| AppError::Invalid("not an email"))?;
        let granted = input
            .setup_grant
            .as_deref()
            .is_some_and(|g| self.setup.has_grant(g, self.env.now()));
        if !granted && !self.config.signups_allowed {
            return Err(AppError::Forbidden);
        }
        let req_epoch = input
            .request
            .get(..4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0);
        let epoch = if req_epoch > 0 && self.auth.opaque2_has_epoch(req_epoch) {
            req_epoch
        } else {
            self.auth.active_epoch()
        };
        let resp = self.auth.opaque2_registration_response_at(
            epoch,
            email.as_str().as_bytes(),
            &input.request,
        )?;
        Ok((epoch, resp))
    }

    /// Registration, last message: stores the account.
    pub async fn finish(&self, input: RegisterInput) -> Result<Registered, AppError> {
        self.finish_with(input, None).await
    }

    /// `opaque2` PQ registration, last message: stores the account with `auth_protocol_version = 2`.
    pub async fn finish_v2(&self, input: RegisterInput) -> Result<Registered, AppError> {
        self.finish_v2_with(input, None).await
    }

    /// [`Register::finish`] with a `hold` to write in the same transaction as the account, so the
    /// account never exists without it. The first admin is never held.
    pub async fn finish_with(
        &self,
        input: RegisterInput,
        hold: Option<EmailHold>,
    ) -> Result<Registered, AppError> {
        self.finish_protocol(input, hold, 1).await
    }

    /// [`Register::finish_with`] for an `opaque2` (`auth_protocol_version = 2`) account.
    pub async fn finish_v2_with(
        &self,
        input: RegisterInput,
        hold: Option<EmailHold>,
    ) -> Result<Registered, AppError> {
        self.finish_protocol(input, hold, 2).await
    }

    async fn finish_protocol(
        &self,
        input: RegisterInput,
        hold: Option<EmailHold>,
        auth_protocol_version: u8,
    ) -> Result<Registered, AppError> {
        let email = Email::parse(&input.email).map_err(|_| AppError::Invalid("not an email"))?;
        if input.secret_key_version > 2 {
            return Err(AppError::Invalid("unknown secretKeyVersion"));
        }
        if self.config.require_2skd && input.secret_key_version == 0 {
            return Err(AppError::Invalid(
                "a client Secret Key (2SKD) is required for new accounts",
            ));
        }
        check_keys(&input)?;
        // The record is good only under the key the start ran under, and sign-in uses the key the
        // account is stored with: a change of key in between would make an account that no
        // password opens.
        if input
            .opaque_epoch
            .is_some_and(|epoch| epoch != self.auth.active_epoch())
        {
            return Err(AppError::Invalid(
                "the server's key changed while this account was being made; start again",
            ));
        }
        let now = self.env.now();

        let admin = input.setup_grant.is_some();
        if admin {
            // The grant is this process's; an admin may exist already (made by another replica
            // or before this one started), and the database knows.
            if self.users.count_admins().await? > 0 {
                self.setup.close();
                return Err(SetupError::AlreadyDone.into());
            }
            let grant = input.setup_grant.as_deref().unwrap_or_default();
            self.setup.claim(grant, now)?;
        } else if !self.config.signups_allowed {
            return Err(AppError::Forbidden);
        }
        // Gives the claim back however this ends short of `registered` or `resume`: an error, or
        // the request being dropped half way (a timeout, a closed connection).
        let _claim = admin.then(|| Claim(&self.setup));

        let result = self
            .create(input, email, admin, hold, auth_protocol_version)
            .await;
        match &result {
            Ok(registered) if admin => self.setup.registered(registered.user),
            Ok(_) => {}
            Err(AppError::Duplicate) if admin => {
                // Either the email is taken, or another replica registered the first admin in
                // the meantime and the marker the database keeps refused this account.
                if let Some(other) = self.users.first_admin().await? {
                    self.setup.resume(other);
                    return Err(SetupError::AlreadyDone.into());
                }
            }
            Err(_) => {}
        }
        result
    }

    async fn create(
        &self,
        input: RegisterInput,
        email: Email,
        admin: bool,
        hold: Option<EmailHold>,
        auth_protocol_version: u8,
    ) -> Result<Registered, AppError> {
        let record = if auth_protocol_version == 2 {
            self.auth.opaque2_registration_record(&input.upload)?
        } else {
            self.auth.registration_record(&input.upload)?
        };
        let now = self.env.now();
        let name = input
            .name
            .map(|n| n.trim().chars().take(MAX_NAME_LEN).collect::<String>())
            .filter(|n| !n.is_empty());
        let user = User {
            id: input.user,
            email,
            name,
            // The first admin is a plain user until setup finishes with a two-step method.
            role: Role::User,
            kdf: input.kdf,
            opaque_record: Some(record),
            wrapped_root_key: input.wrapped_root_key,
            public_bundle: input.public_bundle,
            bundle_signature: input.bundle_signature,
            sealed_private_keys: input.sealed_private_keys,
            key_version: FIRST_KEY_VERSION,
            security_stamp: random_uuid(&self.env),
            created_at: now,
            updated_at: now,
        };
        let opaque_epoch = input
            .opaque_epoch
            .unwrap_or_else(|| self.auth.active_epoch());
        let resilience = UserResilience {
            secret_key_version: input.secret_key_version,
            opaque_epoch,
            allow_web_vault: true,
            auth_protocol_version,
        };
        if admin {
            // The account, its initial resilience settings, and the first-admin marker go in
            // together: a second first admin (another replica has its own setup code) fails here,
            // in the database.
            self.users
                .insert_first_admin_with_resilience(&user, resilience)
                .await?;
        } else if let Some(hold) = hold {
            self.users
                .insert_held_with_resilience(
                    &user,
                    resilience,
                    hold.token_hash,
                    now,
                    hold.expires_at,
                )
                .await?;
        } else {
            self.users.insert_with_resilience(&user, resilience).await?;
        }
        Ok(Registered {
            user: user.id,
            admin,
        })
    }
}

pub(crate) fn check_keys(input: &RegisterInput) -> Result<(), AppError> {
    // Exactly the defaults and a 16-byte salt. Prelogin answers an unknown email with these, so a
    // registered account that differed would be told apart from an unknown one by its answer.
    if !input.kdf.is_account_default() {
        return Err(AppError::Invalid(
            "the KDF settings must be the defaults with a 16-byte salt",
        ));
    }
    check_bundle_and_signature(
        &input.public_bundle,
        &input.bundle_signature,
        input.user,
        FIRST_KEY_VERSION,
    )?;
    if input.wrapped_root_key.len() != WRAPPED_ROOT_KEY_LEN {
        return Err(AppError::Invalid("the wrapped root key is malformed"));
    }
    if !SEALED_PRIVATE_KEYS_RANGE.contains(&input.sealed_private_keys.len()) {
        return Err(AppError::Invalid("the sealed private keys are malformed"));
    }
    Ok(())
}

/// Checks the wire layout, account id, key version, suite-matched signature length, and
/// self-signature of either a `v1` (`sig1`, 3,621 B) or `v2` (`sig2`, 4,261 B) public bundle.
pub(crate) fn check_bundle_and_signature(
    bundle: &[u8],
    signature: &[u8],
    user: UserId,
    key_version: u32,
) -> Result<kemlock_crypto::bundle::Bundle, AppError> {
    let expected_sig_len = if bundle.len() == BUNDLE_LEN && bundle.starts_with(BUNDLE_PREFIX) {
        BUNDLE_SIGNATURE_LEN
    } else if bundle.len() == BUNDLE_V2_LEN && bundle.starts_with(BUNDLE_V2_PREFIX) {
        BUNDLE_SIGNATURE_V2_LEN
    } else {
        return Err(AppError::Invalid("the public bundle is malformed"));
    };
    if bundle[17..33] != *user.as_bytes() || bundle[33..37] != key_version.to_be_bytes() {
        return Err(AppError::Invalid("the public bundle is malformed"));
    }
    if signature.len() != expected_sig_len {
        return Err(AppError::Invalid("the bundle signature is malformed"));
    }
    let parsed = kemlock_crypto::bundle::Bundle::from_bytes(bundle)
        .map_err(|_| AppError::Invalid("the bundle signature doesn't verify"))?;
    parsed
        .verify_self_signature(signature)
        .map_err(|_| AppError::Invalid("the bundle signature doesn't verify"))?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    use kemlock_crypto::{bundle::Bundle, kx1, sig1};

    /// A bundle for `user` with `signing`'s public key and the signature that key makes of it.
    fn signed_bundle(user: UserId, signing: &sig1::SigningKey) -> (Vec<u8>, Vec<u8>) {
        let bundle = Bundle {
            account_id: *user.as_bytes(),
            key_version: FIRST_KEY_VERSION,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a length"),
            sig_public: signing.public_key().expect("a public key").into(),
        };
        let signature = bundle.sign(signing).expect("signs");
        (bundle.to_bytes(), signature)
    }

    fn input() -> RegisterInput {
        let user = UserId::random();
        let (public_bundle, bundle_signature) =
            signed_bundle(user, &sig1::SigningKey::from_bytes(&[8; 64]));
        RegisterInput {
            user,
            email: "a@b.co".into(),
            name: None,
            upload: vec![],
            kdf: KdfParams::new_account([3; 16]),
            public_bundle,
            bundle_signature,
            sealed_private_keys: vec![0; 40],
            wrapped_root_key: vec![0; WRAPPED_ROOT_KEY_LEN],
            setup_grant: None,
            secret_key_version: 0,
            opaque_epoch: None,
        }
    }

    #[test]
    fn a_well_formed_input_passes() {
        assert_eq!(check_keys(&input()), Ok(()));

        let user = UserId::random();
        let signing = kemlock_crypto::sig2::SigningKey::from_bytes(&[7; 64]);
        let bundle = Bundle {
            account_id: *user.as_bytes(),
            key_version: FIRST_KEY_VERSION,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a length"),
            sig_public: signing.public_key().expect("a sig2 public key").into(),
        };
        let bundle_signature = bundle.sign(&signing).expect("signs");
        let mut v2 = input();
        v2.user = user;
        v2.public_bundle = bundle.to_bytes();
        v2.bundle_signature = bundle_signature;
        assert_eq!(v2.public_bundle.len(), BUNDLE_V2_LEN);
        assert_eq!(v2.bundle_signature.len(), BUNDLE_SIGNATURE_V2_LEN);
        assert_eq!(check_keys(&v2), Ok(()));
    }

    #[test]
    fn a_bundle_for_another_account_is_refused() {
        let mut i = input();
        i.public_bundle[20] ^= 1;
        assert!(check_keys(&i).is_err());
    }

    #[test]
    fn a_bundle_signature_that_does_not_verify_is_refused() {
        // Filler, a flipped byte in each half, the signature of another account's bundle and
        // the signature of another key.
        let mut filler = input();
        filler.bundle_signature = vec![0x11; BUNDLE_SIGNATURE_LEN];
        assert_eq!(
            check_keys(&filler),
            Err(AppError::Invalid("the bundle signature doesn't verify"))
        );
        for index in [0, 3308, 3309, BUNDLE_SIGNATURE_LEN - 1] {
            let mut flipped = input();
            flipped.bundle_signature[index] ^= 1;
            assert!(check_keys(&flipped).is_err(), "byte {index}");
        }
        let other_user = signed_bundle(UserId::random(), &sig1::SigningKey::from_bytes(&[8; 64]));
        let mut other_bundle = input();
        other_bundle.bundle_signature = other_user.1;
        assert!(check_keys(&other_bundle).is_err());
        let mut by_other_key = input();
        by_other_key.bundle_signature = Bundle::from_bytes(&by_other_key.public_bundle)
            .expect("parses")
            .sign(&sig1::SigningKey::from_bytes(&[9; 64]))
            .expect("signs");
        assert!(check_keys(&by_other_key).is_err());
    }

    #[test]
    fn a_bundle_with_a_weak_ed25519_key_is_refused_even_when_signed() {
        // The identity point verifies any message as Ed25519, so an attacker could "sign" with
        // it; the bundle is refused when it is parsed, whatever its signature.
        let user = UserId::random();
        let (mut bundle, signature) = signed_bundle(user, &sig1::SigningKey::from_bytes(&[8; 64]));
        let end = bundle.len();
        bundle[end - 32..].fill(0);
        bundle[end - 32] = 1;
        let mut forged = signature;
        let at = forged.len() - 64;
        forged[at..].fill(0);
        forged[at] = 1;
        let mut i = input();
        i.user = user;
        i.public_bundle = bundle;
        i.bundle_signature = forged;
        assert!(check_keys(&i).is_err());
    }

    #[test]
    fn any_kdf_but_the_default_with_a_sixteen_byte_salt_is_refused() {
        let tweaks: [fn(&mut RegisterInput); 6] = [
            |i| i.kdf.memory_kib = 32 * 1024,
            |i| i.kdf.memory_kib = 128 * 1024,
            |i| i.kdf.iterations = 4,
            |i| i.kdf.parallelism = 2,
            |i| i.kdf.salt = vec![3; 32],
            |i| i.kdf.salt = vec![3; 100_000],
        ];
        for tweak in tweaks {
            let mut i = input();
            tweak(&mut i);
            assert!(check_keys(&i).is_err());
        }
    }

    #[test]
    fn short_blobs_and_weak_kdf_are_refused() {
        let mut i = input();
        i.wrapped_root_key.pop();
        assert!(check_keys(&i).is_err());
        let mut i = input();
        i.kdf.iterations = 1;
        assert!(check_keys(&i).is_err());
        let mut i = input();
        i.sealed_private_keys = vec![0; 3];
        assert!(check_keys(&i).is_err());
    }
}
