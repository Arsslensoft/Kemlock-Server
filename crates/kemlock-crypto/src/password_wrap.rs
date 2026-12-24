//! The password wrap of the root key on Klavidor-only accounts.
//!
//! ```text
//! wrap key = HKDF(ikm = master key ‖ OPAQUE export key, salt = absent,
//!                 info = "kemlock/v1/password-wrap", L = 32)
//! aad      = "kemlock/v1/root-wrap" ‖ account id (16) ‖ u32be(key version)
//! wrapped  = AES-256-GCM(wrap key, nonce, root key, aad)
//! ```
//!
//! Neither the master key nor the export key alone opens the wrap.

use zeroize::Zeroizing;

use crate::{
    Error, aead,
    argon2id::SALT_LEN,
    backend::{Active, Backend},
    keys::{ROOT_KEY_LEN, RootKey, SecretKey},
    sk1::SECRET_KEY_LEN,
    sk2::SECRET_KEY_LEN as SECRET_KEY_V2_LEN,
};

const WRAP_INFO: &[u8] = b"kemlock/v1/password-wrap";
const AAD_LABEL: &[u8] = b"kemlock/v1/root-wrap";

const AUTH_V2_INFO: &[u8] = b"kemlock/v2/2skd-auth";
const WRAP_V2_INFO: &[u8] = b"kemlock/v2/password-wrap";
const AAD_V2_LABEL: &[u8] = b"kemlock/v2/root-wrap";

const AUTH_V3_INFO: &[u8] = b"kemlock/v3/2skd-auth";
const WRAP_V3_INFO: &[u8] = b"kemlock/v3/password-wrap";
const AAD_V3_LABEL: &[u8] = b"kemlock/v3/root-wrap";
const MAX_SALT_LEN: usize = 64;

/// The length of a wrapped root key: nonce, 64 key bytes, tag.
pub const WRAPPED_LEN: usize = ROOT_KEY_LEN + aead::OVERHEAD;

/// The key the root key is wrapped under.
pub fn wrap_key(master_key: &[u8; 32], export_key: &[u8; 64]) -> Result<SecretKey, Error> {
    wrap_key_in::<Active>(master_key, export_key)
}

pub(crate) fn wrap_key_in<B: Backend>(
    master_key: &[u8; 32],
    export_key: &[u8; 64],
) -> Result<SecretKey, Error> {
    let mut ikm = Zeroizing::new([0u8; 96]);
    ikm[..32].copy_from_slice(master_key);
    ikm[32..].copy_from_slice(export_key);
    let mut out = Zeroizing::new([0u8; 32]);
    B::hkdf_sha256(&*ikm, None, WRAP_INFO, &mut *out)?;
    Ok(SecretKey::from_bytes(&out))
}

/// The additional data the wrap binds: the account and the key version.
pub fn aad(account_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_LABEL.len() + 20);
    out.extend_from_slice(AAD_LABEL);
    out.extend_from_slice(account_id);
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

/// Wraps the root key: `nonce(12) ‖ ciphertext(64) ‖ tag(16)`.
pub fn seal(
    master_key: &[u8; 32],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    seal_in::<Active>(master_key, export_key, root, account_id, key_version)
}

pub(crate) fn seal_in<B: Backend>(
    master_key: &[u8; 32],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    let key = wrap_key_in::<B>(master_key, export_key)?;
    aead::seal::<B>(
        key.as_bytes(),
        &aad(account_id, key_version),
        root.as_bytes(),
    )
}

/// Opens a wrapped root key. Fails for a wrong master key or export key, another account or key
/// version, and any altered byte.
pub fn open(
    master_key: &[u8; 32],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    open_in::<Active>(master_key, export_key, wrapped, account_id, key_version)
}

pub(crate) fn open_in<B: Backend>(
    master_key: &[u8; 32],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Error::invalid());
    }
    let key = wrap_key_in::<B>(master_key, export_key)?;
    let plain = aead::open::<B>(key.as_bytes(), &aad(account_id, key_version), wrapped)?;
    let bytes: &[u8; ROOT_KEY_LEN] = plain.as_slice().try_into().map_err(|_| Error::invalid())?;
    Ok(RootKey::from_bytes(bytes))
}

// ---- v2 (2SKD: Master Password + 128-bit Client Secret Key) ------------------------------------

/// Derives the 32-byte OPAQUE authentication secret for `v2` (2SKD) accounts:
/// `HKDF-SHA256(ikm = password_key(32) ‖ secret_key(16), salt = salt, info = "kemlock/v2/2skd-auth", L = 32)`.
pub fn auth_secret_v2(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    salt: &[u8],
) -> Result<[u8; 32], Error> {
    auth_secret_v2_in::<Active>(password_key, secret_key, salt)
}

pub(crate) fn auth_secret_v2_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    salt: &[u8],
) -> Result<[u8; 32], Error> {
    if !(SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(Error::invalid());
    }
    let mut ikm = Zeroizing::new([0u8; 32 + SECRET_KEY_LEN]);
    ikm[..32].copy_from_slice(password_key);
    ikm[32..].copy_from_slice(secret_key);
    let mut out = [0u8; 32];
    B::hkdf_sha256(&*ikm, Some(salt), AUTH_V2_INFO, &mut out)?;
    Ok(out)
}

/// Derives the root-key wrapping key for `v2` (2SKD) accounts:
/// `HKDF-SHA256(ikm = password_key(32) ‖ secret_key(16) ‖ export_key(64), salt = absent, info = "kemlock/v2/password-wrap", L = 32)`.
pub fn wrap_key_v2(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
) -> Result<SecretKey, Error> {
    wrap_key_v2_in::<Active>(password_key, secret_key, export_key)
}

pub(crate) fn wrap_key_v2_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
) -> Result<SecretKey, Error> {
    let mut ikm = Zeroizing::new([0u8; 32 + SECRET_KEY_LEN + 64]);
    ikm[..32].copy_from_slice(password_key);
    ikm[32..32 + SECRET_KEY_LEN].copy_from_slice(secret_key);
    ikm[32 + SECRET_KEY_LEN..].copy_from_slice(export_key);
    let mut out = Zeroizing::new([0u8; 32]);
    B::hkdf_sha256(&*ikm, None, WRAP_V2_INFO, &mut *out)?;
    Ok(SecretKey::from_bytes(&out))
}

/// Additional authenticated data for a `v2` (2SKD) root-key wrap.
pub fn aad_v2(account_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_V2_LABEL.len() + 20);
    out.extend_from_slice(AAD_V2_LABEL);
    out.extend_from_slice(account_id);
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

/// Wraps the root key under `password_key`, `secret_key`, and OPAQUE `export_key` (`v2`, 92 bytes).
pub fn seal_v2(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    seal_v2_in::<Active>(
        password_key,
        secret_key,
        export_key,
        root,
        account_id,
        key_version,
    )
}

pub(crate) fn seal_v2_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    let key = wrap_key_v2_in::<B>(password_key, secret_key, export_key)?;
    aead::seal::<B>(
        key.as_bytes(),
        &aad_v2(account_id, key_version),
        root.as_bytes(),
    )
}

/// Opens a `v2` (2SKD) wrapped root key. Fails if any of `password_key`, `secret_key`,
/// `export_key`, `account_id`, or `key_version` is wrong, or if a `v1` wrap is supplied.
pub fn open_v2(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    open_v2_in::<Active>(
        password_key,
        secret_key,
        export_key,
        wrapped,
        account_id,
        key_version,
    )
}

pub(crate) fn open_v2_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_LEN],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Error::invalid());
    }
    let key = wrap_key_v2_in::<B>(password_key, secret_key, export_key)?;
    let plain = aead::open::<B>(key.as_bytes(), &aad_v2(account_id, key_version), wrapped)?;
    let bytes: &[u8; ROOT_KEY_LEN] = plain.as_slice().try_into().map_err(|_| Error::invalid())?;
    Ok(RootKey::from_bytes(bytes))
}

// ---- v3 (PQ 2SKD: Master Password + 256-bit `sk2` Client Secret Key, HKDF-SHA512) ---------------

/// Derives the 32-byte `opaque2` authentication secret for `v3` (`sk2`) accounts:
/// `HKDF-SHA512(ikm = password_key(32) ‖ secret_key(32), salt = salt, info = "kemlock/v3/2skd-auth", L = 32)`.
pub fn auth_secret_v3(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    salt: &[u8],
) -> Result<[u8; 32], Error> {
    auth_secret_v3_in::<Active>(password_key, secret_key, salt)
}

pub(crate) fn auth_secret_v3_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    salt: &[u8],
) -> Result<[u8; 32], Error> {
    if !(SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(Error::invalid());
    }
    let mut ikm = Zeroizing::new([0u8; 32 + SECRET_KEY_V2_LEN]);
    ikm[..32].copy_from_slice(password_key);
    ikm[32..].copy_from_slice(secret_key);
    let mut out = [0u8; 32];
    B::hkdf_sha512(&*ikm, Some(salt), AUTH_V3_INFO, &mut out)?;
    Ok(out)
}

/// Derives the root-key wrapping key for `v3` (`sk2`) accounts:
/// `HKDF-SHA512(ikm = password_key(32) ‖ secret_key(32) ‖ export_key(64), salt = absent, info = "kemlock/v3/password-wrap", L = 32)`.
pub fn wrap_key_v3(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
) -> Result<SecretKey, Error> {
    wrap_key_v3_in::<Active>(password_key, secret_key, export_key)
}

pub(crate) fn wrap_key_v3_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
) -> Result<SecretKey, Error> {
    let mut ikm = Zeroizing::new([0u8; 32 + SECRET_KEY_V2_LEN + 64]);
    ikm[..32].copy_from_slice(password_key);
    ikm[32..32 + SECRET_KEY_V2_LEN].copy_from_slice(secret_key);
    ikm[32 + SECRET_KEY_V2_LEN..].copy_from_slice(export_key);
    let mut out = Zeroizing::new([0u8; 32]);
    B::hkdf_sha512(&*ikm, None, WRAP_V3_INFO, &mut *out)?;
    Ok(SecretKey::from_bytes(&out))
}

/// Additional authenticated data for a `v3` (`sk2`) root-key wrap.
pub fn aad_v3(account_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_V3_LABEL.len() + 20);
    out.extend_from_slice(AAD_V3_LABEL);
    out.extend_from_slice(account_id);
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

/// Wraps the root key under `password_key`, 256-bit `secret_key` (`sk2`), and `export_key` (`v3`, 92 bytes).
pub fn seal_v3(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    seal_v3_in::<Active>(
        password_key,
        secret_key,
        export_key,
        root,
        account_id,
        key_version,
    )
}

pub(crate) fn seal_v3_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
    root: &RootKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    let key = wrap_key_v3_in::<B>(password_key, secret_key, export_key)?;
    aead::seal::<B>(
        key.as_bytes(),
        &aad_v3(account_id, key_version),
        root.as_bytes(),
    )
}

/// Opens a `v3` (`sk2`) wrapped root key. Fails if any of `password_key`, `secret_key`,
/// `export_key`, `account_id`, or `key_version` is wrong, or if a `v1`/`v2` wrap is supplied.
pub fn open_v3(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    open_v3_in::<Active>(
        password_key,
        secret_key,
        export_key,
        wrapped,
        account_id,
        key_version,
    )
}

pub(crate) fn open_v3_in<B: Backend>(
    password_key: &[u8; 32],
    secret_key: &[u8; SECRET_KEY_V2_LEN],
    export_key: &[u8; 64],
    wrapped: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<RootKey, Error> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(Error::invalid());
    }
    let key = wrap_key_v3_in::<B>(password_key, secret_key, export_key)?;
    let plain = aead::open::<B>(key.as_bytes(), &aad_v3(account_id, key_version), wrapped)?;
    let bytes: &[u8; ROOT_KEY_LEN] = plain.as_slice().try_into().map_err(|_| Error::invalid())?;
    Ok(RootKey::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: [u8; 32] = [1; 32];
    const EXPORT: [u8; 64] = [2; 64];
    const ACCOUNT: [u8; 16] = [3; 16];

    #[test]
    fn round_trips() {
        for_backends!(B => {
            let root = RootKey::from_bytes(&[7u8; 64]);
            let wrapped = seal_in::<B>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
            assert_eq!(wrapped.len(), WRAPPED_LEN);
            let opened = open_in::<B>(&MASTER, &EXPORT, &wrapped, &ACCOUNT, 1).expect("open");
            assert_eq!(opened.as_bytes(), root.as_bytes(), "{}", B::NAME);
        });
    }

    #[test]
    fn neither_secret_alone_opens_it() {
        for_backends!(B => {
            let root = RootKey::from_bytes(&[7u8; 64]);
            let wrapped = seal_in::<B>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
            assert!(open_in::<B>(&[9; 32], &EXPORT, &wrapped, &ACCOUNT, 1).is_err());
            assert!(open_in::<B>(&MASTER, &[9; 64], &wrapped, &ACCOUNT, 1).is_err());
        });
    }

    #[test]
    fn account_and_key_version_are_bound() {
        for_backends!(B => {
            let root = RootKey::from_bytes(&[7u8; 64]);
            let wrapped = seal_in::<B>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
            assert!(open_in::<B>(&MASTER, &EXPORT, &wrapped, &[4; 16], 1).is_err());
            assert!(open_in::<B>(&MASTER, &EXPORT, &wrapped, &ACCOUNT, 2).is_err());
        });
    }

    #[test]
    fn tampering_and_wrong_lengths_fail() {
        for_backends!(B => {
            let root = RootKey::from_bytes(&[7u8; 64]);
            let wrapped = seal_in::<B>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
            for i in 0..wrapped.len() {
                let mut bad = wrapped.clone();
                bad[i] ^= 0x80;
                assert!(open_in::<B>(&MASTER, &EXPORT, &bad, &ACCOUNT, 1).is_err(), "byte {i}");
            }
            let mut long = wrapped.clone();
            long.push(0);
            assert!(open_in::<B>(&MASTER, &EXPORT, &long, &ACCOUNT, 1).is_err());
            assert!(open_in::<B>(&MASTER, &EXPORT, &wrapped[1..], &ACCOUNT, 1).is_err());
        });
    }

    #[test]
    fn aad_layout_matches_the_doc() {
        let aad = aad(&ACCOUNT, 0x0102_0304);
        assert_eq!(&aad[..20], b"kemlock/v1/root-wrap");
        assert_eq!(&aad[20..36], &ACCOUNT);
        assert_eq!(&aad[36..], &[1, 2, 3, 4]);
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn a_wrap_made_on_one_backend_opens_on_the_other() {
        use crate::backend::{aws_lc::AwsLc, rustcrypto::RustCrypto};
        let root = RootKey::from_bytes(&[7u8; 64]);
        let a = seal_in::<AwsLc>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
        let b = seal_in::<RustCrypto>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal");
        assert_eq!(
            open_in::<RustCrypto>(&MASTER, &EXPORT, &a, &ACCOUNT, 1)
                .expect("open")
                .as_bytes(),
            root.as_bytes()
        );
        assert_eq!(
            open_in::<AwsLc>(&MASTER, &EXPORT, &b, &ACCOUNT, 1)
                .expect("open")
                .as_bytes(),
            root.as_bytes()
        );
    }

    #[test]
    fn v2_requires_all_three_secrets_and_isolates_from_v1() {
        const SK: [u8; SECRET_KEY_LEN] = [5; SECRET_KEY_LEN];
        for_backends!(B => {
            let salt = crate::rand::try_bytes::<B, 16>().expect("salt");
            let short_salt = crate::rand::try_bytes::<B, 8>().expect("short salt");
            let root = RootKey::from_bytes(&[7u8; 64]);
            let auth = auth_secret_v2_in::<B>(&MASTER, &SK, &salt).expect("auth secret");
            assert_ne!(auth, MASTER);
            assert_ne!(
                auth,
                auth_secret_v2_in::<B>(&MASTER, &[6; SECRET_KEY_LEN], &salt).expect("other sk")
            );
            assert!(auth_secret_v2_in::<B>(&MASTER, &SK, &short_salt).is_err());

            let wrapped_v2 = seal_v2_in::<B>(&MASTER, &SK, &EXPORT, &root, &ACCOUNT, 1).expect("seal v2");
            assert_eq!(wrapped_v2.len(), WRAPPED_LEN);
            let opened = open_v2_in::<B>(&MASTER, &SK, &EXPORT, &wrapped_v2, &ACCOUNT, 1).expect("open v2");
            assert_eq!(opened.as_bytes(), root.as_bytes(), "{}", B::NAME);

            // Wrong password_key, secret_key, export_key, account, or key_version must fail
            assert!(open_v2_in::<B>(&[9; 32], &SK, &EXPORT, &wrapped_v2, &ACCOUNT, 1).is_err());
            assert!(open_v2_in::<B>(&MASTER, &[9; SECRET_KEY_LEN], &EXPORT, &wrapped_v2, &ACCOUNT, 1).is_err());
            assert!(open_v2_in::<B>(&MASTER, &SK, &[9; 64], &wrapped_v2, &ACCOUNT, 1).is_err());
            assert!(open_v2_in::<B>(&MASTER, &SK, &EXPORT, &wrapped_v2, &[4; 16], 1).is_err());
            assert!(open_v2_in::<B>(&MASTER, &SK, &EXPORT, &wrapped_v2, &ACCOUNT, 2).is_err());

            // v1 opener cannot open v2 wrap, and v2 opener cannot open v1 wrap
            assert!(open_in::<B>(&MASTER, &EXPORT, &wrapped_v2, &ACCOUNT, 1).is_err());
            let wrapped_v1 = seal_in::<B>(&MASTER, &EXPORT, &root, &ACCOUNT, 1).expect("seal v1");
            assert!(open_v2_in::<B>(&MASTER, &SK, &EXPORT, &wrapped_v1, &ACCOUNT, 1).is_err());
        });
    }

    #[test]
    fn v3_requires_all_three_secrets_and_isolates_from_v1_and_v2() {
        const SK2: [u8; SECRET_KEY_V2_LEN] = [0x2a; SECRET_KEY_V2_LEN];
        for_backends!(B => {
            let salt = crate::rand::try_bytes::<B, 16>().expect("salt");
            let short_salt = crate::rand::try_bytes::<B, 8>().expect("short salt");
            let root = RootKey::from_bytes(&[7u8; 64]);
            let auth = auth_secret_v3_in::<B>(&MASTER, &SK2, &salt).expect("auth v3");
            assert_ne!(auth, MASTER);
            assert_ne!(
                auth,
                auth_secret_v3_in::<B>(&MASTER, &[0x2b; SECRET_KEY_V2_LEN], &salt).expect("other sk2")
            );
            assert!(auth_secret_v3_in::<B>(&MASTER, &SK2, &short_salt).is_err());

            let wrapped_v3 = seal_v3_in::<B>(&MASTER, &SK2, &EXPORT, &root, &ACCOUNT, 1).expect("seal v3");
            assert_eq!(wrapped_v3.len(), WRAPPED_LEN);
            let opened = open_v3_in::<B>(&MASTER, &SK2, &EXPORT, &wrapped_v3, &ACCOUNT, 1).expect("open v3");
            assert_eq!(opened.as_bytes(), root.as_bytes(), "{}", B::NAME);

            assert!(open_v3_in::<B>(&[9; 32], &SK2, &EXPORT, &wrapped_v3, &ACCOUNT, 1).is_err());
            assert!(open_v3_in::<B>(&MASTER, &[9; SECRET_KEY_V2_LEN], &EXPORT, &wrapped_v3, &ACCOUNT, 1).is_err());
            assert!(open_v3_in::<B>(&MASTER, &SK2, &[9; 64], &wrapped_v3, &ACCOUNT, 1).is_err());
            assert!(open_v3_in::<B>(&MASTER, &SK2, &EXPORT, &wrapped_v3, &[4; 16], 1).is_err());
            assert!(open_v3_in::<B>(&MASTER, &SK2, &EXPORT, &wrapped_v3, &ACCOUNT, 2).is_err());

            assert!(open_in::<B>(&MASTER, &EXPORT, &wrapped_v3, &ACCOUNT, 1).is_err());
            assert!(open_v2_in::<B>(&MASTER, &[5; SECRET_KEY_LEN], &EXPORT, &wrapped_v3, &ACCOUNT, 1).is_err());
        });
    }
}
