//! The account's sealed private keys: what a Klavidor-only account stores as `sealed_private_keys`.
//!
//! ```text
//! seal key     = the user key's child "kemlock/v1/private-keys"
//! plaintext_v1 = u8(1) ‖ kx1 private key (96) ‖ sig1 private key (64)   (161 bytes)
//! plaintext_v2 = u8(2) ‖ kx1 private key (96) ‖ sig2 private key (64)   (161 bytes)
//! aad          = "kemlock/v1/private-keys" ‖ account id (16) ‖ u32be(key version)
//! sealed       = AES-256-GCM(seal key, nonce, plaintext, aad)           (189 bytes)
//! ```
//!
//! Because `sig1` and `sig2` private keys are both 64 bytes, the sealed blob size remains 189
//! bytes and `plaintext[0]` (`1` for `sig1`, `2` for `sig2`) is authenticated inside AES-256-GCM.

use zeroize::Zeroizing;

use crate::{
    Error, aead,
    backend::{Active, Backend},
    keys::{PRIVATE_KEYS_LABEL, SecretKey},
    kx1,
    sig::{self, SigSigningKey, SigSuite, SignerKey},
    sig1, sig2,
    wire::array_ref,
};

const AAD_LABEL: &[u8] = b"kemlock/v1/private-keys";
const PLAINTEXT_V1: u8 = 1;
const PLAINTEXT_V2: u8 = 2;

/// What is sealed: a version byte, the `kx1` private key, then the `sig1`/`sig2` private key.
pub const PLAINTEXT_LEN: usize = 1 + kx1::PRIVATE_KEY_LEN + sig::PRIVATE_KEY_LEN;
/// The length of the sealed blob: nonce, version byte, both private keys, tag (189 bytes).
pub const SEALED_LEN: usize = PLAINTEXT_LEN + aead::OVERHEAD;

/// The additional data the seal binds: the account and the key version.
pub fn aad(account_id: &[u8; 16], key_version: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(AAD_LABEL.len() + 20);
    out.extend_from_slice(AAD_LABEL);
    out.extend_from_slice(account_id);
    out.extend_from_slice(&key_version.to_be_bytes());
    out
}

/// Seals the account's two private keys under the user key's `"kemlock/v1/private-keys"` child.
pub fn seal(
    user_key: &SecretKey,
    kx1_private: &kx1::PrivateKey,
    sig_private: &impl SignerKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    seal_in::<Active>(user_key, kx1_private, sig_private, account_id, key_version)
}

pub(crate) fn seal_in<B: Backend>(
    user_key: &SecretKey,
    kx1_private: &kx1::PrivateKey,
    sig_private: &impl SignerKey,
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<Vec<u8>, Error> {
    let key = user_key.child_in::<B>(PRIVATE_KEYS_LABEL)?;
    let version = match sig_private.suite() {
        SigSuite::Sig1 => PLAINTEXT_V1,
        SigSuite::Sig2 => PLAINTEXT_V2,
    };
    let mut plain = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
    plain.push(version);
    plain.extend_from_slice(kx1_private.as_bytes());
    plain.extend_from_slice(sig_private.as_key_bytes());
    aead::seal::<B>(key.as_bytes(), &aad(account_id, key_version), &plain)
}

/// Opens the blob, returning `(kx1::PrivateKey, SigSigningKey)` for `v1` (`Sig1`) or `v2` (`Sig2`).
/// Fails under another user key, account or key version, for an unknown version byte, for a blob
/// of any other length, and for any altered byte.
pub fn open(
    user_key: &SecretKey,
    sealed: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<(kx1::PrivateKey, SigSigningKey), Error> {
    open_in::<Active>(user_key, sealed, account_id, key_version)
}

pub(crate) fn open_in<B: Backend>(
    user_key: &SecretKey,
    sealed: &[u8],
    account_id: &[u8; 16],
    key_version: u32,
) -> Result<(kx1::PrivateKey, SigSigningKey), Error> {
    if sealed.len() != SEALED_LEN {
        return Err(Error::invalid());
    }
    let key = user_key.child_in::<B>(PRIVATE_KEYS_LABEL)?;
    let plain = aead::open::<B>(key.as_bytes(), &aad(account_id, key_version), sealed)?;
    if plain.len() != PLAINTEXT_LEN {
        return Err(Error::invalid());
    }
    let (kx, sig_bytes) = plain[1..].split_at(kx1::PRIVATE_KEY_LEN);
    let sig_arr = array_ref(sig_bytes)?;
    let sig = match plain[0] {
        PLAINTEXT_V1 => SigSigningKey::Sig1(sig1::SigningKey::from_bytes(sig_arr)),
        PLAINTEXT_V2 => SigSigningKey::Sig2(sig2::SigningKey::from_bytes(sig_arr)),
        _ => return Err(Error::invalid()),
    };
    Ok((kx1::PrivateKey::from_bytes(array_ref(kx)?), sig))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACCOUNT: [u8; 16] = [3; 16];

    #[test]
    fn sizes_match_the_layout() {
        assert_eq!(PLAINTEXT_LEN, 161);
        assert_eq!(SEALED_LEN, 189);
    }

    #[test]
    fn round_trips_v1_and_v2() {
        for_backends!(B => {
            let user = SecretKey::from_bytes(&[9; 32]);
            let kx = kx1::PrivateKey::from_bytes(&[5; kx1::PRIVATE_KEY_LEN]);
            for suite in [SigSuite::Sig1, SigSuite::Sig2] {
                let sig = SigSigningKey::from_bytes(suite, &[6; 64]);
                let sealed = seal_in::<B>(&user, &kx, &sig, &ACCOUNT, 1).expect("seal");
                assert_eq!(sealed.len(), SEALED_LEN, "{}", B::NAME);
                let (kx2, sig2) = open_in::<B>(&user, &sealed, &ACCOUNT, 1).expect("open");
                assert_eq!(kx2.as_bytes(), kx.as_bytes());
                assert_eq!(sig2.suite(), suite);
                assert_eq!(sig2.as_bytes(), sig.as_bytes());
            }
        });
    }

    #[test]
    fn rejects_unknown_plaintext_version_and_tampering() {
        for_backends!(B => {
            let user = SecretKey::from_bytes(&[9; 32]);
            let kx = kx1::PrivateKey::from_bytes(&[5; kx1::PRIVATE_KEY_LEN]);
            let sig = sig2::SigningKey::from_bytes(&[6; 64]);
            let sealed = seal_in::<B>(&user, &kx, &sig, &ACCOUNT, 1).expect("seal");
            for i in 0..sealed.len() {
                let mut bad = sealed.clone();
                bad[i] ^= 0x80;
                assert!(open_in::<B>(&user, &bad, &ACCOUNT, 1).is_err(), "byte {i}");
            }
            // Encrypting plaintext[0] = 3 under the right key and aad must still fail version check
            let child = user.child_in::<B>(PRIVATE_KEYS_LABEL).expect("child");
            let mut bad_plain = vec![3u8];
            bad_plain.extend_from_slice(kx.as_bytes());
            bad_plain.extend_from_slice(sig.as_bytes());
            let bad_sealed = aead::seal::<B>(child.as_bytes(), &aad(&ACCOUNT, 1), &bad_plain).expect("seal");
            assert!(open_in::<B>(&user, &bad_sealed, &ACCOUNT, 1).is_err());
        });
    }

    #[test]
    fn aad_layout_matches_the_doc() {
        let aad = aad(&ACCOUNT, 0x0102_0304);
        assert_eq!(&aad[..23], b"kemlock/v1/private-keys");
        assert_eq!(&aad[23..39], &ACCOUNT);
        assert_eq!(&aad[39..], &[1, 2, 3, 4]);
    }
}
