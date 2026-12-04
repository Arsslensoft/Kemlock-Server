//! `sig2`, the NIST Category 5 hybrid signing key: ML-DSA-87 + Ed25519, both must verify.
//!
//! - Public key: `ML-DSA-87 public key (2592) ‖ Ed25519 public key (32)`, 2624 bytes.
//! - Private key: `ML-DSA-87 seed ξ (32) ‖ Ed25519 seed (32)`, 64 bytes.
//! - The signed message is `m' = "kemlock/v2/sig2" ‖ lp(context) ‖ lp(message)`.
//! - Signature: `ML-DSA-87.Sign(sk_m, m', ctx = empty) (4627) ‖ Ed25519.Sign(sk_e, m') (64)`,
//!   4691 bytes.

use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error,
    backend::{Active, Backend, MLDSA_SEED_LEN, MLDSA87_PUBLIC_LEN, MLDSA87_SIGNATURE_LEN},
    ed25519, rand,
    wire::{array, array_ref, lp},
};

pub use crate::sig1::context;

const LABEL: &[u8] = b"kemlock/v2/sig2";
const ED25519_LEN: usize = 32;
const ED25519_SIGNATURE_LEN: usize = 64;

/// The length of a `sig2` public key (2,624 bytes).
pub const PUBLIC_KEY_LEN: usize = MLDSA87_PUBLIC_LEN + ED25519_LEN;
/// The length of a `sig2` private key (64 bytes).
pub const PRIVATE_KEY_LEN: usize = MLDSA_SEED_LEN + ED25519_LEN;
/// The length of a `sig2` signature (4,691 bytes).
pub const SIGNATURE_LEN: usize = MLDSA87_SIGNATURE_LEN + ED25519_SIGNATURE_LEN;

/// A `sig2` public key (`ML-DSA-87 + Ed25519`).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl PublicKey {
    /// Takes the 2,624 bytes of a public key. The Ed25519 half must be a canonical encoding of a
    /// point that does not have small order (`docs/crypto.md`, "Ed25519 verification rule").
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicKey, Error> {
        let key: Box<[u8; PUBLIC_KEY_LEN]> = Box::new(array(bytes)?);
        ed25519::check_public_key(array_ref(&key[MLDSA87_PUBLIC_LEN..])?)?;
        Ok(PublicKey(key))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Passes only when both the ML-DSA-87 and the Ed25519 signature verify over the same message.
    pub fn verify(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_in::<Active>(self, context, message, signature)
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("sig2::PublicKey").finish_non_exhaustive()
    }
}

/// A `sig2` private key (`ML-DSA-87 seed ‖ Ed25519 seed`). Wiped on drop; `Debug` shows no contents.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SigningKey([u8; PRIVATE_KEY_LEN]);

impl SigningKey {
    /// A fresh random key.
    pub fn generate() -> SigningKey {
        SigningKey(rand::bytes())
    }

    pub fn from_bytes(bytes: &[u8; PRIVATE_KEY_LEN]) -> SigningKey {
        SigningKey(*bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        &self.0
    }

    pub fn public_key(&self) -> Result<PublicKey, Error> {
        public_key_in::<Active>(self)
    }

    /// Signs `message` under `context`: 4,691 bytes.
    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
        sign_in::<Active>(self, context, message)
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("sig2::SigningKey").finish_non_exhaustive()
    }
}

/// `"kemlock/v2/sig2" ‖ lp(context) ‖ lp(message)`, what both algorithms sign.
fn signed_message(context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(LABEL.len() + 8 + context.len() + message.len());
    out.extend_from_slice(LABEL);
    lp(&mut out, context.as_bytes())?;
    lp(&mut out, message)?;
    Ok(out)
}

pub(crate) fn public_key_in<B: Backend>(key: &SigningKey) -> Result<PublicKey, Error> {
    let seed_m: &[u8; MLDSA_SEED_LEN] = array_ref(&key.0[..MLDSA_SEED_LEN])?;
    let seed_e: &[u8; ED25519_LEN] = array_ref(&key.0[MLDSA_SEED_LEN..])?;
    let public_m = B::mldsa87_public(seed_m)?;
    if public_m.len() != MLDSA87_PUBLIC_LEN {
        return Err(Error::invalid());
    }
    let public_e = B::ed25519_public(seed_e)?;
    let mut out = Box::new([0u8; PUBLIC_KEY_LEN]);
    out[..MLDSA87_PUBLIC_LEN].copy_from_slice(&public_m);
    out[MLDSA87_PUBLIC_LEN..].copy_from_slice(&public_e);
    Ok(PublicKey(out))
}

pub(crate) fn sign_in<B: Backend>(
    key: &SigningKey,
    context: &str,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let seed_m: &[u8; MLDSA_SEED_LEN] = array_ref(&key.0[..MLDSA_SEED_LEN])?;
    let seed_e: &[u8; ED25519_LEN] = array_ref(&key.0[MLDSA_SEED_LEN..])?;
    let signed = Zeroizing::new(signed_message(context, message)?);
    let sig_m = B::mldsa87_sign(seed_m, &signed)?;
    if sig_m.len() != MLDSA87_SIGNATURE_LEN {
        return Err(Error::invalid());
    }
    let sig_e = B::ed25519_sign(seed_e, &signed)?;
    let mut out = Vec::with_capacity(SIGNATURE_LEN);
    out.extend_from_slice(&sig_m);
    out.extend_from_slice(&sig_e);
    Ok(out)
}

pub(crate) fn verify_in<B: Backend>(
    public: &PublicKey,
    context: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), Error> {
    let signature: &[u8; SIGNATURE_LEN] = array_ref(signature)?;
    let public_m = &public.0[..MLDSA87_PUBLIC_LEN];
    let public_e: &[u8; ED25519_LEN] = array_ref(&public.0[MLDSA87_PUBLIC_LEN..])?;
    let signed = signed_message(context, message)?;
    // Both are checked whichever fails first, so the time doesn't say which half was wrong.
    let m = B::mldsa87_verify(public_m, &signed, &signature[..MLDSA87_SIGNATURE_LEN]);
    let e = B::ed25519_verify(public_e, &signed, &signature[MLDSA87_SIGNATURE_LEN..]);
    if m.is_ok() && e.is_ok() {
        Ok(())
    } else {
        Err(Error::invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_match_the_spec() {
        assert_eq!(PUBLIC_KEY_LEN, 2624);
        assert_eq!(PRIVATE_KEY_LEN, 64);
        assert_eq!(SIGNATURE_LEN, 4691);
    }

    #[test]
    fn signed_message_layout_and_domain_separation() {
        let m = signed_message("ctx", b"msg").expect("short");
        let mut expected = b"kemlock/v2/sig2".to_vec();
        expected.extend_from_slice(&[0, 0, 0, 3]);
        expected.extend_from_slice(b"ctx");
        expected.extend_from_slice(&[0, 0, 0, 3]);
        expected.extend_from_slice(b"msg");
        assert_eq!(m, expected);
    }

    #[test]
    fn debug_shows_no_contents() {
        assert!(!format!("{:?}", SigningKey::from_bytes(&[0xEE; 64])).contains("238"));
    }

    #[test]
    fn signing_and_verifying_round_trip() {
        for_backends!(B => {
            let key = SigningKey::from_bytes(&[11; 64]);
            let public = public_key_in::<B>(&key).expect("public key");
            let sig = sign_in::<B>(&key, "bundle", b"hello").expect("sign");
            assert_eq!(sig.len(), SIGNATURE_LEN, "{}", B::NAME);
            verify_in::<B>(&public, "bundle", b"hello", &sig).expect("verify");
        });
    }

    #[test]
    fn wrong_context_message_key_or_length_fails() {
        for_backends!(B => {
            let key = SigningKey::from_bytes(&[11; 64]);
            let public = public_key_in::<B>(&key).expect("public key");
            let other = public_key_in::<B>(&SigningKey::from_bytes(&[12; 64])).expect("public key");
            let sig = sign_in::<B>(&key, "bundle", b"hello").expect("sign");
            assert!(verify_in::<B>(&public, "manifest", b"hello", &sig).is_err());
            assert!(verify_in::<B>(&public, "bundle", b"hellp", &sig).is_err());
            assert!(verify_in::<B>(&other, "bundle", b"hello", &sig).is_err());
            assert!(verify_in::<B>(&public, "bundle", b"hello", &sig[..SIGNATURE_LEN - 1]).is_err());
            let mut long = sig.clone();
            long.push(0);
            assert!(verify_in::<B>(&public, "bundle", b"hello", &long).is_err());
        });
    }

    #[test]
    fn both_halves_must_verify() {
        for_backends!(B => {
            let key = SigningKey::from_bytes(&[11; 64]);
            let public = public_key_in::<B>(&key).expect("public key");
            let sig = sign_in::<B>(&key, "bundle", b"hello").expect("sign");
            let other = sign_in::<B>(&SigningKey::from_bytes(&[12; 64]), "bundle", b"hello").expect("sign");

            let mut mldsa_swapped = sig.clone();
            mldsa_swapped[..MLDSA87_SIGNATURE_LEN].copy_from_slice(&other[..MLDSA87_SIGNATURE_LEN]);
            assert!(verify_in::<B>(&public, "bundle", b"hello", &mldsa_swapped).is_err());
            let mut ed_swapped = sig.clone();
            ed_swapped[MLDSA87_SIGNATURE_LEN..].copy_from_slice(&other[MLDSA87_SIGNATURE_LEN..]);
            assert!(verify_in::<B>(&public, "bundle", b"hello", &ed_swapped).is_err());
        });
    }

    const IDENTITY: [u8; ED25519_LEN] = {
        let mut point = [0u8; ED25519_LEN];
        point[0] = 1;
        point
    };

    #[test]
    fn a_weak_ed25519_key_is_refused_when_a_public_key_is_parsed() {
        let public = public_key_in::<Active>(&SigningKey::from_bytes(&[11; 64])).expect("public");
        assert!(PublicKey::from_bytes(public.as_bytes()).is_ok());
        let mut non_canonical = [0xffu8; ED25519_LEN];
        non_canonical[0] = 0xee;
        non_canonical[ED25519_LEN - 1] = 0x7f;
        for weak in [IDENTITY, non_canonical, [0u8; ED25519_LEN]] {
            let mut bytes = *public.as_bytes();
            bytes[MLDSA87_PUBLIC_LEN..].copy_from_slice(&weak);
            assert!(PublicKey::from_bytes(&bytes).is_err(), "{weak:?}");
        }
    }

    #[cfg(feature = "aws-lc")]
    #[test]
    fn each_backend_verifies_the_others_signatures() {
        use crate::backend::{aws_lc::AwsLc, rustcrypto::RustCrypto};
        let key = SigningKey::from_bytes(&[33; 64]);
        let aws_public = public_key_in::<AwsLc>(&key).expect("public key");
        let rc_public = public_key_in::<RustCrypto>(&key).expect("public key");
        assert_eq!(aws_public, rc_public);
        let by_aws = sign_in::<AwsLc>(&key, "manifest", b"data").expect("sign");
        let by_rc = sign_in::<RustCrypto>(&key, "manifest", b"data").expect("sign");
        verify_in::<RustCrypto>(&rc_public, "manifest", b"data", &by_aws)
            .expect("rustcrypto verifies aws-lc");
        verify_in::<AwsLc>(&aws_public, "manifest", b"data", &by_rc)
            .expect("aws-lc verifies rustcrypto");
    }
}
