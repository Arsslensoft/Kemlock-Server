//! Unified signing key and public key abstraction across `sig1` (`ML-DSA-65 + Ed25519`) and
//! `sig2` (`ML-DSA-87 + Ed25519`).

use core::fmt;

use crate::{
    Error,
    backend::{Active, Backend},
    sig1, sig2,
};

pub use crate::sig1::context;

/// The length of a hybrid signing private key across both `sig1` and `sig2` (64 bytes).
pub const PRIVATE_KEY_LEN: usize = 64;

/// Which hybrid signature suite a key or bundle uses.
///
/// Ordered so `SigSuite::Sig1 < SigSuite::Sig2` for anti-downgrade comparisons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigSuite {
    /// `ML-DSA-65 + Ed25519` (NIST Category 3).
    Sig1,
    /// `ML-DSA-87 + Ed25519` (NIST Category 5).
    Sig2,
}

impl SigSuite {
    pub const fn as_str(self) -> &'static str {
        match self {
            SigSuite::Sig1 => "sig1",
            SigSuite::Sig2 => "sig2",
        }
    }

    pub fn from_name(name: &str) -> Option<SigSuite> {
        match name {
            "sig1" => Some(SigSuite::Sig1),
            "sig2" => Some(SigSuite::Sig2),
            _ => None,
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            SigSuite::Sig1 => sig1::PUBLIC_KEY_LEN,
            SigSuite::Sig2 => sig2::PUBLIC_KEY_LEN,
        }
    }

    pub const fn private_key_len(self) -> usize {
        PRIVATE_KEY_LEN
    }

    pub const fn signature_len(self) -> usize {
        match self {
            SigSuite::Sig1 => sig1::SIGNATURE_LEN,
            SigSuite::Sig2 => sig2::SIGNATURE_LEN,
        }
    }
}

/// Whether `len` is a valid signature length for either `sig1` (3,373 B) or `sig2` (4,691 B).
pub const fn is_signature_len(len: usize) -> bool {
    matches!(len, sig1::SIGNATURE_LEN | sig2::SIGNATURE_LEN)
}

/// Whether `len` is a valid public key length for either `sig1` (1,984 B) or `sig2` (2,624 B).
pub const fn is_public_key_len(len: usize) -> bool {
    matches!(len, sig1::PUBLIC_KEY_LEN | sig2::PUBLIC_KEY_LEN)
}

/// A hybrid public key (`Sig1` or `Sig2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SigPublicKey {
    Sig1(sig1::PublicKey),
    Sig2(sig2::PublicKey),
}

impl SigPublicKey {
    pub fn from_bytes(suite: SigSuite, bytes: &[u8]) -> Result<SigPublicKey, Error> {
        match suite {
            SigSuite::Sig1 => Ok(SigPublicKey::Sig1(sig1::PublicKey::from_bytes(bytes)?)),
            SigSuite::Sig2 => Ok(SigPublicKey::Sig2(sig2::PublicKey::from_bytes(bytes)?)),
        }
    }

    /// Parses either a 1,984-byte `sig1` public key or a 2,624-byte `sig2` public key by length.
    pub fn from_any_bytes(bytes: &[u8]) -> Result<SigPublicKey, Error> {
        match bytes.len() {
            sig1::PUBLIC_KEY_LEN => Ok(SigPublicKey::Sig1(sig1::PublicKey::from_bytes(bytes)?)),
            sig2::PUBLIC_KEY_LEN => Ok(SigPublicKey::Sig2(sig2::PublicKey::from_bytes(bytes)?)),
            _ => Err(Error::invalid()),
        }
    }

    pub const fn suite(&self) -> SigSuite {
        match self {
            SigPublicKey::Sig1(_) => SigSuite::Sig1,
            SigPublicKey::Sig2(_) => SigSuite::Sig2,
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        match self {
            SigPublicKey::Sig1(k) => k.as_bytes(),
            SigPublicKey::Sig2(k) => k.as_bytes(),
        }
    }

    pub const fn as_sig1(&self) -> Option<&sig1::PublicKey> {
        match self {
            SigPublicKey::Sig1(k) => Some(k),
            SigPublicKey::Sig2(_) => None,
        }
    }

    pub const fn as_sig2(&self) -> Option<&sig2::PublicKey> {
        match self {
            SigPublicKey::Sig1(_) => None,
            SigPublicKey::Sig2(k) => Some(k),
        }
    }

    /// Enforces exact signature length for this key's suite (`3,373` for `Sig1`, `4,691` for
    /// `Sig2`) and verifies both the ML-DSA and Ed25519 halves. Cross-suite verification fails.
    pub fn verify(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify_in::<Active>(context, message, signature)
    }

    pub(crate) fn verify_in<B: Backend>(
        &self,
        context: &str,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        match self {
            SigPublicKey::Sig1(k) => sig1::verify_in::<B>(k, context, message, signature),
            SigPublicKey::Sig2(k) => sig2::verify_in::<B>(k, context, message, signature),
        }
    }
}

impl From<sig1::PublicKey> for SigPublicKey {
    fn from(k: sig1::PublicKey) -> Self {
        SigPublicKey::Sig1(k)
    }
}

impl From<sig2::PublicKey> for SigPublicKey {
    fn from(k: sig2::PublicKey) -> Self {
        SigPublicKey::Sig2(k)
    }
}

/// A hybrid signing key (`Sig1` or `Sig2`). Each variant wipes its key bytes on drop.
#[derive(Clone)]
pub enum SigSigningKey {
    Sig1(sig1::SigningKey),
    Sig2(sig2::SigningKey),
}

impl SigSigningKey {
    pub fn generate(suite: SigSuite) -> SigSigningKey {
        match suite {
            SigSuite::Sig1 => SigSigningKey::Sig1(sig1::SigningKey::generate()),
            SigSuite::Sig2 => SigSigningKey::Sig2(sig2::SigningKey::generate()),
        }
    }

    pub fn from_bytes(suite: SigSuite, bytes: &[u8; PRIVATE_KEY_LEN]) -> SigSigningKey {
        match suite {
            SigSuite::Sig1 => SigSigningKey::Sig1(sig1::SigningKey::from_bytes(bytes)),
            SigSuite::Sig2 => SigSigningKey::Sig2(sig2::SigningKey::from_bytes(bytes)),
        }
    }

    pub const fn suite(&self) -> SigSuite {
        match self {
            SigSigningKey::Sig1(_) => SigSuite::Sig1,
            SigSigningKey::Sig2(_) => SigSuite::Sig2,
        }
    }

    pub fn as_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        match self {
            SigSigningKey::Sig1(k) => k.as_bytes(),
            SigSigningKey::Sig2(k) => k.as_bytes(),
        }
    }

    pub const fn as_sig1(&self) -> Option<&sig1::SigningKey> {
        match self {
            SigSigningKey::Sig1(k) => Some(k),
            SigSigningKey::Sig2(_) => None,
        }
    }

    pub const fn as_sig2(&self) -> Option<&sig2::SigningKey> {
        match self {
            SigSigningKey::Sig1(_) => None,
            SigSigningKey::Sig2(k) => Some(k),
        }
    }

    pub fn public_key(&self) -> Result<SigPublicKey, Error> {
        self.public_key_in::<Active>()
    }

    pub(crate) fn public_key_in<B: Backend>(&self) -> Result<SigPublicKey, Error> {
        match self {
            SigSigningKey::Sig1(k) => Ok(SigPublicKey::Sig1(sig1::public_key_in::<B>(k)?)),
            SigSigningKey::Sig2(k) => Ok(SigPublicKey::Sig2(sig2::public_key_in::<B>(k)?)),
        }
    }

    pub fn sign(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign_in::<Active>(context, message)
    }

    pub(crate) fn sign_in<B: Backend>(
        &self,
        context: &str,
        message: &[u8],
    ) -> Result<Vec<u8>, Error> {
        match self {
            SigSigningKey::Sig1(k) => sig1::sign_in::<B>(k, context, message),
            SigSigningKey::Sig2(k) => sig2::sign_in::<B>(k, context, message),
        }
    }
}

impl fmt::Debug for SigSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigSigningKey")
            .field("suite", &self.suite())
            .finish_non_exhaustive()
    }
}

impl From<sig1::SigningKey> for SigSigningKey {
    fn from(k: sig1::SigningKey) -> Self {
        SigSigningKey::Sig1(k)
    }
}

impl From<sig2::SigningKey> for SigSigningKey {
    fn from(k: sig2::SigningKey) -> Self {
        SigSigningKey::Sig2(k)
    }
}

/// Trait allowing consumers (`Bundle`, `Manifest`, `confirm`, `key_box`, `item_write`,
/// `private_keys`, `space_chain`) to accept `&SigPublicKey`, `&sig1::PublicKey`, or
/// `&sig2::PublicKey` directly.
pub trait VerifierKey {
    fn suite(&self) -> SigSuite;
    fn as_key_bytes(&self) -> &[u8];
    fn verify_sig(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error>;
}

impl VerifierKey for SigPublicKey {
    fn suite(&self) -> SigSuite {
        SigPublicKey::suite(self)
    }
    fn as_key_bytes(&self) -> &[u8] {
        SigPublicKey::as_bytes(self)
    }
    fn verify_sig(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        SigPublicKey::verify(self, context, message, signature)
    }
}

impl VerifierKey for sig1::PublicKey {
    fn suite(&self) -> SigSuite {
        SigSuite::Sig1
    }
    fn as_key_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
    fn verify_sig(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify(context, message, signature)
    }
}

impl VerifierKey for sig2::PublicKey {
    fn suite(&self) -> SigSuite {
        SigSuite::Sig2
    }
    fn as_key_bytes(&self) -> &[u8] {
        self.as_bytes()
    }
    fn verify_sig(&self, context: &str, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        self.verify(context, message, signature)
    }
}

/// Trait allowing consumers to accept `&SigSigningKey`, `&sig1::SigningKey`, or
/// `&sig2::SigningKey` directly.
pub trait SignerKey {
    fn suite(&self) -> SigSuite;
    fn as_key_bytes(&self) -> &[u8; PRIVATE_KEY_LEN];
    fn sign_sig(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error>;
}

impl SignerKey for SigSigningKey {
    fn suite(&self) -> SigSuite {
        SigSigningKey::suite(self)
    }
    fn as_key_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        SigSigningKey::as_bytes(self)
    }
    fn sign_sig(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
        SigSigningKey::sign(self, context, message)
    }
}

impl SignerKey for sig1::SigningKey {
    fn suite(&self) -> SigSuite {
        SigSuite::Sig1
    }
    fn as_key_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        self.as_bytes()
    }
    fn sign_sig(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(context, message)
    }
}

impl SignerKey for sig2::SigningKey {
    fn suite(&self) -> SigSuite {
        SigSuite::Sig2
    }
    fn as_key_bytes(&self) -> &[u8; PRIVATE_KEY_LEN] {
        self.as_bytes()
    }
    fn sign_sig(&self, context: &str, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(context, message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_suite_verification_is_rejected_even_with_identical_seed() {
        let seed = [0x42; 64];
        let k1 = SigSigningKey::from_bytes(SigSuite::Sig1, &seed);
        let k2 = SigSigningKey::from_bytes(SigSuite::Sig2, &seed);
        let pk1 = k1.public_key().expect("pk1");
        let pk2 = k2.public_key().expect("pk2");

        let s1 = k1.sign("bundle", b"data").expect("sign1");
        let s2 = k2.sign("bundle", b"data").expect("sign2");

        pk1.verify("bundle", b"data", &s1).expect("v1 ok");
        pk2.verify("bundle", b"data", &s2).expect("v2 ok");

        assert!(pk1.verify("bundle", b"data", &s2).is_err());
        assert!(pk2.verify("bundle", b"data", &s1).is_err());
        assert!(SigSuite::Sig1 < SigSuite::Sig2);
    }
}
