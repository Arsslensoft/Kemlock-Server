//! The public-key bundle (`v1` and `v2`) and its fingerprint.
//!
//! ```text
//! bundle_v1   = "kemlock/v1/bundle" ‖ account id (16) ‖ u32be(key version)
//!               ‖ kx1 public key (1600) ‖ sig1 public key (1984)             (3,621 bytes)
//! bundle_v2   = "kemlock/v2/bundle" ‖ account id (16) ‖ u32be(key version)
//!               ‖ kx1 public key (1600) ‖ sig2 public key (2624)             (4,261 bytes)
//! fingerprint = SHA-512("kemlock/v1/fingerprint" ‖ bundle)
//! ```
//!
//! A `v1` bundle is self-signed with `sig1` under context `"bundle"`; a `v2` bundle is self-signed
//! with `sig2` under context `"bundle"`. People compare the fingerprint as 12 groups of 5 digits:
//! group `i` (0 to 11) is `u40be(fingerprint[5i .. 5i+5]) mod 100000`, written with leading zeros.

use crate::{
    Error,
    backend::{Active, Backend},
    kx1,
    sig::{SigPublicKey, SigSuite, SignerKey, context::BUNDLE},
    sig1, sig2,
    wire::Reader,
};

/// Label of a `v1` (`sig1`) public-key bundle.
pub const BUNDLE_V1_LABEL: &[u8] = b"kemlock/v1/bundle";
/// Label of a `v2` (`sig2`) public-key bundle.
pub const BUNDLE_V2_LABEL: &[u8] = b"kemlock/v2/bundle";
const FINGERPRINT_LABEL: &[u8] = b"kemlock/v1/fingerprint";

/// The length of a `v1` (`sig1`) encoded bundle (3,621 bytes).
pub const BUNDLE_V1_LEN: usize = 17 + 16 + 4 + kx1::PUBLIC_KEY_LEN + sig1::PUBLIC_KEY_LEN;
/// The length of a `v2` (`sig2`) encoded bundle (4,261 bytes).
pub const BUNDLE_V2_LEN: usize = 17 + 16 + 4 + kx1::PUBLIC_KEY_LEN + sig2::PUBLIC_KEY_LEN;
/// Alias for `v1` bundle length.
pub const BUNDLE_LEN: usize = BUNDLE_V1_LEN;
/// The length of a fingerprint.
pub const FINGERPRINT_LEN: usize = 64;
/// How many groups of digits a fingerprint is shown as.
pub const FINGERPRINT_GROUPS: usize = 12;

/// Whether `len` is a valid encoded bundle length (`3,621` for `v1` or `4,261` for `v2`).
pub const fn is_bundle_len(len: usize) -> bool {
    matches!(len, BUNDLE_V1_LEN | BUNDLE_V2_LEN)
}

/// An account's public keys at one key version (`v1` `sig1` or `v2` `sig2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bundle {
    pub account_id: [u8; 16],
    pub key_version: u32,
    pub kx1_public: kx1::PublicKey,
    pub sig_public: SigPublicKey,
}

impl Bundle {
    pub fn new(
        account_id: [u8; 16],
        key_version: u32,
        kx1_public: kx1::PublicKey,
        sig_public: impl Into<SigPublicKey>,
    ) -> Bundle {
        Bundle {
            account_id,
            key_version,
            kx1_public,
            sig_public: sig_public.into(),
        }
    }

    /// Which signature suite (`Sig1` or `Sig2`) this bundle carries.
    pub const fn suite(&self) -> SigSuite {
        self.sig_public.suite()
    }

    /// The bytes that are signed and fingerprinted (`3,621` bytes for `v1`, `4,261` bytes for `v2`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let (label, cap) = match self.suite() {
            SigSuite::Sig1 => (BUNDLE_V1_LABEL, BUNDLE_V1_LEN),
            SigSuite::Sig2 => (BUNDLE_V2_LABEL, BUNDLE_V2_LEN),
        };
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(label);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(self.kx1_public.as_bytes());
        out.extend_from_slice(self.sig_public.as_bytes());
        out
    }

    /// Parses a `v1` or `v2` bundle, refusing another label, a wrong length and trailing bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Bundle, Error> {
        let mut reader = Reader::new(bytes);
        let suite = match bytes.len() {
            BUNDLE_V1_LEN => {
                if reader.take(BUNDLE_V1_LABEL.len())? != BUNDLE_V1_LABEL {
                    return Err(Error::invalid());
                }
                SigSuite::Sig1
            }
            BUNDLE_V2_LEN => {
                if reader.take(BUNDLE_V2_LABEL.len())? != BUNDLE_V2_LABEL {
                    return Err(Error::invalid());
                }
                SigSuite::Sig2
            }
            _ => return Err(Error::invalid()),
        };
        let account_id = reader.array::<16>()?;
        let key_version = reader.u32()?;
        let kx1_public = kx1::PublicKey::from_bytes(reader.take(kx1::PUBLIC_KEY_LEN)?)?;
        let sig_public = match suite {
            SigSuite::Sig1 => SigPublicKey::Sig1(sig1::PublicKey::from_bytes(
                reader.take(sig1::PUBLIC_KEY_LEN)?,
            )?),
            SigSuite::Sig2 => SigPublicKey::Sig2(sig2::PublicKey::from_bytes(
                reader.take(sig2::PUBLIC_KEY_LEN)?,
            )?),
        };
        reader.finish()?;
        Ok(Bundle {
            account_id,
            key_version,
            kx1_public,
            sig_public,
        })
    }

    /// `SHA-512("kemlock/v1/fingerprint" ‖ bundle)`.
    pub fn fingerprint(&self) -> [u8; FINGERPRINT_LEN] {
        fingerprint_in::<Active>(&self.to_bytes())
    }

    /// The fingerprint as the 12 groups of 5 digits people compare, joined by spaces.
    pub fn fingerprint_text(&self) -> String {
        fingerprint_groups(&self.fingerprint()).join(" ")
    }

    /// Signs the bundle with the account's own signing key under context `"bundle"`.
    /// Fails if `key`'s suite does not match this bundle's suite.
    pub fn sign(&self, key: &impl SignerKey) -> Result<Vec<u8>, Error> {
        if key.suite() != self.suite() {
            return Err(Error::invalid());
        }
        key.sign_sig(BUNDLE, &self.to_bytes())
    }

    /// Checks a signature of this bundle against the signing public key the bundle itself carries.
    pub fn verify_self_signature(&self, signature: &[u8]) -> Result<(), Error> {
        self.sig_public.verify(BUNDLE, &self.to_bytes(), signature)
    }
}

pub(crate) fn fingerprint_in<B: Backend>(bundle: &[u8]) -> [u8; FINGERPRINT_LEN] {
    let mut input = Vec::with_capacity(FINGERPRINT_LABEL.len() + bundle.len());
    input.extend_from_slice(FINGERPRINT_LABEL);
    input.extend_from_slice(bundle);
    B::sha512(&input)
}

/// Splits a fingerprint into its 12 groups of 5 digits: group `i` is
/// `u40be(fingerprint[5i .. 5i+5]) mod 100000`, with leading zeros.
pub fn fingerprint_groups(fingerprint: &[u8; FINGERPRINT_LEN]) -> [String; FINGERPRINT_GROUPS] {
    core::array::from_fn(|i| {
        let mut value = 0u64;
        for byte in &fingerprint[5 * i..5 * i + 5] {
            value = (value << 8) | u64::from(*byte);
        }
        format!("{:05}", value % 100_000)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_v1() -> Bundle {
        Bundle {
            account_id: [0xA1; 16],
            key_version: 3,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
            sig_public: sig1::PublicKey::from_bytes(&[2; 1984])
                .expect("length")
                .into(),
        }
    }

    fn bundle_v2() -> Bundle {
        Bundle {
            account_id: [0xA1; 16],
            key_version: 3,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("length"),
            sig_public: sig2::PublicKey::from_bytes(&[2; 2624])
                .expect("length")
                .into(),
        }
    }

    #[test]
    fn layouts_match_the_docs() {
        let b1 = bundle_v1().to_bytes();
        assert_eq!(b1.len(), BUNDLE_V1_LEN);
        assert_eq!(BUNDLE_V1_LEN, 3621);
        assert_eq!(&b1[..17], b"kemlock/v1/bundle");
        assert_eq!(&b1[17..33], &[0xA1; 16]);
        assert_eq!(&b1[33..37], &[0, 0, 0, 3]);
        assert_eq!(&b1[37..1637], &[1u8; 1600][..]);
        assert_eq!(&b1[1637..], &[2u8; 1984][..]);

        let b2 = bundle_v2().to_bytes();
        assert_eq!(b2.len(), BUNDLE_V2_LEN);
        assert_eq!(BUNDLE_V2_LEN, 4261);
        assert_eq!(&b2[..17], b"kemlock/v2/bundle");
        assert_eq!(&b2[17..33], &[0xA1; 16]);
        assert_eq!(&b2[33..37], &[0, 0, 0, 3]);
        assert_eq!(&b2[37..1637], &[1u8; 1600][..]);
        assert_eq!(&b2[1637..], &[2u8; 2624][..]);
    }

    #[test]
    fn round_trips_both_versions_and_separates_fingerprints() {
        let b1 = bundle_v1();
        let b2 = bundle_v2();
        assert_eq!(Bundle::from_bytes(&b1.to_bytes()), Ok(b1.clone()));
        assert_eq!(Bundle::from_bytes(&b2.to_bytes()), Ok(b2.clone()));
        assert_ne!(b1.fingerprint(), b2.fingerprint());
    }

    #[test]
    fn parsing_refuses_cross_version_label_mismatch_and_wrong_lengths() {
        let b1 = bundle_v1().to_bytes();
        let b2 = bundle_v2().to_bytes();
        assert!(Bundle::from_bytes(&b1[..b1.len() - 1]).is_err());
        assert!(Bundle::from_bytes(&b2[..b2.len() - 1]).is_err());

        // v2 label on 3,621-byte payload, and v1 label on 4,261-byte payload must fail
        let mut v2_label_short = b1.clone();
        v2_label_short[..17].copy_from_slice(BUNDLE_V2_LABEL);
        assert!(Bundle::from_bytes(&v2_label_short).is_err());

        let mut v1_label_long = b2.clone();
        v1_label_long[..17].copy_from_slice(BUNDLE_V1_LABEL);
        assert!(Bundle::from_bytes(&v1_label_long).is_err());
        assert!(Bundle::from_bytes(&[]).is_err());
    }

    #[test]
    fn fingerprint_is_sha512_of_label_and_bundle() {
        for_backends!(B => {
            for b in [bundle_v1(), bundle_v2()] {
                let mut input = b"kemlock/v1/fingerprint".to_vec();
                input.extend_from_slice(&b.to_bytes());
                assert_eq!(fingerprint_in::<B>(&b.to_bytes()), B::sha512(&input), "{}", B::NAME);
            }
        });
    }

    #[test]
    fn groups_are_five_digits_from_five_bytes_each() {
        let mut fp = [0u8; 64];
        fp[4] = 1;
        fp[5..10].fill(0xFF);
        fp[59] = 0x2A;
        let groups = fingerprint_groups(&fp);
        assert_eq!(groups.len(), 12);
        assert_eq!(groups[0], "00001");
        assert_eq!(groups[1], "27775");
        assert_eq!(groups[2], "00000");
        assert_eq!(groups[11], "00042");
    }

    #[test]
    fn the_public_signing_api_round_trips_on_the_default_backend() {
        let k1 = sig1::SigningKey::from_bytes(&[8; 64]);
        let k2 = sig2::SigningKey::from_bytes(&[8; 64]);

        let mut b1 = bundle_v1();
        b1.sig_public = k1.public_key().expect("pk1").into();
        assert!(b1.sign(&k2).is_err(), "v1 bundle rejects sig2 signing key");
        let sig1_bytes = b1.sign(&k1).expect("sign v1");
        b1.verify_self_signature(&sig1_bytes).expect("verify v1");

        let mut b2 = bundle_v2();
        b2.sig_public = k2.public_key().expect("pk2").into();
        assert!(b2.sign(&k1).is_err(), "v2 bundle rejects sig1 signing key");
        let sig2_bytes = b2.sign(&k2).expect("sign v2");
        assert_eq!(sig2_bytes.len(), sig2::SIGNATURE_LEN);
        b2.verify_self_signature(&sig2_bytes).expect("verify v2");
        assert!(b2.verify_self_signature(&sig1_bytes).is_err());
        assert!(b1.verify_self_signature(&sig2_bytes).is_err());
    }
}
