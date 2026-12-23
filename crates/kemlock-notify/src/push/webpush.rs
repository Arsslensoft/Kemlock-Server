//! Web Push message encryption (RFC 8291, with the `aes128gcm` coding of RFC 8188), so that a
//! UnifiedPush distributor, and whoever carries the message, can't read what a push says.
//!
//! A message is one record: the header (salt, record size, the sender's one-time public key),
//! then the JSON, the delimiter of a last record and zeros, sealed with AES-128-GCM. The zeros
//! bring every message to the same length: a sync and a sign-in request look the same.

use aws_lc_rs::error::Unspecified;
use aws_lc_rs::{aead, agreement, hkdf, rand};
use kemlock_app::push::{Nudge, PushKeys};

/// The record size the header declares. A message is far smaller.
const RECORD_SIZE: u32 = 4096;

/// What is sealed in every message: the JSON, the delimiter and the zeros after it.
const PADDED_LEN: usize = 64;

/// The body of a push that says `nudge` to the phone holding the private half of `keys`, with a
/// one-time key and salt of its own. Fails when `keys` holds no point of the curve.
pub(super) fn message(nudge: Nudge, keys: &PushKeys) -> Result<Vec<u8>, Unspecified> {
    let sender = agreement::PrivateKey::generate(&agreement::ECDH_P256)?;
    let salt: [u8; 16] = rand::generate(&rand::SystemRandom::new())?.expose();
    seal(&plaintext(nudge), PADDED_LEN, keys, &sender, &salt)
}

/// What the message says.
fn plaintext(nudge: Nudge) -> Vec<u8> {
    match nudge {
        Nudge::Sync => br#"{"type":"sync"}"#.to_vec(),
        Nudge::Approval { expires_at } => format!(
            r#"{{"type":"approval","exp":{}}}"#,
            expires_at.unix_timestamp()
        )
        .into_bytes(),
    }
}

/// The length HKDF is to give.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

/// HKDF-SHA-256, extract then expand, to `N` bytes.
fn derive<const N: usize>(
    salt: &[u8],
    secret: &[u8],
    info: &[&[u8]],
) -> Result<[u8; N], Unspecified> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, salt).extract(secret);
    let mut out = [0u8; N];
    prk.expand(info, Length(N))?.fill(&mut out)?;
    Ok(out)
}

/// The content key and the nonce of the one record, from the two ECDH halves' shared secret
/// (RFC 8291, section 3.4).
fn record_keys(
    shared: &[u8],
    auth: &[u8],
    phone: &[u8],
    sender: &[u8],
    salt: &[u8],
) -> Result<([u8; 16], [u8; 12]), Unspecified> {
    let ikm: [u8; 32] = derive(auth, shared, &[b"WebPush: info\0", phone, sender])?;
    let key = derive(salt, &ikm, &[b"Content-Encoding: aes128gcm\0"])?;
    let nonce = derive(salt, &ikm, &[b"Content-Encoding: nonce\0"])?;
    Ok((key, nonce))
}

/// Seals `text`, padded with its delimiter to `padded` bytes, from `sender` to the phone's `keys`.
fn seal(
    text: &[u8],
    padded: usize,
    keys: &PushKeys,
    sender: &agreement::PrivateKey,
    salt: &[u8; 16],
) -> Result<Vec<u8>, Unspecified> {
    let public = sender.compute_public_key()?;
    let public = public.as_ref();
    let phone = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, keys.p256dh.as_slice());
    let (key, nonce) = agreement::agree(sender, phone, Unspecified, |shared| {
        record_keys(shared, &keys.auth, &keys.p256dh, public, salt)
    })?;

    // 2 marks the last record; the zeros after it are padding.
    let mut record = text.to_vec();
    record.push(2);
    record.resize(record.len().max(padded), 0);
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key)?);
    key.seal_in_place_append_tag(
        aead::Nonce::assume_unique_for_key(nonce),
        aead::Aad::empty(),
        &mut record,
    )?;

    let id_length = u8::try_from(public.len()).map_err(|_| Unspecified)?;
    let mut body = Vec::with_capacity(salt.len() + 5 + public.len() + record.len());
    body.extend_from_slice(salt);
    body.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    body.push(id_length);
    body.extend_from_slice(public);
    body.extend_from_slice(&record);
    Ok(body)
}

/// A phone's end, for this crate's tests: its keys, and what a message says to it.
#[cfg(test)]
pub(super) mod phone {
    use super::*;

    pub(in crate::push) struct Phone {
        private: agreement::PrivateKey,
        pub(in crate::push) keys: PushKeys,
    }

    impl Phone {
        pub(in crate::push) fn new() -> Phone {
            let private =
                agreement::PrivateKey::generate(&agreement::ECDH_P256).expect("generates");
            let public = private.compute_public_key().expect("a public key");
            let keys = PushKeys {
                p256dh: public.as_ref().to_vec(),
                auth: vec![9; 16],
            };
            Phone { private, keys }
        }

        /// The text a message holds, without the delimiter and the padding.
        pub(in crate::push) fn open(&self, body: &[u8]) -> String {
            let (salt, rest) = body.split_at(16);
            assert_eq!(rest[..4], RECORD_SIZE.to_be_bytes(), "the record size");
            assert_eq!(rest[4], 65, "the key id is the sender's public key");
            let (sender, sealed) = rest[5..].split_at(65);
            let theirs = agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, sender);
            let (key, nonce) = agreement::agree(&self.private, theirs, Unspecified, |shared| {
                record_keys(shared, &self.keys.auth, &self.keys.p256dh, sender, salt)
            })
            .expect("agrees");
            let key = aead::LessSafeKey::new(
                aead::UnboundKey::new(&aead::AES_128_GCM, &key).expect("a key"),
            );
            let mut record = sealed.to_vec();
            let open = key
                .open_in_place(
                    aead::Nonce::assume_unique_for_key(nonce),
                    aead::Aad::empty(),
                    &mut record,
                )
                .expect("opens");
            let end = open.iter().rposition(|b| *b != 0).expect("a delimiter");
            assert_eq!(open[end], 2, "the delimiter of a last record");
            String::from_utf8(open[..end].to_vec()).expect("text")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::phone::Phone;
    use super::*;
    use kemlock_app::b64url;
    use time::OffsetDateTime;

    fn bytes(text: &str) -> Vec<u8> {
        b64url::decode(text).expect("base64url")
    }

    /// RFC 8291, appendix A.
    #[test]
    fn the_rfc_example_comes_out_byte_for_byte() {
        let sender = agreement::PrivateKey::from_private_key(
            &agreement::ECDH_P256,
            &bytes("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"),
        )
        .expect("the sender's key");
        let keys = PushKeys {
            p256dh: bytes(
                "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            ),
            auth: bytes("BTBZMqHH6r4Tts7J_aSIgg"),
        };
        let salt: [u8; 16] = bytes("DGv6ra1nlYgDCS1FRnbzlw")
            .try_into()
            .expect("16 bytes");
        // The example has no padding: the text and the delimiter alone.
        let body = seal(
            b"When I grow up, I want to be a watermelon",
            0,
            &keys,
            &sender,
            &salt,
        )
        .expect("seals");
        assert_eq!(
            b64url::encode(&body),
            concat!(
                "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6",
                "e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZ",
                "wbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
            )
        );
    }

    #[test]
    fn a_sync_and_a_sign_in_request_are_the_same_length_and_open_to_what_they_say() {
        let phone = Phone::new();
        let expires_at = OffsetDateTime::from_unix_timestamp(1_800_000_000).expect("a time");
        let sync = message(Nudge::Sync, &phone.keys).expect("seals");
        let approval = message(Nudge::Approval { expires_at }, &phone.keys).expect("seals");
        assert_eq!(sync.len(), approval.len());
        // Header (16 + 4 + 1 + 65), record and tag.
        assert_eq!(sync.len(), 86 + PADDED_LEN + 16);
        assert_eq!(phone.open(&sync), r#"{"type":"sync"}"#);
        assert_eq!(
            phone.open(&approval),
            r#"{"type":"approval","exp":1800000000}"#
        );
        // A salt and a key of its own each time.
        let again = message(Nudge::Sync, &phone.keys).expect("seals");
        assert_ne!(again[..16], sync[..16]);
        assert_ne!(again[21..86], sync[21..86]);
    }

    #[test]
    fn a_point_that_is_not_on_the_curve_is_refused() {
        let mut point = vec![7; 65];
        point[0] = 4;
        let keys = PushKeys {
            p256dh: point,
            auth: vec![9; 16],
        };
        assert!(message(Nudge::Sync, &keys).is_err());
    }
}
