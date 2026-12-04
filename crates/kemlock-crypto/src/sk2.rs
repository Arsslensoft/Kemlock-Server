//! `sk2`: the 256-bit client-side Secret Key for post-quantum Two-Secret Key Derivation (`v3`
//! 2SKD, Grover-resistant to 128-bit quantum security).
//!
//! ```text
//! payload = secret_key (32) ‖ SHA-256("kemlock/v3/sk-check" ‖ secret_key)[0..2]
//! text    = "KL2-" ‖ 11 × (5 Crockford Base32 chars joined by "-")
//! ```
//!
//! `b32` is unpadded Crockford Base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) over the 272-bit
//! payload followed by 3 zero padding bits (55 characters = 275 bits). Parsing strips ASCII
//! whitespace and `-`, upper-cases ASCII letters, checks the `KL2` prefix, maps `I`/`L` -> `1` and
//! `O` -> `0` in the 55-character body, requires the 3 trailing padding bits to be zero, and
//! verifies the 16-bit check tag in constant time.

use core::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    backend::{Active, Backend},
    rand,
};

/// The raw `sk2` Secret Key length in bytes (256 bits).
pub const SECRET_KEY_LEN: usize = 32;

/// Prefix of a formatted `sk2` Secret Key.
pub const PREFIX: &str = "KL2";

const CHECK_DOMAIN: &[u8] = b"kemlock/v3/sk-check";
const PAYLOAD_LEN: usize = SECRET_KEY_LEN + 2;
const BODY_CHARS: usize = 55;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why a typed or scanned `sk2` Secret Key could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sk2Problem {
    /// Wrong prefix, length, alphabet character, or non-zero trailing padding bits.
    Format,
    /// Well-formed `KL2-...` text whose 16-bit check tag does not match (a typo).
    Checksum,
}

impl Sk2Problem {
    /// Short stable error code (`"format"` or `"checksum"`).
    pub fn code(self) -> &'static str {
        match self {
            Sk2Problem::Format => "format",
            Sk2Problem::Checksum => "checksum",
        }
    }
}

impl fmt::Display for Sk2Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Sk2Problem::Format => "not a valid Secret Key",
            Sk2Problem::Checksum => "the Secret Key has a typo: its check does not match",
        })
    }
}

impl std::error::Error for Sk2Problem {}

/// A 256-bit client-side Secret Key (`sk2`), wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClientSecretKeyV2([u8; SECRET_KEY_LEN]);

impl fmt::Debug for ClientSecretKeyV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientSecretKeyV2")
            .field(&"<redacted>")
            .finish()
    }
}

impl PartialEq for ClientSecretKeyV2 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.0.ct_eq(&other.0))
    }
}

impl Eq for ClientSecretKeyV2 {}

impl ClientSecretKeyV2 {
    /// Draws a fresh 256-bit Secret Key from the random source.
    pub fn generate() -> ClientSecretKeyV2 {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        rand::fill(&mut bytes);
        ClientSecretKeyV2(bytes)
    }

    /// Wraps 32 raw key bytes.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> ClientSecretKeyV2 {
        ClientSecretKeyV2(*bytes)
    }

    /// Borrows the 32 raw key bytes.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Formats the key as `KL2-XXXXX-...-XXXXX` (11 groups of 5 chars = 69 ASCII characters).
    pub fn format(&self) -> String {
        self.format_in::<Active>()
    }

    pub(crate) fn format_in<B: Backend>(&self) -> String {
        let check = check_tag::<B>(&self.0);
        let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
        payload[..SECRET_KEY_LEN].copy_from_slice(&self.0);
        payload[SECRET_KEY_LEN..].copy_from_slice(&check);

        let chars = encode_crockford_272(&payload);
        let mut out = String::with_capacity(69);
        out.push_str(PREFIX);
        for chunk in chars.as_bytes().as_chunks::<5>().0 {
            out.push('-');
            for &b in chunk {
                out.push(char::from(b));
            }
        }
        out
    }

    /// Parses and validates a human-entered `KL2-...` Secret Key.
    pub fn parse(text: &str) -> Result<ClientSecretKeyV2, Sk2Problem> {
        Self::parse_in::<Active>(text)
    }

    pub(crate) fn parse_in<B: Backend>(text: &str) -> Result<ClientSecretKeyV2, Sk2Problem> {
        let mut cleaned = Zeroizing::new(Vec::with_capacity(64));
        for b in text.bytes() {
            if !b.is_ascii() {
                return Err(Sk2Problem::Format);
            }
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            cleaned.push(b.to_ascii_uppercase());
        }
        if cleaned.len() != PREFIX.len() + BODY_CHARS {
            return Err(Sk2Problem::Format);
        }
        if &cleaned[..PREFIX.len()] != PREFIX.as_bytes() {
            return Err(Sk2Problem::Format);
        }

        let mut values = Zeroizing::new([0u8; BODY_CHARS]);
        for (i, &ch) in cleaned[PREFIX.len()..].iter().enumerate() {
            let mapped = match ch {
                b'I' | b'L' => b'1',
                b'O' => b'0',
                other => other,
            };
            values[i] = decode_crockford_char(mapped).ok_or(Sk2Problem::Format)?;
        }

        // The 55th 5-bit group holds 2 payload bits and 3 trailing padding bits, which must be 0.
        if values[BODY_CHARS - 1] & 0b111 != 0 {
            return Err(Sk2Problem::Format);
        }

        let payload = decode_crockford_272(&values);
        let mut raw = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        raw.copy_from_slice(&payload[..SECRET_KEY_LEN]);
        let expected = check_tag::<B>(&raw);
        if !bool::from(payload[SECRET_KEY_LEN..].ct_eq(&expected)) {
            return Err(Sk2Problem::Checksum);
        }

        Ok(ClientSecretKeyV2(*raw))
    }
}

fn check_tag<B: Backend>(secret_key: &[u8; SECRET_KEY_LEN]) -> [u8; 2] {
    let mut msg = Zeroizing::new([0u8; CHECK_DOMAIN.len() + SECRET_KEY_LEN]);
    msg[..CHECK_DOMAIN.len()].copy_from_slice(CHECK_DOMAIN);
    msg[CHECK_DOMAIN.len()..].copy_from_slice(secret_key);
    let digest = B::sha256(&*msg);
    [digest[0], digest[1]]
}

fn encode_crockford_272(payload: &[u8; PAYLOAD_LEN]) -> Zeroizing<String> {
    let mut out = String::with_capacity(BODY_CHARS);
    for group in 0..BODY_CHARS {
        let mut idx = 0u8;
        for bit_offset in 0..5 {
            let bit_index = group * 5 + bit_offset;
            let bit = if bit_index < PAYLOAD_LEN * 8 {
                let byte = payload[bit_index / 8];
                (byte >> (7 - (bit_index % 8))) & 1
            } else {
                0
            };
            idx = (idx << 1) | bit;
        }
        out.push(char::from(CROCKFORD[usize::from(idx)]));
    }
    Zeroizing::new(out)
}

fn decode_crockford_272(values: &[u8; BODY_CHARS]) -> Zeroizing<[u8; PAYLOAD_LEN]> {
    let mut out = Zeroizing::new([0u8; PAYLOAD_LEN]);
    for bit_index in 0..(PAYLOAD_LEN * 8) {
        let group = bit_index / 5;
        let bit_offset = bit_index % 5;
        let bit = (values[group] >> (4 - bit_offset)) & 1;
        out[bit_index / 8] |= bit << (7 - (bit_index % 8));
    }
    out
}

fn decode_crockford_char(ch: u8) -> Option<u8> {
    CROCKFORD
        .iter()
        .position(|&c| c == ch)
        .and_then(|pos| u8::try_from(pos).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_canonicalizes_across_backends() {
        for_backends!(B => {
            let mut raw = [0u8; SECRET_KEY_LEN];
            for (i, b) in raw.iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(3);
            }
            let key = ClientSecretKeyV2::from_bytes(&raw);
            let text = key.format_in::<B>();
            assert_eq!(text.len(), 69);
            assert!(text.starts_with("KL2-"));
            let parsed = ClientSecretKeyV2::parse_in::<B>(&text).expect("parse");
            assert_eq!(parsed, key, "{}", B::NAME);

            let body_ambiguous = text[4..]
                .replace('-', " ")
                .to_lowercase()
                .replace('1', "l")
                .replace('0', "o");
            let messy = format!("  kl2  {body_ambiguous}\n");
            let parsed_messy = ClientSecretKeyV2::parse_in::<B>(&messy).expect("canonical parse");
            assert_eq!(parsed_messy, key);
        });
    }

    #[test]
    fn rejects_checksum_typos_and_malformed_inputs() {
        for_backends!(B => {
            let key = ClientSecretKeyV2::from_bytes(&[0x5a; SECRET_KEY_LEN]);
            let text = key.format_in::<B>();

            // Flip one character in the key body -> Checksum error
            let mut chars: Vec<char> = text.chars().collect();
            chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
            let mutated: String = chars.into_iter().collect();
            assert_eq!(ClientSecretKeyV2::parse_in::<B>(&mutated), Err(Sk2Problem::Checksum));

            // Wrong prefix -> Format error
            let bad_prefix = text.replacen("KL2-", "KL1-", 1);
            assert_eq!(ClientSecretKeyV2::parse_in::<B>(&bad_prefix), Err(Sk2Problem::Format));

            // Invalid Crockford character 'U' -> Format error
            let mut u_chars: Vec<char> = text.chars().collect();
            u_chars[6] = 'U';
            let with_u: String = u_chars.into_iter().collect();
            assert_eq!(ClientSecretKeyV2::parse_in::<B>(&with_u), Err(Sk2Problem::Format));

            // Non-zero trailing padding bits -> Format error
            for pad_bit in [1u8, 2, 4] {
                let mut last_chars: Vec<char> = text.chars().collect();
                let last_idx = last_chars.len() - 1;
                let last_val = decode_crockford_char(last_chars[last_idx] as u8)
                    .expect("formatted key ends with valid Crockford character");
                last_chars[last_idx] = char::from(CROCKFORD[usize::from(last_val | pad_bit)]);
                let bad_pad: String = last_chars.into_iter().collect();
                assert_eq!(ClientSecretKeyV2::parse_in::<B>(&bad_pad), Err(Sk2Problem::Format));
            }

            assert_eq!(ClientSecretKeyV2::parse_in::<B>("KL2-SHORT"), Err(Sk2Problem::Format));
            assert_eq!(ClientSecretKeyV2::parse_in::<B>("KL2-é"), Err(Sk2Problem::Format));
        });
    }
}
