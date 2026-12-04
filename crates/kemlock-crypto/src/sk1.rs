//! `sk1`: the 128-bit client-side Secret Key for Two-Secret Key Derivation (2SKD).
//!
//! ```text
//! payload = secret_key (16) ‖ SHA-256("kemlock/v2/sk-check" ‖ secret_key)[0..2]
//! text    = "KL1-" ‖ b32[0..6] ‖ "-" ‖ b32[6..12] ‖ "-" ‖ b32[12..18] ‖ "-" ‖ b32[18..24] ‖ "-" ‖ b32[24..29]
//! ```
//!
//! `b32` is unpadded Crockford Base32 (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`) over the 144-bit
//! payload followed by one zero padding bit (29 characters = 145 bits). Parsing strips ASCII
//! whitespace and `-`, upper-cases ASCII letters, checks the `KL1` prefix, maps `I`/`L` -> `1` and
//! `O` -> `0` in the 29-character body, requires the 145th padding bit to be zero, and verifies
//! the 16-bit check tag in constant time.

use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    backend::{Active, Backend},
    rand,
};

/// The raw Secret Key length in bytes (128 bits).
pub const SECRET_KEY_LEN: usize = 16;

/// Prefix of a formatted `sk1` Secret Key.
pub const PREFIX: &str = "KL1";

const CHECK_DOMAIN: &[u8] = b"kemlock/v2/sk-check";
const PAYLOAD_LEN: usize = SECRET_KEY_LEN + 2;
const BODY_CHARS: usize = 29;
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Why a typed or scanned Secret Key could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sk1Problem {
    /// Wrong prefix, length, alphabet character, or non-zero trailing padding bit.
    Format,
    /// Well-formed `KL1-...` text whose 16-bit check tag does not match (a typo).
    Checksum,
}

impl Sk1Problem {
    /// Short stable error code (`"format"` or `"checksum"`).
    pub fn code(self) -> &'static str {
        match self {
            Sk1Problem::Format => "format",
            Sk1Problem::Checksum => "checksum",
        }
    }
}

impl fmt::Display for Sk1Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Sk1Problem::Format => "not a valid Secret Key",
            Sk1Problem::Checksum => "the Secret Key has a typo: its check does not match",
        })
    }
}

impl std::error::Error for Sk1Problem {}

/// A 128-bit client-side Secret Key (`sk1`), wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ClientSecretKey([u8; SECRET_KEY_LEN]);

impl fmt::Debug for ClientSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ClientSecretKey")
            .field(&"<redacted>")
            .finish()
    }
}

impl PartialEq for ClientSecretKey {
    fn eq(&self, other: &Self) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

impl Eq for ClientSecretKey {}

impl ClientSecretKey {
    /// Draws a fresh 128-bit Secret Key from the random source.
    pub fn generate() -> ClientSecretKey {
        let mut bytes = [0u8; SECRET_KEY_LEN];
        rand::fill(&mut bytes);
        ClientSecretKey(bytes)
    }

    /// Wraps 16 raw key bytes.
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_LEN]) -> ClientSecretKey {
        ClientSecretKey(*bytes)
    }

    /// Borrows the 16 raw key bytes.
    pub fn as_bytes(&self) -> &[u8; SECRET_KEY_LEN] {
        &self.0
    }

    /// Formats the key as `KL1-XXXXXX-XXXXXX-XXXXXX-XXXXXX-XXXXX` (37 ASCII characters).
    pub fn format(&self) -> String {
        self.format_in::<Active>()
    }

    pub(crate) fn format_in<B: Backend>(&self) -> String {
        let check = check_tag::<B>(&self.0);
        let mut payload = Zeroizing::new([0u8; PAYLOAD_LEN]);
        payload[..SECRET_KEY_LEN].copy_from_slice(&self.0);
        payload[SECRET_KEY_LEN..].copy_from_slice(&check);

        let chars = encode_crockford_144(&payload);
        let mut out = String::with_capacity(37);
        out.push_str(PREFIX);
        out.push('-');
        out.push_str(&chars[0..6]);
        out.push('-');
        out.push_str(&chars[6..12]);
        out.push('-');
        out.push_str(&chars[12..18]);
        out.push('-');
        out.push_str(&chars[18..24]);
        out.push('-');
        out.push_str(&chars[24..29]);
        out
    }

    /// Parses and validates a human-entered `KL1-...` Secret Key.
    pub fn parse(text: &str) -> Result<ClientSecretKey, Sk1Problem> {
        Self::parse_in::<Active>(text)
    }

    pub(crate) fn parse_in<B: Backend>(text: &str) -> Result<ClientSecretKey, Sk1Problem> {
        let mut cleaned = Zeroizing::new(Vec::with_capacity(32));
        for b in text.bytes() {
            if !b.is_ascii() {
                return Err(Sk1Problem::Format);
            }
            if b == b'-' || b.is_ascii_whitespace() {
                continue;
            }
            cleaned.push(b.to_ascii_uppercase());
        }
        if cleaned.len() != PREFIX.len() + BODY_CHARS {
            return Err(Sk1Problem::Format);
        }
        if &cleaned[..PREFIX.len()] != PREFIX.as_bytes() {
            return Err(Sk1Problem::Format);
        }

        let mut values = Zeroizing::new([0u8; BODY_CHARS]);
        for (i, &ch) in cleaned[PREFIX.len()..].iter().enumerate() {
            let mapped = match ch {
                b'I' | b'L' => b'1',
                b'O' => b'0',
                other => other,
            };
            values[i] = decode_crockford_char(mapped).ok_or(Sk1Problem::Format)?;
        }

        // The 29th 5-bit group holds 4 payload bits and 1 trailing padding bit, which must be 0.
        if values[BODY_CHARS - 1] & 1 != 0 {
            return Err(Sk1Problem::Format);
        }

        let payload = decode_crockford_144(&values);
        let mut raw = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        raw.copy_from_slice(&payload[..SECRET_KEY_LEN]);
        let expected = check_tag::<B>(&raw);
        let diff =
            (payload[SECRET_KEY_LEN] ^ expected[0]) | (payload[SECRET_KEY_LEN + 1] ^ expected[1]);
        if diff != 0 {
            return Err(Sk1Problem::Checksum);
        }

        Ok(ClientSecretKey(*raw))
    }
}

fn check_tag<B: Backend>(secret_key: &[u8; SECRET_KEY_LEN]) -> [u8; 2] {
    let mut msg = Zeroizing::new([0u8; CHECK_DOMAIN.len() + SECRET_KEY_LEN]);
    msg[..CHECK_DOMAIN.len()].copy_from_slice(CHECK_DOMAIN);
    msg[CHECK_DOMAIN.len()..].copy_from_slice(secret_key);
    let digest = B::sha256(&*msg);
    [digest[0], digest[1]]
}

fn encode_crockford_144(payload: &[u8; PAYLOAD_LEN]) -> Zeroizing<String> {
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

fn decode_crockford_144(values: &[u8; BODY_CHARS]) -> Zeroizing<[u8; PAYLOAD_LEN]> {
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
            let key = ClientSecretKey::from_bytes(&[
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
            ]);
            let text = key.format_in::<B>();
            assert_eq!(text.len(), 37);
            assert!(text.starts_with("KL1-"));
            let parsed = ClientSecretKey::parse_in::<B>(&text).expect("parse");
            assert_eq!(parsed, key, "{}", B::NAME);

            // Lowercase, arbitrary spaces, missing hyphens, and I/L/O visual substitutions in body
            let body_ambiguous = text[4..]
                .replace('-', " ")
                .to_lowercase()
                .replace('1', "l")
                .replace('0', "o");
            let messy = format!("  kl1  {body_ambiguous}\n");
            let parsed_messy = ClientSecretKey::parse_in::<B>(&messy).expect("canonical parse");
            assert_eq!(parsed_messy, key);
        });
    }

    #[test]
    fn rejects_checksum_typos_and_malformed_inputs() {
        for_backends!(B => {
            let key = ClientSecretKey::from_bytes(&[0x42; SECRET_KEY_LEN]);
            let text = key.format_in::<B>();

            // Flip one character in the key body -> Checksum error
            let mut chars: Vec<char> = text.chars().collect();
            chars[5] = if chars[5] == 'A' { 'B' } else { 'A' };
            let mutated: String = chars.into_iter().collect();
            assert_eq!(ClientSecretKey::parse_in::<B>(&mutated), Err(Sk1Problem::Checksum));

            // Wrong prefix -> Format error
            let bad_prefix = text.replacen("KL1-", "KL2-", 1);
            assert_eq!(ClientSecretKey::parse_in::<B>(&bad_prefix), Err(Sk1Problem::Format));

            // Invalid Crockford character 'U' -> Format error
            let mut u_chars: Vec<char> = text.chars().collect();
            u_chars[6] = 'U';
            let with_u: String = u_chars.into_iter().collect();
            assert_eq!(ClientSecretKey::parse_in::<B>(&with_u), Err(Sk1Problem::Format));

            // Non-zero 145th trailing padding bit -> Format error
            let mut last_chars: Vec<char> = text.chars().collect();
            let last_idx = last_chars.len() - 1;
            let last_val = decode_crockford_char(last_chars[last_idx] as u8)
                .expect("formatted key ends with valid Crockford character");
            last_chars[last_idx] = char::from(CROCKFORD[usize::from(last_val | 1)]);
            let bad_pad: String = last_chars.into_iter().collect();
            assert_eq!(ClientSecretKey::parse_in::<B>(&bad_pad), Err(Sk1Problem::Format));

            // Wrong length or non-ASCII -> Format error
            assert_eq!(ClientSecretKey::parse_in::<B>("KL1-SHORT"), Err(Sk1Problem::Format));
            assert_eq!(ClientSecretKey::parse_in::<B>("KL1-é"), Err(Sk1Problem::Format));
        });
    }
}
