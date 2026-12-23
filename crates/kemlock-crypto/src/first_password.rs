//! What an account signs to be given its first password on a server that holds no record of one
//! (docs/crypto.md, "Proof for a first password"): the signature, under
//! [`crate::sig1::context::FIRST_PASSWORD`], shows that whoever asks holds the account's keys.

/// The signed message: the ticket of this registration, then the password's records, each with its
/// length in front as a big-endian `u32`, so no two sets of fields make the same bytes.
pub fn message(ticket: &[u8], upload: &[u8], wrapped_root_key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + ticket.len() + upload.len() + wrapped_root_key.len());
    for part in [ticket, upload, wrapped_root_key] {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_field_has_its_length_in_front() {
        assert_eq!(
            message(b"t", b"up", b""),
            [0, 0, 0, 1, b't', 0, 0, 0, 2, b'u', b'p', 0, 0, 0, 0]
        );
        assert_ne!(message(b"ab", b"c", b""), message(b"a", b"bc", b""));
    }
}
