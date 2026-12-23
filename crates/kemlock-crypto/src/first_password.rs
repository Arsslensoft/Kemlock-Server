//! What an account signs to be given its first password on a server that holds no record of one
//! (docs/crypto.md, "Proof for a first password"): the signature, under
//! [`crate::sig1::context::FIRST_PASSWORD`], shows that whoever asks holds the account's keys.

/// Everything of the request that the server stores, and the ticket it came with.
#[derive(Clone, Copy, Debug)]
pub struct FirstPassword<'a> {
    pub ticket: &'a [u8],
    pub upload: &'a [u8],
    pub wrapped_root_key: &'a [u8],
    pub salt: &'a [u8],
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    /// As the server stores it: the account's own where the request leaves it out.
    pub secret_key_version: u8,
    /// As the server stores it: the account's own where the request leaves it out.
    pub auth_protocol_version: u8,
}

/// The signed message: the byte fields, each with its length in front so that no two sets of them
/// make the same bytes, then the numbers. Every length and number is a big-endian `u32`.
pub fn message(fields: &FirstPassword<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [
        fields.ticket,
        fields.upload,
        fields.wrapped_root_key,
        fields.salt,
    ] {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    for number in [
        fields.memory_kib,
        fields.iterations,
        fields.parallelism,
        u32::from(fields.secret_key_version),
        u32::from(fields.auth_protocol_version),
    ] {
        out.extend_from_slice(&number.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

    fn fields() -> FirstPassword<'static> {
        FirstPassword {
            ticket: b"ticket",
            upload: b"upload",
            wrapped_root_key: b"wrapped",
            salt: &SALT,
            memory_kib: 65536,
            iterations: 3,
            parallelism: 4,
            secret_key_version: 0,
            auth_protocol_version: 1,
        }
    }

    /// The same bytes are checked in kemlock-core.
    #[test]
    fn the_known_answer() {
        assert_eq!(
            hex::encode(message(&fields())),
            "000000067469636b65740000000675706c6f6164000000077772617070656400000010\
             000102030405060708090a0b0c0d0e0f0001000000000003000000040000000000000001"
        );
    }

    #[test]
    fn every_field_is_in_the_message_and_none_runs_into_the_next() {
        let changed = [
            FirstPassword {
                ticket: b"Ticket",
                ..fields()
            },
            FirstPassword {
                upload: b"Upload",
                ..fields()
            },
            FirstPassword {
                wrapped_root_key: b"Wrapped",
                ..fields()
            },
            FirstPassword {
                salt: &[9; 16],
                ..fields()
            },
            FirstPassword {
                memory_kib: 65537,
                ..fields()
            },
            FirstPassword {
                iterations: 4,
                ..fields()
            },
            FirstPassword {
                parallelism: 5,
                ..fields()
            },
            FirstPassword {
                secret_key_version: 1,
                ..fields()
            },
            FirstPassword {
                auth_protocol_version: 2,
                ..fields()
            },
            // A byte moved from one field to the next.
            FirstPassword {
                ticket: b"ticke",
                upload: b"tupload",
                ..fields()
            },
        ];
        for other in changed {
            assert_ne!(message(&other), message(&fields()), "{other:?}");
        }
    }
}
