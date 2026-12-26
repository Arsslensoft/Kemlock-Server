//! Checking a promotion record on a client (docs/federation.md, "Promotion record").
//!
//! A `fence` record of a space chain names the promotion that moved the space's home, and a client
//! that holds the record checks it before it signs (docs/crypto.md, "`fence`"). The server makes
//! and signs these records in `kemlock-federation`, which a client doesn't carry; this reads the
//! same bytes and nothing else: `{0: body, 1: signature}`, the body's `sig1` signature by the new
//! home's identity key, as deterministic CBOR.

use crate::{Error, hash, sig::SigPublicKey};

/// The context label of the signature.
pub const CONTEXT: &str = "federation-promotion";

/// The most servers a record may list after the new home.
const MAX_REPLICAS: u64 = 64;

/// A promotion record whose signature verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Promotion {
    /// The vault that moved: 17 bytes, the owner's type and id.
    pub vault: [u8; 17],
    /// The epoch the vault has from this record on.
    pub epoch: u64,
    pub new_home: [u8; 16],
    pub previous_home: [u8; 16],
    /// When the new home made it, in Unix seconds by its clock.
    pub issued_at: u64,
    /// The other servers, in order, the old home last.
    pub replicas: Vec<[u8; 16]>,
    /// SHA-256 of the envelope, which a `fence` carries.
    pub hash: [u8; 32],
}

/// Reads `envelope` and verifies its signature under `identity_key`, the new home's. Which server
/// that key belongs to, and whether the record is the one wanted, are the caller's to check.
pub fn verify(envelope: &[u8], identity_key: &[u8]) -> Result<Promotion, Error> {
    let mut outer = Cbor(envelope);
    outer.map(2)?;
    outer.key(0)?;
    let body = outer.bytes()?;
    outer.key(1)?;
    let signature = outer.bytes()?;
    outer.end()?;
    SigPublicKey::from_any_bytes(identity_key)?.verify(CONTEXT, body, signature)?;

    let mut b = Cbor(body);
    b.map(7)?;
    b.key(0)?;
    if b.uint()? != 1 {
        return Err(Error::invalid());
    }
    b.key(1)?;
    let vault = b.fixed()?;
    b.key(2)?;
    let epoch = b.uint()?;
    b.key(3)?;
    let new_home = b.fixed()?;
    b.key(4)?;
    let previous_home = b.fixed()?;
    b.key(5)?;
    let issued_at = b.uint()?;
    b.key(6)?;
    let count = b.head(4)?;
    if count > MAX_REPLICAS {
        return Err(Error::invalid());
    }
    let replicas = (0..count).map(|_| b.fixed()).collect::<Result<_, _>>()?;
    b.end()?;
    Ok(Promotion {
        vault,
        epoch,
        new_home,
        previous_home,
        issued_at,
        replicas,
        hash: hash::sha256(envelope),
    })
}

/// Deterministic CBOR, only the shapes a promotion record has.
struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if len > self.0.len() {
            return Err(Error::invalid());
        }
        let (head, rest) = self.0.split_at(len);
        self.0 = rest;
        Ok(head)
    }

    /// The argument of the next item, which must be of major type `major` and written shortest.
    fn head(&mut self, major: u8) -> Result<u64, Error> {
        let first = self.take(1)?[0];
        if first >> 5 != major {
            return Err(Error::invalid());
        }
        let (len, least) = match first & 0x1f {
            small @ 0..=23 => return Ok(u64::from(small)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x1_0000),
            27 => (8, 0x1_0000_0000),
            _ => return Err(Error::invalid()),
        };
        let value = self
            .take(len)?
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
        if value < least {
            return Err(Error::invalid());
        }
        Ok(value)
    }

    fn uint(&mut self) -> Result<u64, Error> {
        self.head(0)
    }

    fn map(&mut self, pairs: u64) -> Result<(), Error> {
        if self.head(5)? == pairs {
            Ok(())
        } else {
            Err(Error::invalid())
        }
    }

    fn key(&mut self, expected: u64) -> Result<(), Error> {
        if self.uint()? == expected {
            Ok(())
        } else {
            Err(Error::invalid())
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::try_from(self.head(2)?).map_err(|_| Error::invalid())?;
        self.take(len)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.bytes()?.try_into().map_err(|_| Error::invalid())
    }

    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::invalid())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig1;
    use serde_json::Value;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../../test-vectors/federation-change.json"))
            .expect("the vectors are JSON")
    }

    fn unhex(value: &Value) -> Vec<u8> {
        hex::decode(value.as_str().expect("a string")).expect("hex")
    }

    /// The identity key of the server with `id` in the vectors.
    fn identity_key(home: &Value, id: &Value) -> Vec<u8> {
        let server = home["servers"]
            .as_array()
            .expect("servers")
            .iter()
            .find(|s| &s["server_id"] == id)
            .expect("the server is listed");
        let seed: [u8; 64] = unhex(&server["signing_seed"]).try_into().expect("64 bytes");
        sig1::SigningKey::from_bytes(&seed)
            .public_key()
            .expect("a public key")
            .as_bytes()
            .to_vec()
    }

    #[test]
    fn reads_the_promotion_of_the_vectors() {
        let all = vectors();
        let home = &all["home"];
        let record = &home["promotion"];
        let envelope = unhex(&record["envelope"]);
        let key = identity_key(home, &record["new_home"]);

        let read = verify(&envelope, &key).expect("it verifies");
        assert_eq!(read.vault.to_vec(), unhex(&home["vault"]));
        assert_eq!(read.epoch, record["epoch"].as_u64().expect("an epoch"));
        assert_eq!(read.new_home.to_vec(), unhex(&record["new_home"]));
        assert_eq!(read.previous_home.to_vec(), unhex(&record["previous_home"]));
        assert_eq!(
            read.issued_at,
            record["issued_at"].as_u64().expect("a time")
        );
        let replicas: Vec<Vec<u8>> = record["replicas"]
            .as_array()
            .expect("replicas")
            .iter()
            .map(unhex)
            .collect();
        assert_eq!(
            read.replicas.iter().map(|r| r.to_vec()).collect::<Vec<_>>(),
            replicas
        );
        assert_eq!(read.hash, hash::sha256(&envelope));
    }

    #[test]
    fn refuses_another_key_a_changed_byte_and_bytes_left_over() {
        let all = vectors();
        let home = &all["home"];
        let record = &home["promotion"];
        let envelope = unhex(&record["envelope"]);
        let key = identity_key(home, &record["new_home"]);

        let other = identity_key(home, &record["previous_home"]);
        assert!(verify(&envelope, &other).is_err());
        assert!(verify(&envelope, &key[1..]).is_err());
        // A byte of the body, then one of the signature.
        for at in [20, envelope.len() - 1] {
            let mut changed = envelope.clone();
            changed[at] ^= 1;
            assert!(verify(&changed, &key).is_err(), "byte {at}");
        }
        let mut longer = envelope.clone();
        longer.push(0);
        assert!(verify(&longer, &key).is_err());
        assert!(verify(&envelope[..envelope.len() - 1], &key).is_err());
        assert!(verify(&[], &key).is_err());
    }
}
