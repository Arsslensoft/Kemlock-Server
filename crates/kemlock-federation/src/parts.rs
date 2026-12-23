//! A home record whose payload is larger than one record holds, carried as several.
//!
//! Each part is a home record of kind `part`. A receiver that applies the last one joins the parts
//! and applies the whole as a record of the kind they name. An older server keeps the parts and
//! ignores them, as it does any kind it doesn't know. The payload is deterministic CBOR:
//!
//! | Key | Field |
//! | --- | --- |
//! | 0 | version `1` |
//! | 1 | part id: the first 16 bytes of `SHA-256(lp(kind) ‖ entity)`, then the part's number, 4 bytes big endian |
//! | 2 | the kind of the whole record |
//! | 3 | the part's number, from 0 |
//! | 4 | how many parts there are |
//! | 5 | `SHA-256` of the whole payload |
//! | 6 | this part of the payload |

use crate::cbor::Value;
use crate::crypto::{lp, sha256};
use std::collections::BTreeMap;

/// The kind of a part.
pub const KIND: &str = "part";
/// The most of a payload one part carries.
pub const DATA: usize = 200 * 1024;
/// The most parts one payload is cut into.
pub const MAX_PARTS: u32 = 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Part<'a> {
    pub(crate) kind: String,
    pub(crate) index: u32,
    pub(crate) total: u32,
    pub(crate) digest: [u8; 32],
    pub(crate) data: &'a [u8],
}

/// The payloads of the parts that carry `payload`, the record of `kind` for `entity`, in order.
/// `None` when it is too large even so.
pub(crate) fn split(kind: &str, entity: &[u8], payload: &[u8]) -> Option<Vec<Vec<u8>>> {
    let total = u32::try_from(payload.len().div_ceil(DATA))
        .ok()
        .filter(|total| *total <= MAX_PARTS)?;
    let mut name = Vec::new();
    lp(&mut name, kind.as_bytes());
    name.extend_from_slice(entity);
    let id = sha256(&name);
    let digest = sha256(payload);
    Some(
        (0..total)
            .zip(payload.chunks(DATA))
            .map(|(index, data)| {
                let mut key = id[..16].to_vec();
                key.extend_from_slice(&index.to_be_bytes());
                Value::map(vec![
                    (0, Value::Uint(1)),
                    (1, Value::bytes(&key)),
                    (2, Value::text(kind)),
                    (3, Value::Uint(u64::from(index))),
                    (4, Value::Uint(u64::from(total))),
                    (5, Value::bytes(&digest)),
                    (6, Value::bytes(data)),
                ])
                .encode()
            })
            .collect(),
    )
}

/// Reads a part's payload and hands it to `with`. `None` when it isn't one.
pub(crate) fn read<T>(payload: &[u8], with: impl FnOnce(Part<'_>) -> T) -> Option<T> {
    let value = Value::decode(payload).ok()?;
    let f = value.as_fields().ok()?;
    f.only(&[0, 1, 2, 3, 4, 5, 6]).ok()?;
    let index = u32::try_from(f.uint(3).ok()?).ok()?;
    let total = u32::try_from(f.uint(4).ok()?).ok()?;
    let kind = f.text(2).ok()?;
    if f.uint(0).ok()? != 1 || total > MAX_PARTS || index >= total || kind == KIND {
        return None;
    }
    Some(with(Part {
        kind: kind.to_owned(),
        index,
        total,
        digest: f.fixed::<32>(5).ok()?,
        data: f.bytes(6).ok()?,
    }))
}

/// The whole payload, when every part of it is in `held` (by number) and they make `digest`.
pub(crate) fn join(
    held: &BTreeMap<u32, Vec<u8>>,
    total: u32,
    digest: &[u8; 32],
) -> Option<Vec<u8>> {
    let mut whole = Vec::new();
    for index in 0..total {
        whole.extend_from_slice(held.get(&index)?);
    }
    (sha256(&whole) == *digest).then_some(whole)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_is_cut_and_joined_again_and_a_missing_or_changed_part_joins_nothing() {
        let payload: Vec<u8> = (0..DATA * 2 + 5).map(|i| (i % 251) as u8).collect();
        let parts = split("space-chain", &[1; 8], &payload).expect("parts");
        assert_eq!(parts.len(), 3);
        let mut held = BTreeMap::new();
        let mut digest = [0; 32];
        for part in &parts {
            assert!(part.len() <= crate::home::MAX_PAYLOAD);
            read(part, |p| {
                assert_eq!((p.kind.as_str(), p.total), ("space-chain", 3));
                digest = p.digest;
                held.insert(p.index, p.data.to_vec());
            })
            .expect("a part");
        }
        assert_eq!(join(&held, 3, &digest), Some(payload));
        held.insert(1, vec![0; DATA]);
        assert_eq!(join(&held, 3, &digest), None);
        held.remove(&1);
        assert_eq!(join(&held, 3, &digest), None);
    }
}
