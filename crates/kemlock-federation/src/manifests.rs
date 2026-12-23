//! The signed manifest of a vault's items (docs/crypto.md, "Signed manifest"), carried between
//! the servers that hold the vault, so a device that fails over still finds the one it has seen.
//!
//! A server takes its peer's manifest in the same visit, after it has pulled the peer's items:
//! the answer says what the peer held when it gave the manifest, and it is looked at only once
//! the pull has passed all of that. A pull passes what it refuses, so the manifest is kept only
//! when every item it lists is held here at that revision or later. The highest counter wins,
//! whichever server it was written at. It is checked as a write of it is before anything is
//! stored: signed under the signer's published bundle, by someone who may write it. A peer can
//! pass a manifest on, not make one.

use crate::error::{FedError, Result};
use crate::message::{Request, Response};
use crate::replicate::{Channel, FedStore, Replica};
use kemlock_crypto::bundle::Bundle;
use kemlock_crypto::manifest::Manifest;
use kemlock_domain::manifest::SignedManifest;
use kemlock_domain::{ItemId, Owner, ServerId, UserId, VersionVector};
use time::OffsetDateTime;
use uuid::Uuid;

/// A server that lists this among its suites answers `Manifest` requests. An older one would drop
/// the session on the request, so none is sent to a peer that doesn't list it.
pub const MANIFESTS_CAPABILITY: &str = "x-kemlock-manifests1";

/// A manifest as one server gives it to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRecord {
    /// The account whose `sig1` key signed it.
    pub signer: UserId,
    /// The signed bytes, exactly as the writer made them.
    pub bytes: Vec<u8>,
    pub signature: Vec<u8>,
}

impl<S: FedStore> Replica<S> {
    /// The manifest held here, when it counts more than `have`, and what this server holds of the
    /// vault.
    pub(crate) async fn serve_manifest(&self, vault: Owner, have: u64) -> Result<Response> {
        // The manifest before the items' state: what it lists was written before it was.
        let manifest = self
            .store()
            .latest_manifest(vault)
            .await?
            .filter(|held| held.counter > have)
            .map(|held| ManifestRecord {
                signer: held.signer,
                bytes: held.bytes,
                signature: held.signature,
            });
        Ok(Response::Manifest {
            vault,
            latest: self.store().latest(vault).await?,
            manifest,
        })
    }

    /// Takes `peer`'s manifest of `vault` when it counts more than the one held here. Returns
    /// whether it was kept. Run it after a pull.
    pub async fn sync_manifest<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        now: u64,
    ) -> Result<bool> {
        self.authorize(peer, vault).await?;
        let have = self
            .store()
            .latest_manifest(vault)
            .await?
            .map_or(0, |held| held.counter);
        let (latest, record) = match channel.call(&Request::Manifest { vault, have }).await? {
            Response::Manifest {
                vault: of,
                latest,
                manifest,
            } if of == vault => (latest, manifest),
            Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
            _ => {
                return Err(FedError::Malformed(
                    "an unexpected response to a manifest request",
                ));
            }
        };
        let Some(record) = record else {
            return Ok(false);
        };
        let mut pulled: VersionVector = self.store().peer_cursor(peer, vault).await?;
        pulled.merge(&self.store().latest(vault).await?);
        if !pulled.dominates(&latest) {
            // Items it may list are still to come: at the next visit.
            return Ok(false);
        }
        let Some(manifest) = self.check_manifest(vault, have, record, now).await? else {
            tracing::warn!(%peer, ?vault, "a peer's manifest did not check out and was left");
            return Ok(false);
        };
        Ok(self.store().keep_manifest(&manifest).await?)
    }

    /// `record` as it is stored, or `None` when it isn't a manifest of `vault`, signed by an
    /// account that may write it, with a counter a write could have reached from `have`, listing
    /// only items held here.
    async fn check_manifest(
        &self,
        vault: Owner,
        have: u64,
        record: ManifestRecord,
        now: u64,
    ) -> Result<Option<SignedManifest>> {
        if record.bytes.is_empty()
            || record.bytes.len() > SignedManifest::MAX_BYTES
            || !SignedManifest::is_signature_len(record.signature.len())
            || !self
                .store()
                .may_sign_manifest(vault, record.signer)
                .await?
        {
            return Ok(None);
        }
        let Some(bundle) = self.store().signer_bundle(record.signer).await? else {
            return Ok(None);
        };
        let Ok(bundle) = Bundle::from_bytes(&bundle) else {
            return Ok(None);
        };
        let Ok(opened) =
            Manifest::open_signed(&bundle.sig_public, &record.bytes, &record.signature)
        else {
            return Ok(None);
        };
        let counter = opened.counter;
        if Owner::from_bytes(&opened.owner.to_bytes()) != Some(vault)
            || counter <= have
            || counter > SignedManifest::MAX_COUNTER
            || counter > have.saturating_add(SignedManifest::MAX_STEP)
        {
            return Ok(None);
        }
        let held = self.store().item_revisions(vault).await?;
        // A tombstone this server never had is nothing missing: there is no older item to show.
        let missing = opened.entries.iter().any(|entry| {
            match held.get(&ItemId(Uuid::from_bytes(entry.item_id))) {
                Some(revision) => *revision < entry.revision,
                None => !entry.deleted,
            }
        });
        if missing {
            return Ok(None);
        }
        let stored_at = i64::try_from(now)
            .ok()
            .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
            .ok_or(FedError::Invalid("the clock is out of range"))?;
        Ok(Some(SignedManifest {
            owner: vault,
            counter,
            bytes: record.bytes,
            signature: record.signature,
            signer: record.signer,
            stored_at,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extra::MemberStore as _;
    use crate::memory::MemoryStore;
    use crate::ports::{ReplicaStore as _, VaultRepo as _};
    use crate::suite::Suite;
    use crate::testing::{draft, identity};
    use kemlock_crypto::manifest::Entry;
    use kemlock_crypto::owner::Owner as CryptoOwner;
    use kemlock_crypto::{kx1, sig1};
    use std::sync::Arc;

    const NOW: u64 = 1_800_000_000;

    struct Direct<'a> {
        remote: &'a Replica<MemoryStore>,
        caller: ServerId,
    }

    impl Channel for Direct<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            Ok(self.remote.serve(self.caller, request, NOW).await.response)
        }
    }

    fn bundle_of(key: &sig1::SigningKey) -> Vec<u8> {
        Bundle {
            account_id: [9; 16],
            key_version: 1,
            kx1_public: kx1::PublicKey::from_bytes(&[7; kx1::PUBLIC_KEY_LEN]).expect("a key"),
            sig_public: key.public_key().expect("the public key derives").into(),
        }
        .to_bytes()
    }

    fn signed(user: UserId, key: &sig1::SigningKey, counter: u64) -> SignedManifest {
        listing(user, key, counter, Vec::new())
    }

    fn listing(
        user: UserId,
        key: &sig1::SigningKey,
        counter: u64,
        entries: Vec<Entry>,
    ) -> SignedManifest {
        let manifest = Manifest {
            owner: CryptoOwner::user(*user.0.as_bytes()),
            counter,
            entries,
        };
        SignedManifest {
            owner: Owner::User(user),
            counter,
            bytes: manifest.to_bytes().expect("encodes"),
            signature: manifest.sign(key).expect("signs"),
            signer: user,
            stored_at: OffsetDateTime::UNIX_EPOCH,
        }
    }

    #[tokio::test]
    async fn the_highest_signed_manifest_travels_both_ways_and_no_other_is_kept() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Replica::new(MemoryStore::new(a_id), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(b_id), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let user = UserId::random();
        let vault = Owner::User(user);
        a.federate(vault, vec![b_id]).await.expect("federate");
        b.accept_vault(vault, a_id, vec![b_id])
            .await
            .expect("accept");
        let key = sig1::SigningKey::generate();
        for server in [&a, &b] {
            server.store().set_members(vault, vec![user]);
            server.store().set_signer_bundle(user, bundle_of(&key));
        }
        let mut to_a = Direct {
            remote: &a,
            caller: b_id,
        };
        let mut to_b = Direct {
            remote: &b,
            caller: a_id,
        };
        let counter = async |server: &Replica<MemoryStore>| {
            server
                .store()
                .latest_manifest(vault)
                .await
                .expect("read")
                .map(|held| held.counter)
        };

        // Written at the home, it reaches the replica.
        a.store()
            .keep_manifest(&signed(user, &key, 3))
            .await
            .expect("stored");
        assert!(
            b.sync_manifest(&mut to_a, a_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&b).await, Some(3));

        // Written at the replica, it travels back.
        b.store()
            .keep_manifest(&signed(user, &key, 4))
            .await
            .expect("stored");
        assert!(
            a.sync_manifest(&mut to_b, b_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&a).await, Some(4));

        // One another key signed is left where it is.
        let other = sig1::SigningKey::generate();
        a.store()
            .keep_manifest(&signed(user, &other, 5))
            .await
            .expect("stored");
        assert!(
            !b.sync_manifest(&mut to_a, a_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&b).await, Some(4));

        // One listing an item the pull went past without taking it waits for the item.
        let item = ItemId::random();
        a.store()
            .put(draft(item, vault, None, 1, NOW * 1000))
            .expect("written");
        let listed = listing(user, &key, 6, vec![Entry::live(*item.0.as_bytes(), 1, b"item")]);
        a.store().keep_manifest(&listed).await.expect("stored");
        let latest = a.store().latest(vault).await.expect("read");
        b.store()
            .set_peer_cursor(a_id, vault, &latest)
            .await
            .expect("moved past");
        assert!(
            !b.sync_manifest(&mut to_a, a_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&b).await, Some(4));
        b.store()
            .put(draft(item, vault, None, 1, NOW * 1000))
            .expect("held");
        assert!(
            b.sync_manifest(&mut to_a, a_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&b).await, Some(6));

        // A member who may only view signs a higher one: it is left, as a write of it would be.
        let viewer = UserId::random();
        let theirs = sig1::SigningKey::generate();
        for server in [&a, &b] {
            server.store().set_members(vault, vec![user, viewer]);
            server.store().set_view_only(vault, viewer);
            server
                .store()
                .set_signer_bundle(viewer, bundle_of(&theirs));
        }
        let mut forged = signed(user, &theirs, 7);
        forged.signer = viewer;
        a.store().keep_manifest(&forged).await.expect("stored");
        assert!(
            !b.sync_manifest(&mut to_a, a_id, vault, NOW)
                .await
                .expect("sync")
        );
        assert_eq!(counter(&b).await, Some(6));
    }
}
