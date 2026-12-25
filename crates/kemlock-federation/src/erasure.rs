//! Erasure reaches federated peers. When a home erases a vault (a person deleted their account, or
//! a space went with its last owner) the replicas hold a copy that must go too, or the person's
//! data outlives their request.
//!
//! - **The home** queues the erasure for each replica of the vault when it deletes the vault (its
//!   store does that in the same transaction, because the vault's federation settings are deleted
//!   with it: [`ErasureOutbox`](crate::extra::ErasureOutbox)). The replication job tells a peer in
//!   its next session ([`Replica::forward_erasures`]) and completes the erasure when the peer
//!   acknowledges; a peer that is down or refuses keeps its erasure queued for the next session.
//! - **The replica** deletes its copy on [`Request::Erase`] ([`Replica::receive_erasure`]): the
//!   items and every version of them, the change log, attachment rows and their files, home
//!   records, the offer, and the copied account of a personal vault. Only the vault's home may ask,
//!   and a replica that holds nothing of the vault acknowledges all the same, so a repeated
//!   erasure (a lost acknowledgement) is harmless.
//!
//! Both sides log it (`tracing`, at info), and the store records an event on each server.
//!
//! **A home that stops copying** a vault to a server queues the same entry, in the write that takes
//! the server off the vault's list. What tells the two apart is that the home still holds the
//! vault's settings. The server is then sent an [`Request::Offer`] that doesn't name it, over the
//! same authenticated session, and deletes its copy as an unpairing would
//! ([`Replica::receive_withdrawal`]). Nothing on the wire is new.

use crate::error::{FedError, Result};
use crate::extra::{PendingErasure, VaultErased};
use crate::message::{OfferState, Request, Response};
use crate::notes::Kept;
use crate::ports::PeerState;
use crate::replicate::{Channel, FedStore, Replica};
use kemlock_domain::{Owner, ServerId};

use kemlock_app::ports::StoreError;

/// What a replica answers when the vault's account lives on it (it is not a copy), so that no
/// peer, whoever it has become, can have a local account's vault erased. It is final: the home
/// stops asking, as it would after an acknowledgement, and logs it.
pub const ERASE_LOCAL_ACCOUNT: &str = "this server holds that vault's account itself";

/// What a server that calls itself a vault's home answers a former home that asks it to remove
/// its copy. The asker reads it back, so both say the same words.
pub const HOME_IS_HERE: &str = "this server is the vault's home now";

/// What a queued entry asks of a peer.
enum Owed {
    /// The vault is gone here: delete it.
    Erase,
    /// The vault is held here and the peer is not one of its servers any more.
    Withdraw { epoch: u64, replicas: Vec<ServerId> },
    /// Nothing: the peer is one of its servers again.
    Nothing,
}

impl<S: FedStore> Replica<S> {
    /// Handles an erasure `peer` asks for. The peer must be paired and the vault's home (by the
    /// vault's settings here, or by the offer it made if the vault was never accepted).
    pub(crate) async fn receive_erasure(&self, peer: ServerId, vault: Owner) -> Result<()> {
        let paired = self
            .store
            .get_peer(peer)
            .await?
            .is_some_and(|p| p.state == PeerState::Paired);
        if !paired {
            return Err(FedError::UnknownPeer);
        }
        // Only a vault this server's admin accepted can be erased: an offer is not consent, and one
        // that was declined, or came from a peer that isn't the home of an account copied from
        // another, must not make its sender the home of anything here.
        let Some(settings) = self.store.get_vault(vault).await? else {
            // Nothing held, nothing to delete: acknowledged, so the home can stop asking. An offer
            // it made for the vault is closed, so the admin isn't asked about a vault that's gone,
            // and a copy an admin here erased no longer comes back.
            self.store.keep_erased(vault, peer).await?;
            if let Some(mut offer) = self.store.offer(vault).await?
                && offer.home == peer
                && offer.state != OfferState::Accepted
            {
                offer.state = OfferState::Declined;
                self.store.put_offer(&offer).await?;
            }
            tracing::info!(%peer, ?vault, "an erasure of a vault this server doesn't hold");
            return Ok(());
        };
        if settings.home != peer {
            return Err(FedError::Refused("only a vault's home may erase it"));
        }

        let erased = match self.store.erase_vault(vault).await {
            Ok(erased) => erased,
            // The account lives here: refused, and nothing was deleted.
            Err(StoreError::Duplicate) => return Err(FedError::Refused(ERASE_LOCAL_ACCOUNT)),
            Err(e) => return Err(e.into()),
        };
        let files_failed = self.delete_erased_files(&erased).await?;
        tracing::info!(
            %peer,
            ?vault,
            items = erased.items,
            files = erased.blobs.len(),
            files_failed,
            accounts = erased.accounts,
            "erased a vault at its home's request"
        );
        Ok(())
    }

    /// Deletes the files whose rows an erasure removed. Returns how many could not be deleted.
    async fn delete_erased_files(&self, erased: &VaultErased) -> Result<usize> {
        let mut failed = 0usize;
        if let Some(files) = &self.files {
            for blob in &erased.blobs {
                // A file another row holds (a Send's) is not this vault's to delete.
                if self.blob_in_use(*blob).await? {
                    continue;
                }
                if let Err(e) = files.delete(*blob).await {
                    failed += 1;
                    tracing::warn!(error = %e, "couldn't delete a file of an erased vault");
                }
            }
        }
        Ok(failed)
    }

    /// `peer`, the home of `vault` as far as it knows, stopped copying it to this server: the
    /// copy is deleted as an unpairing would delete it, and an offer of it can't be accepted any
    /// more. Refused, with nothing deleted, when this server calls itself the vault's home or
    /// the vault's account lives here: the console then says so.
    pub(crate) async fn receive_withdrawal(
        &self,
        peer: ServerId,
        vault: Owner,
        epoch: u64,
    ) -> Result<()> {
        if self
            .store
            .offer(vault)
            .await?
            .is_some_and(|o| o.home == peer)
        {
            self.store.delete_offer(vault).await?;
        }
        let Some(held) = self.store.get_vault(vault).await? else {
            return Ok(());
        };
        let me = self.server_id();
        if held.home != peer {
            // Told apart from "not held here" only for a server that was this vault's home: to
            // any other the answer is the same, so it can't ask which vaults live here.
            if held.home == me && held.home_history.iter().any(|(_, home)| *home == peer) {
                self.notes().stopped.insert((peer, vault));
                return Err(FedError::Refused(HOME_IS_HERE));
            }
            return Ok(());
        }
        if epoch < held.epoch {
            return Err(FedError::Refused("the vault has had another home since"));
        }
        let erased = match self.store.withdraw_vault(vault, peer).await {
            Ok(erased) => erased,
            Err(StoreError::Duplicate) => {
                self.notes().stopped.insert((peer, vault));
                return Err(FedError::Refused(ERASE_LOCAL_ACCOUNT));
            }
            Err(e) => return Err(e.into()),
        };
        self.notes().stopped.remove(&(peer, vault));
        let files_failed = self.delete_erased_files(&erased).await?;
        tracing::info!(
            %peer,
            ?vault,
            items = erased.items,
            files = erased.blobs.len(),
            files_failed,
            accounts = erased.accounts,
            "deleted a copy its home stopped keeping here"
        );
        Ok(())
    }

    /// What a queued entry for `peer` about `vault` asks of it now.
    async fn owed(&self, peer: ServerId, vault: Owner) -> Result<Owed> {
        let Some(settings) = self.store.get_vault(vault).await? else {
            return Ok(Owed::Erase);
        };
        if settings.holds(peer) {
            return Ok(Owed::Nothing);
        }
        let me = self.server_id();
        Ok(if settings.home == me {
            Owed::Withdraw {
                epoch: settings.epoch,
                replicas: settings.replicas,
            }
        } else {
            // Another server is the home by now: said as of the last epoch this one was.
            settings
                .home_history
                .iter()
                .filter(|(_, home)| *home == me)
                .map(|(epoch, _)| *epoch)
                .max()
                .map_or(Owed::Nothing, |epoch| Owed::Withdraw {
                    epoch,
                    replicas: Vec::new(),
                })
        })
    }

    /// Tells `peer`, over `channel`, about each vault this server erased that the peer holds a
    /// copy of, and each one it stopped copying there. An entry the peer acknowledges is
    /// completed; one it refuses or can't take stays queued for the next session. Returns how
    /// many were acknowledged.
    pub async fn forward_erasures<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
    ) -> Result<usize> {
        let mut acknowledged = 0;
        for PendingErasure {
            vault, queued_at, ..
        } in self.store.pending_erasures(peer).await?
        {
            let (request, withdrawal) = match self.owed(peer, vault).await? {
                Owed::Erase => (Request::Erase { vault }, false),
                Owed::Withdraw { epoch, replicas } => (
                    Request::Offer {
                        vault,
                        home: self.server_id(),
                        epoch,
                        replicas,
                    },
                    true,
                ),
                Owed::Nothing => {
                    self.store.drop_erasure(peer, vault).await?;
                    continue;
                }
            };
            match channel.call(&request).await? {
                Response::Ack if !withdrawal => {
                    self.store.complete_erasure(peer, vault).await?;
                    acknowledged += 1;
                    tracing::info!(%peer, ?vault, queued_at, "a peer erased its copy of a vault");
                }
                Response::OfferStatus {
                    vault: answered,
                    state: OfferState::Declined,
                } if withdrawal && answered == vault => {
                    self.store.complete_erasure(peer, vault).await?;
                    self.notes().kept.remove(&(peer, vault));
                    acknowledged += 1;
                    tracing::info!(%peer, ?vault, queued_at, "a peer removed a vault no longer copied to it");
                }
                Response::Error { detail, .. } if withdrawal => {
                    let kept = match detail.as_str() {
                        HOME_IS_HERE => Kept::Home,
                        ERASE_LOCAL_ACCOUNT => Kept::OwnAccount,
                        _ => Kept::Other,
                    };
                    self.notes().kept.insert((peer, vault), kept);
                    tracing::warn!(%peer, ?vault, %detail, "a peer kept a vault no longer copied to it");
                }
                Response::Error { detail, .. } if detail == ERASE_LOCAL_ACCOUNT => {
                    // Final: the peer will never erase it, so asking again every visit is no use.
                    self.store.complete_erasure(peer, vault).await?;
                    tracing::warn!(%peer, ?vault, "a peer holds that vault's account itself and won't erase it: the erasure was dropped");
                }
                Response::Error { detail, .. } => {
                    tracing::warn!(%peer, ?vault, %detail, "a peer refused to erase its copy of a vault");
                }
                _ => return Err(FedError::Malformed("an unexpected response to an erasure")),
            }
        }
        Ok(acknowledged)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extra::{ErasureOutbox, FedAdminRepo as _};
    use crate::home::{Policy, VaultFederation};
    use crate::memory::MemoryStore;
    use crate::ports::VaultRepo;
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_domain::{ItemId, UserId};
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

    #[tokio::test]
    async fn a_replica_whose_account_is_local_refuses_for_good_and_the_home_stops_asking() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Replica::new(MemoryStore::new(a_id), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(b_id), Arc::new(ib.clone()));
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        b.accept_vault(vault, a_id, vec![b_id])
            .await
            .expect("accept");
        // The vault's account lives on B, not as a copy.
        b.store.set_local_account(vault);
        a.store.queue_erasure(b_id, vault, NOW);

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        // B says so in a way A takes as final: nothing is acknowledged, nothing stays queued.
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            0
        );
        assert!(
            a.store
                .pending_erasures(b_id)
                .await
                .expect("pending")
                .is_empty()
        );
        // And B still holds the vault.
        assert!(b.store.get_vault(vault).await.expect("get").is_some());

        // A vault B holds nothing of is acknowledged, as before.
        let elsewhere = Owner::User(UserId::random());
        a.store.queue_erasure(b_id, elsewhere, NOW);
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            1
        );
    }

    #[tokio::test]
    async fn an_offer_is_no_ground_for_an_erasure_but_an_accepted_vault_is() {
        use crate::extra::StoredOffer;
        use crate::ports::ReplicaStore as _;
        use crate::testing::draft;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let b = Replica::new(MemoryStore::new(b_id), Arc::new(ib.clone()));
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        // B holds items of a vault it never accepted, with a declined offer of A on file.
        let vault = Owner::User(UserId::random());
        b.store
            .put(draft(ItemId::random(), vault, None, 1, 1_000))
            .expect("an item");
        b.store
            .put_offer(&StoredOffer {
                vault,
                home: a_id,
                epoch: 1,
                replicas: vec![b_id],
                state: OfferState::Declined,
                received_at: NOW,
            })
            .await
            .expect("offer");
        b.receive_erasure(a_id, vault).await.expect("acknowledged");
        assert_eq!(
            b.store.leaves(vault).await.expect("leaves").len(),
            1,
            "an offer on file erased nothing"
        );

        // Once the admin accepted the vault, a peer that isn't its home may not erase it, and its
        // home may.
        b.accept_vault(vault, a_id, vec![b_id])
            .await
            .expect("accept");
        let other = identity(3, NOW, &Suite::IMPLEMENTED);
        b.pin_peer(&other.descriptor, NOW).await.expect("pin");
        assert!(b.receive_erasure(other.server, vault).await.is_err());
        assert_eq!(b.store.leaves(vault).await.expect("leaves").len(), 1);
        b.receive_erasure(a_id, vault).await.expect("erased");
        assert!(b.store.leaves(vault).await.expect("leaves").is_empty());
    }

    /// A home `a` and a replica `b` that accepted `vault`, with `a` holding it as federated to `b`.
    async fn copied() -> (Replica<MemoryStore>, Replica<MemoryStore>, Owner) {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Replica::new(MemoryStore::new(a_id), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(b_id), Arc::new(ib.clone()));
        a.pin_peer(&ib.descriptor, NOW).await.expect("pin");
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        a.store
            .put_vault(&VaultFederation::federated(vault, a_id, vec![b_id]))
            .await
            .expect("settings");
        b.accept_vault(vault, a_id, vec![b_id])
            .await
            .expect("accept");
        (a, b, vault)
    }

    /// `a` stops copying `vault`: the change an admin makes.
    async fn stop_copying(a: &Replica<MemoryStore>, vault: Owner) {
        let held = a.store.get_vault(vault).await.expect("get").expect("held");
        let mut next = held.clone();
        next.replicas.clear();
        next.policy = Policy::Local;
        assert!(
            a.store
                .replace_vault(Some(&held), &next)
                .await
                .expect("saved")
        );
    }

    #[tokio::test]
    async fn a_server_left_out_of_a_vault_removes_its_copy() {
        use crate::ports::ReplicaStore as _;
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        b.store
            .put(draft(ItemId::random(), vault, None, 1, 1_000))
            .expect("an item");
        stop_copying(&a, vault).await;
        assert_eq!(
            a.store.pending_erasures(b_id).await.expect("queued").len(),
            1
        );

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            1
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_none());
        assert!(b.store.leaves(vault).await.expect("leaves").is_empty());
        assert!(
            a.store
                .pending_erasures(b_id)
                .await
                .expect("pending")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_withdrawn_offer_can_no_longer_be_accepted() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (a_id, b_id) = (ia.server, ib.server);
        let a = Replica::new(MemoryStore::new(a_id), Arc::new(ia.clone()));
        let b = Replica::new(MemoryStore::new(b_id), Arc::new(ib.clone()));
        b.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        a.store
            .put_vault(&VaultFederation::federated(vault, a_id, vec![b_id]))
            .await
            .expect("settings");
        b.receive_offer(a_id, vault, a_id, 1, &[b_id], NOW)
            .await
            .expect("offered");
        stop_copying(&a, vault).await;

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        a.forward_erasures(&mut channel, b_id)
            .await
            .expect("a visit");
        assert!(b.store.offer(vault).await.expect("a read").is_none());
    }

    #[tokio::test]
    async fn only_the_home_takes_a_copy_back() {
        let (a, b, vault) = copied().await;
        let other = identity(3, NOW, &Suite::IMPLEMENTED);
        b.pin_peer(&other.descriptor, NOW).await.expect("pin");
        // A server that isn't the vault's home can't name itself in a withdrawal of it.
        let answer = b
            .serve(
                other.server,
                &Request::Offer {
                    vault,
                    home: other.server,
                    epoch: 9,
                    replicas: Vec::new(),
                },
                NOW,
            )
            .await
            .response;
        assert!(
            matches!(
                answer,
                Response::OfferStatus {
                    state: OfferState::Declined,
                    ..
                }
            ),
            "{answer:?}"
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
        // Nor in the home's name.
        let answer = b
            .serve(
                other.server,
                &Request::Offer {
                    vault,
                    home: a.server_id(),
                    epoch: 9,
                    replicas: Vec::new(),
                },
                NOW,
            )
            .await
            .response;
        assert!(matches!(answer, Response::Error { .. }), "{answer:?}");
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
    }

    #[tokio::test]
    async fn a_copy_that_calls_itself_home_is_kept_and_both_sides_know() {
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        // B made itself the home while A was not looking.
        let held = b.store.get_vault(vault).await.expect("get").expect("held");
        let mut promoted = held.clone();
        promoted.home = b_id;
        promoted.epoch = 2;
        promoted.replicas = vec![a_id];
        promoted.home_history.push((1, a_id));
        b.store.put_vault(&promoted).await.expect("settings");
        stop_copying(&a, vault).await;

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            0
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
        assert_eq!(a.kept_by(b_id, vault), Some(Kept::Home));
        assert_eq!(b.stopped_copying(vault), vec![a_id]);
        assert_eq!(
            a.store.pending_erasures(b_id).await.expect("pending").len(),
            1
        );
    }

    #[tokio::test]
    async fn a_server_copied_to_again_is_not_told_to_remove_anything() {
        let (a, b, vault) = copied().await;
        let b_id = b.server_id();
        stop_copying(&a, vault).await;
        let held = a.store.get_vault(vault).await.expect("get").expect("held");
        let mut next = held.clone();
        next.policy = Policy::Federated;
        next.replicas = vec![b_id];
        assert!(
            a.store
                .replace_vault(Some(&held), &next)
                .await
                .expect("saved")
        );
        assert!(
            a.store
                .pending_erasures(b_id)
                .await
                .expect("pending")
                .is_empty()
        );
    }
}
