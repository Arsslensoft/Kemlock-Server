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
//!
//! The copy may be the only place a change is, so the home first takes what the server holds
//! ([`Replica::take_back`]), and the server keeps its copy while it holds anything the home has
//! not taken, or a Send made there.

use crate::error::{FedError, Result};
use crate::extra::{PendingErasure, VaultErased, Withdrawal};
use crate::home::Policy;
use crate::message::{MAX_PAGES_PER_VISIT, OfferState, Request, Response};
use crate::notes::Kept;
use crate::ports::PeerState;
use crate::replicate::{Channel, FedStore, NOT_IN_SET, Replica};
use crate::sendsync::MAX_SEND_ENTRIES;
use kemlock_domain::{Owner, ServerId};

use crate::blobs::MAX_FETCH;
use crate::job::VISIT_DEADLINE;
use kemlock_app::ports::StoreError;
use std::time::Instant;

/// How far taking a copy back from a peer got.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Taken {
    /// Everything it holds is here.
    All,
    /// Something is only there.
    Not,
    /// The time ran out: the next try goes on from here.
    Later,
    /// It holds a file larger than this server takes.
    TooLarge,
    /// This hour's bytes of files from it are used up: it goes on later.
    Paused,
}

/// What a replica answers when the vault's account lives on it (it is not a copy), so that no
/// peer, whoever it has become, can have a local account's vault erased. It is final: the home
/// stops asking, as it would after an acknowledgement, and logs it.
pub const ERASE_LOCAL_ACCOUNT: &str = "this server holds that vault's account itself";

/// What a server that calls itself a vault's home answers a former home that asks it to remove
/// its copy. The asker reads it back, so both say the same words.
pub const HOME_IS_HERE: &str = "this server is the vault's home now";

/// What a replica answers a withdrawal that a later promotion replaced.
const HOME_MOVED: &str = "the vault has had another home since";

/// What a replica answers while it holds changes the home has not taken.
pub const NOT_TAKEN: &str = "this server holds changes the home has not taken";

/// What a replica answers while it holds Sends made on it, which no other server has.
pub const SENDS_HERE: &str = "this server holds Sends that were made here";

/// What a queued entry asks of a peer.
#[derive(PartialEq, Eq)]
enum Owed {
    /// The vault is gone here: delete it.
    Erase,
    /// The vault is held here and the peer is not one of its servers any more.
    Withdraw { epoch: u64 },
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
                self.notes().stopped.insert((peer, vault), Kept::Home);
                return Err(FedError::Refused(HOME_IS_HERE));
            }
            return Ok(());
        }
        if epoch < held.epoch {
            return Err(FedError::Refused(HOME_MOVED));
        }
        // What the home holds: what was pulled from it, and what it said it holds when it pulled
        // here. After a cancel its pulls pass over versions it never got, so they prove nothing.
        let mut has = self.store.peer_cursor(peer, vault).await?;
        if self.store.withheld(peer, vault).await?.is_none()
            && let Some(taken) = self.notes().taken.get(&(peer, vault))
        {
            has.merge(taken);
        }
        let done = self
            .store
            .withdraw_vault(vault, peer, held.epoch, &has)
            .await?;
        let (kept, why) = match done {
            Withdrawal::Erased(erased) => {
                self.notes().stopped.remove(&(peer, vault));
                return self.after_withdrawal(peer, vault, erased).await;
            }
            Withdrawal::OwnAccount => (Kept::OwnAccount, ERASE_LOCAL_ACCOUNT),
            Withdrawal::Untaken => (Kept::Unsynced, NOT_TAKEN),
            Withdrawal::Sends => (Kept::Sends, SENDS_HERE),
            // A promotion got in between: nothing was deleted.
            Withdrawal::Moved => return Err(FedError::Refused(HOME_MOVED)),
        };
        self.notes().stopped.insert((peer, vault), kept);
        Err(FedError::Refused(why))
    }

    async fn after_withdrawal(
        &self,
        peer: ServerId,
        vault: Owner,
        erased: VaultErased,
    ) -> Result<()> {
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
            }
        } else {
            // Another server is the home by now: said as of the last epoch this one was.
            settings
                .home_history
                .iter()
                .filter(|(_, home)| *home == me)
                .map(|(epoch, _)| *epoch)
                .max()
                .map_or(Owed::Nothing, |epoch| Owed::Withdraw { epoch })
        })
    }

    /// Takes what `peer` holds of a vault homed here, before it is asked to delete its copy:
    /// every change and every attachment. Files are fetched until `until`.
    pub(crate) async fn take_back<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
        until: Instant,
    ) -> Result<Taken> {
        let pulled = match self.pull_from(channel, peer, vault).await {
            Ok(pulled) => pulled,
            // It serves no copy of it (an offer never accepted, or a copy already gone), or it
            // no longer counts this server among the vault's servers. Either way it is asked,
            // and it decides: it deletes only for the server it holds as the home.
            Err(FedError::Remote(detail)) if detail == "unknown vault" || detail == NOT_IN_SET => {
                return Ok(Taken::All);
            }
            Err(e) => return Err(e),
        };
        if pulled.pages >= MAX_PAGES_PER_VISIT {
            return Ok(Taken::Later);
        }
        // A pull's cursor moves past what was left out; comparing finds it again every time.
        let compared = self.reconcile_from(channel, peer, vault).await?;
        if compared.fetched.refused > 0 || compared.fetched.retry > 0 {
            return Ok(Taken::Not);
        }
        // Its cursor moved since the last pull asked: asking again tells the peer what arrived.
        self.pull_from(channel, peer, vault).await?;
        self.store.set_blob_cursor(peer, vault, [0; 16]).await?;
        let files = self
            .copy_blobs(channel, peer, vault, until, MAX_FETCH, true)
            .await?;
        Ok(if files.paused {
            Taken::Paused
        } else if files.unfinished && Instant::now() >= until {
            Taken::Later
        } else if files.too_large > 0 {
            Taken::TooLarge
        } else if files.unfinished || files.deferred > 0 || files.skipped != files.gone {
            Taken::Not
        } else {
            Taken::All
        })
    }

    /// The vaults homed here that `peer` may hold a copy of: those shared with it, and those
    /// it is still to be asked to remove.
    pub(crate) async fn held_by(&self, peer: ServerId) -> Result<Vec<Owner>> {
        let me = self.server_id();
        let mut held: Vec<Owner> = self
            .store
            .list_vaults()
            .await?
            .into_iter()
            .filter(|v| v.home == me && v.policy == Policy::Federated && v.holds(peer))
            .map(|v| v.owner)
            .collect();
        for PendingErasure { vault, .. } in self.store.pending_erasures(peer).await? {
            if matches!(self.owed(peer, vault).await?, Owed::Withdraw { .. }) {
                held.push(vault);
            }
        }
        Ok(held)
    }

    /// Takes each of `vaults` back from `peer` before it is asked to delete all it holds of
    /// them, fetching files until `until`. Returns those of which something is only there.
    pub(crate) async fn take_back_all<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vaults: &[Owner],
        until: Instant,
    ) -> Vec<Owner> {
        let mut left = Vec::new();
        for &vault in vaults {
            let taken = match self.take_back(channel, peer, vault, until).await {
                Ok(Taken::All) => self.has_its_own_sends(channel, vault).await,
                other => other.map(|_| true),
            };
            match taken {
                Ok(false) => {}
                Ok(true) => left.push(vault),
                Err(e) => {
                    tracing::warn!(%peer, ?vault, error = %e, "couldn't take a vault back before unpairing");
                    left.push(vault);
                }
            }
        }
        left
    }

    /// Whether the server at the other end of `channel` lists a Send of `vault` that this one
    /// doesn't hold. It leaves out what it copied from here, so such a Send was made there.
    async fn has_its_own_sends<C: Channel>(&self, channel: &mut C, vault: Owner) -> Result<bool> {
        if !matches!(vault, Owner::User(_)) {
            return Ok(false);
        }
        let mut after = [0u8; 16];
        for _ in 0..MAX_PAGES_PER_VISIT {
            let request = Request::Sends {
                vault,
                after,
                limit: MAX_SEND_ENTRIES,
            };
            let (entries, more) = match channel.call(&request).await? {
                Response::Sends {
                    vault: listed,
                    entries,
                    more,
                } if listed == vault => (entries, more),
                // It holds no copy of the vault.
                Response::Error { detail, .. }
                    if detail == "unknown vault" || detail == NOT_IN_SET =>
                {
                    return Ok(false);
                }
                Response::Error { detail, .. } => return Err(FedError::Remote(detail)),
                _ => return Err(FedError::Malformed("an unexpected response to a Send list")),
            };
            for entry in &entries {
                if self.store.send_row(entry.id).await?.is_none() {
                    return Ok(true);
                }
            }
            match entries.last() {
                Some(last) if more && *last.id.as_bytes() > after => after = *last.id.as_bytes(),
                _ => return Ok(false),
            }
        }
        // More than can be listed: not known to be all here.
        Ok(true)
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
        let erased = self.forward_deletions(channel, peer).await?;
        let until = Instant::now() + VISIT_DEADLINE / 3;
        let (withdrawn, _) = self.forward_withdrawals(channel, peer, until).await?;
        Ok(erased + withdrawn)
    }

    /// The part of [`forward_erasures`](Self::forward_erasures) for the vaults that are gone
    /// here. It is quick: nothing is taken back.
    pub(crate) async fn forward_deletions<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
    ) -> Result<usize> {
        let mut acknowledged = 0;
        for PendingErasure {
            vault, queued_at, ..
        } in self.store.pending_erasures(peer).await?
        {
            match self.owed(peer, vault).await? {
                Owed::Erase => {}
                Owed::Withdraw { .. } => continue,
                Owed::Nothing => {
                    self.store.drop_erasure(peer, vault).await?;
                    continue;
                }
            }
            match channel.call(&Request::Erase { vault }).await? {
                Response::Ack => {
                    self.store.complete_erasure(peer, vault).await?;
                    acknowledged += 1;
                    tracing::info!(%peer, ?vault, queued_at, "a peer erased its copy of a vault");
                }
                Response::Error { detail, .. } if detail == ERASE_LOCAL_ACCOUNT => {
                    self.keeps_its_own_account(peer, vault).await?;
                }
                Response::Error { detail, .. } => {
                    tracing::warn!(%peer, ?vault, %detail, "a peer refused to erase its copy of a vault");
                }
                _ => return Err(FedError::Malformed("an unexpected response to an erasure")),
            }
        }
        Ok(acknowledged)
    }

    /// The part of [`forward_erasures`](Self::forward_erasures) for the vaults this server
    /// stopped copying to `peer`: each is taken back first, which can be long, and all of them
    /// share the time up to `until`. Returns how many copies were removed, and whether there was
    /// time for every one.
    pub(crate) async fn forward_withdrawals<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        until: Instant,
    ) -> Result<(usize, bool)> {
        self.drop_partials(None).await;
        let (mut acknowledged, mut in_time) = (0, true);
        let mut queued = self.store.pending_erasures(peer).await?;
        // From the one after the one tried last: one that takes all the time of a visit doesn't
        // keep the others waiting.
        let last = self.notes().tried.get(&peer).copied();
        if let Some(at) = last.and_then(|last| queued.iter().position(|e| e.vault == last)) {
            queued.rotate_left(at + 1);
        }
        for PendingErasure {
            vault, queued_at, ..
        } in queued
        {
            let Owed::Withdraw { epoch } = self.owed(peer, vault).await? else {
                continue;
            };
            if Instant::now() >= until {
                return Ok((acknowledged, false));
            }
            self.notes().tried.insert(peer, vault);
            let taken = match self.take_back(channel, peer, vault, until).await {
                Ok(taken) => taken,
                Err(e) => {
                    self.notes().kept.insert((peer, vault), Kept::Failed);
                    tracing::warn!(%peer, ?vault, error = %e, "couldn't take a vault back before asking a peer to delete it");
                    continue;
                }
            };
            // Taking it back can be long, and the admin may have named the server again since.
            if self.owed(peer, vault).await? != (Owed::Withdraw { epoch }) {
                continue;
            }
            if taken != Taken::All {
                in_time &= taken != Taken::Later;
                let why = match taken {
                    Taken::TooLarge => Kept::TooLarge,
                    Taken::Paused => Kept::Paused,
                    _ => Kept::Unsynced,
                };
                self.notes().kept.insert((peer, vault), why);
                tracing::info!(%peer, ?vault, "a peer holds what hasn't been taken back yet: not asked to delete");
                continue;
            }
            // It names no server: not being named is what says it, and a server that is left
            // out has no business knowing which ones stay.
            let request = Request::Offer {
                vault,
                home: self.server_id(),
                epoch,
                replicas: Vec::new(),
            };
            match channel.call(&request).await? {
                Response::OfferStatus {
                    vault: answered,
                    state: OfferState::Declined,
                } if answered == vault => {
                    self.store.complete_erasure(peer, vault).await?;
                    self.notes().kept.remove(&(peer, vault));
                    acknowledged += 1;
                    tracing::info!(%peer, ?vault, queued_at, "a peer removed a vault no longer copied to it");
                }
                Response::Error { detail, .. } if detail == ERASE_LOCAL_ACCOUNT => {
                    self.keeps_its_own_account(peer, vault).await?;
                }
                Response::Error { detail, .. } => {
                    let kept = match detail.as_str() {
                        HOME_IS_HERE => Kept::Home,
                        NOT_TAKEN => Kept::Unsynced,
                        SENDS_HERE => Kept::Sends,
                        _ => Kept::Other,
                    };
                    self.notes().kept.insert((peer, vault), kept);
                    tracing::warn!(%peer, ?vault, %detail, "a peer kept a vault no longer copied to it");
                }
                _ => return Err(FedError::Malformed("an unexpected response to an erasure")),
            }
        }
        Ok((acknowledged, in_time))
    }

    /// The peer will never delete the vault of an account that is its own, so asking again at
    /// every visit is no use: the entry is done.
    async fn keeps_its_own_account(&self, peer: ServerId, vault: Owner) -> Result<()> {
        self.store.complete_erasure(peer, vault).await?;
        self.notes().kept.remove(&(peer, vault));
        tracing::warn!(%peer, ?vault, "a peer holds that vault's account itself and keeps it: nothing stays queued");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blobs::{BlobFiles, BlobSink, SinkFut};
    use crate::extra::{ErasureOutbox, FedAdminRepo as _};
    use crate::home::{Policy, VaultFederation};
    use crate::memory::MemoryStore;
    use crate::ports::VaultRepo;
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_app::federation_view::BoxFut;
    use kemlock_app::files::BlobError;
    use kemlock_domain::{BlobId, ItemId, UserId};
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

    fn send_of(owner: UserId) -> kemlock_domain::sends::SendRecord {
        use kemlock_domain::sends::{SendId, SendKind, SendRecord};
        let made = time::OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(NOW as i64);
        SendRecord {
            id: SendId::random(),
            owner,
            kind: SendKind::Text,
            meta: vec![1; 40],
            sealed_key: vec![2; 64],
            payload: vec![3; 60],
            file: None,
            password: None,
            max_access: None,
            access_count: 0,
            hide_email: false,
            disabled: false,
            expires_at: None,
            deletion_at: made + time::Duration::days(7),
            created_at: made,
            revised_at: made,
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

    /// The link was down while people went on saving at B, and A stops copying before the two
    /// meet again: what only B holds goes to A first, and B deletes nothing until it has.
    #[tokio::test]
    async fn what_only_the_copy_holds_reaches_the_home_before_the_copy_goes() {
        use crate::extra::BlobSync as _;
        use crate::ports::ReplicaStore as _;
        use crate::sendsync::SendSync as _;
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let Owner::User(user) = vault else {
            unreachable!("a personal vault");
        };
        let saved = [ItemId::random(), ItemId::random()];
        for item in saved {
            b.store
                .put(draft(item, vault, None, 1, 1_000))
                .expect("saved at B");
        }
        let attached = kemlock_domain::Attachment {
            id: kemlock_domain::AttachmentId::random(),
            item: saved[0],
            owner: vault,
            blob: kemlock_domain::BlobId::random(),
            size: 65_680,
            status: kemlock_domain::AttachmentStatus::Ready,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        b.store
            .add_replicated_attachment(&attached)
            .await
            .expect("attached at B");
        let send = send_of(user);
        b.store.put_send(send.clone());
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
        for item in saved {
            assert!(
                !a.store
                    .export_items(vault, &[item])
                    .await
                    .expect("read")
                    .is_empty()
            );
        }
        assert!(
            a.store
                .attachment(attached.id)
                .await
                .expect("read")
                .is_some()
        );
        // The Send can't go to A, so B keeps the copy and both say why.
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
        assert_eq!(a.kept_by(b_id, vault), Some(Kept::Sends));
        assert_eq!(b.stopped_copying(vault), vec![(a_id, Kept::Sends)]);

        b.store.remove_send(send.id);
        assert!(b.store.send_row(send.id).await.expect("read").is_none());
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            1
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_none());
        for item in saved {
            assert!(
                !a.store
                    .export_items(vault, &[item])
                    .await
                    .expect("read")
                    .is_empty()
            );
            assert!(
                b.store
                    .export_items(vault, &[item])
                    .await
                    .expect("read")
                    .is_empty()
            );
        }
    }

    /// A home that asks without having taken everything (an older one, or a save that came in
    /// between) is refused.
    #[tokio::test]
    async fn a_copy_with_changes_the_home_has_not_taken_is_kept() {
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let a_id = a.server_id();
        b.store
            .put(draft(ItemId::random(), vault, None, 1, 1_000))
            .expect("saved at B");

        let answer = b
            .serve(
                a_id,
                &Request::Offer {
                    vault,
                    home: a_id,
                    epoch: 1,
                    replicas: Vec::new(),
                },
                NOW,
            )
            .await
            .response;

        assert!(
            matches!(&answer, Response::Error { detail, .. } if detail == NOT_TAKEN),
            "{answer:?}"
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
        assert_eq!(b.stopped_copying(vault), vec![(a_id, Kept::Unsynced)]);
    }

    #[tokio::test]
    async fn a_stopped_note_goes_when_the_home_copies_the_vault_here_again() {
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        b.store.set_local_account(vault);
        let offer = |replicas: Vec<ServerId>| Request::Offer {
            vault,
            home: a_id,
            epoch: 1,
            replicas,
        };
        b.serve(a_id, &offer(Vec::new()), NOW).await;
        assert_eq!(b.stopped_copying(vault), vec![(a_id, Kept::OwnAccount)]);

        b.serve(a_id, &offer(vec![b_id]), NOW).await;
        assert!(b.stopped_copying(vault).is_empty());
    }

    /// Records what was sent, and answers as `remote` does.
    struct Recording<'a> {
        remote: Direct<'a>,
        sent: Vec<Request>,
    }

    impl Channel for Recording<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            self.sent.push(request.clone());
            self.remote.call(request).await
        }
    }

    #[tokio::test]
    async fn a_withdrawal_names_no_server_and_an_own_account_answer_ends_it() {
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let held = a.store.get_vault(vault).await.expect("get").expect("held");
        let mut two = held.clone();
        two.replicas.push(ServerId::random());
        assert!(
            a.store
                .replace_vault(Some(&held), &two)
                .await
                .expect("saved")
        );
        let mut one = two.clone();
        one.replicas.retain(|r| *r != b_id);
        assert!(
            a.store
                .replace_vault(Some(&two), &one)
                .await
                .expect("saved")
        );
        b.store.set_local_account(vault);

        let mut channel = Recording {
            remote: Direct {
                remote: &b,
                caller: a_id,
            },
            sent: Vec::new(),
        };
        a.forward_erasures(&mut channel, b_id)
            .await
            .expect("a visit");

        let offered = channel.sent.iter().find_map(|r| match r {
            Request::Offer { replicas, .. } => Some(replicas.clone()),
            _ => None,
        });
        assert_eq!(offered, Some(Vec::new()));
        assert!(
            a.store
                .pending_erasures(b_id)
                .await
                .expect("read")
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_vault_copied_here_again_comes_back_with_its_settings_and_items() {
        use crate::ports::ReplicaStore as _;
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let item = ItemId::random();
        a.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("an item");
        let held = a.store.get_vault(vault).await.expect("get").expect("held");
        let mut from_a = Direct {
            remote: &a,
            caller: b_id,
        };
        b.pull(&mut from_a, a_id, vault).await.expect("copied");

        stop_copying(&a, vault).await;
        let mut to_b = Direct {
            remote: &b,
            caller: a_id,
        };
        a.forward_erasures(&mut to_b, b_id).await.expect("a visit");
        assert!(b.store.get_vault(vault).await.expect("get").is_none());

        let stopped = a.store.get_vault(vault).await.expect("get");
        assert!(
            a.store
                .replace_vault(stopped.as_ref(), &held)
                .await
                .expect("saved")
        );
        b.accept_vault(vault, a_id, vec![b_id])
            .await
            .expect("accepted again");
        let mut from_a = Direct {
            remote: &a,
            caller: b_id,
        };
        b.pull(&mut from_a, a_id, vault)
            .await
            .expect("copied again");

        let settings = b.store.get_vault(vault).await.expect("get").expect("held");
        assert_eq!((settings.home, settings.replicas), (a_id, vec![b_id]));
        assert!(
            !b.store
                .export_items(vault, &[item])
                .await
                .expect("read")
                .is_empty()
        );
        assert!(
            a.store
                .pending_erasures(b_id)
                .await
                .expect("read")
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
        assert_eq!(b.stopped_copying(vault), vec![(a_id, Kept::Home)]);
        assert_eq!(
            a.store.pending_erasures(b_id).await.expect("pending").len(),
            1
        );
    }

    /// A server that took the vault over and dropped this one serves it nothing to take back,
    /// and must still be asked, so that both consoles say there are two homes.
    #[tokio::test]
    async fn a_new_home_that_no_longer_lists_the_old_one_is_still_asked() {
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let held = b.store.get_vault(vault).await.expect("get").expect("held");
        let mut promoted = held.clone();
        promoted.home = b_id;
        promoted.epoch = 2;
        promoted.replicas = Vec::new();
        promoted.home_history.push((1, a_id));
        b.store.put_vault(&promoted).await.expect("settings");
        stop_copying(&a, vault).await;

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        a.forward_erasures(&mut channel, b_id)
            .await
            .expect("a visit");

        assert_eq!(a.kept_by(b_id, vault), Some(Kept::Home));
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

    #[tokio::test]
    async fn two_copies_stopped_at_once_are_both_taken_back_and_removed() {
        use crate::ports::ReplicaStore as _;
        use crate::testing::draft;
        let (a, b, first) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let second = Owner::User(UserId::random());
        a.store
            .put_vault(&VaultFederation::federated(second, a_id, vec![b_id]))
            .await
            .expect("settings");
        b.accept_vault(second, a_id, vec![b_id])
            .await
            .expect("accept");
        let saved = [(first, ItemId::random()), (second, ItemId::random())];
        for (vault, item) in saved {
            b.store
                .put(draft(item, vault, None, 1, 1_000))
                .expect("saved at B");
            stop_copying(&a, vault).await;
        }

        let mut channel = Direct {
            remote: &b,
            caller: a_id,
        };
        assert_eq!(
            a.forward_erasures(&mut channel, b_id)
                .await
                .expect("a visit"),
            2
        );

        for (vault, item) in saved {
            assert!(
                !a.store
                    .export_items(vault, &[item])
                    .await
                    .expect("read")
                    .is_empty()
            );
            assert!(b.store.get_vault(vault).await.expect("get").is_none());
        }
    }

    /// The admin names the server again while its copy is still coming back.
    #[tokio::test]
    async fn a_server_named_again_during_a_take_back_keeps_its_copy() {
        struct NamesItAgain<'a> {
            a: &'a Replica<MemoryStore>,
            to_b: Direct<'a>,
            before: VaultFederation,
            asked: Vec<Request>,
        }
        impl Channel for NamesItAgain<'_> {
            async fn call(&mut self, request: &Request) -> Result<Response> {
                if matches!(request, Request::Pull { .. }) {
                    let held = self.a.store.get_vault(self.before.owner).await?;
                    self.a
                        .store
                        .replace_vault(held.as_ref(), &self.before)
                        .await?;
                }
                self.asked.push(request.clone());
                self.to_b.call(request).await
            }
        }
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let before = a.store.get_vault(vault).await.expect("get").expect("held");
        stop_copying(&a, vault).await;
        let mut channel = NamesItAgain {
            a: &a,
            to_b: Direct {
                remote: &b,
                caller: a_id,
            },
            before,
            asked: Vec::new(),
        };

        a.forward_erasures(&mut channel, b_id)
            .await
            .expect("a visit");

        assert!(
            !channel
                .asked
                .iter()
                .any(|r| matches!(r, Request::Offer { .. }))
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
        assert_eq!(a.kept_by(b_id, vault), None);
    }

    /// Attachment files kept in memory, written piece by piece.
    #[derive(Clone, Default)]
    struct Disk(Arc<std::sync::Mutex<std::collections::HashMap<BlobId, Vec<u8>>>>);

    struct Writing(Disk, BlobId, Vec<u8>);

    impl BlobSink for Writing {
        fn write(&mut self, chunk: Vec<u8>) -> BoxFut<'_, std::result::Result<(), BlobError>> {
            self.2.extend_from_slice(&chunk);
            Box::pin(async { Ok(()) })
        }

        fn finish(self: Box<Self>) -> BoxFut<'static, std::result::Result<(), BlobError>> {
            let Writing(disk, blob, data) = *self;
            disk.0.lock().expect("disk").insert(blob, data);
            Box::pin(async { Ok(()) })
        }

        fn abort(self: Box<Self>) -> BoxFut<'static, ()> {
            Box::pin(async {})
        }
    }

    impl BlobFiles for Disk {
        fn read_chunk(
            &self,
            blob: BlobId,
            offset: u64,
            len: u32,
        ) -> BoxFut<'_, std::result::Result<(u64, Vec<u8>), BlobError>> {
            let held = self.0.lock().expect("disk").get(&blob).cloned();
            Box::pin(async move {
                let data = held.ok_or(BlobError::NotFound)?;
                let from = (offset as usize).min(data.len());
                let to = (from + len as usize).min(data.len());
                Ok((data.len() as u64, data[from..to].to_vec()))
            })
        }

        fn has(&self, blob: BlobId) -> BoxFut<'_, std::result::Result<bool, BlobError>> {
            let held = self.0.lock().expect("disk").contains_key(&blob);
            Box::pin(async move { Ok(held) })
        }

        fn store(
            &self,
            blob: BlobId,
            data: Vec<u8>,
        ) -> BoxFut<'_, std::result::Result<(), BlobError>> {
            self.0.lock().expect("disk").insert(blob, data);
            Box::pin(async { Ok(()) })
        }

        fn sink(&self, blob: BlobId, _size: u64) -> SinkFut<'_> {
            let writing = Writing(self.clone(), blob, Vec::new());
            Box::pin(async move { Ok(Some(Box::new(writing) as Box<dyn BlobSink>)) })
        }
    }

    /// A line so slow that the time is up after one piece of a file.
    struct SlowLine<'a> {
        to: Direct<'a>,
        pieces: Vec<u64>,
    }

    impl Channel for SlowLine<'_> {
        async fn call(&mut self, request: &Request) -> Result<Response> {
            if let Request::Blob { offset, .. } = request {
                self.pieces.push(*offset);
                tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            }
            self.to.call(request).await
        }
    }

    #[tokio::test]
    async fn a_large_file_comes_back_over_several_visits() {
        use crate::extra::BlobSync as _;
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let (a_id, b_id) = (a.server_id(), b.server_id());
        let (on_a, on_b) = (Disk::default(), Disk::default());
        let a = a.with_blob_files(Arc::new(on_a.clone()));
        let b = b.with_blob_files(Arc::new(on_b.clone()));
        let item = ItemId::random();
        b.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("saved at B");
        let chunk = u64::from(crate::message::MAX_CHUNK);
        let data = vec![7u8; (2 * chunk + 100) as usize];
        let attached = kemlock_domain::Attachment {
            id: kemlock_domain::AttachmentId::random(),
            item,
            owner: vault,
            blob: BlobId::random(),
            size: data.len() as u64,
            status: kemlock_domain::AttachmentStatus::Ready,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        b.store
            .add_replicated_attachment(&attached)
            .await
            .expect("attached at B");
        on_b.0
            .lock()
            .expect("disk")
            .insert(attached.blob, data.clone());
        stop_copying(&a, vault).await;

        let mut line = SlowLine {
            to: Direct {
                remote: &b,
                caller: a_id,
            },
            pieces: Vec::new(),
        };
        let mut visits = Vec::new();
        for _ in 0..3 {
            let until = Instant::now() + std::time::Duration::from_millis(400);
            visits.push(
                a.forward_withdrawals(&mut line, b_id, until)
                    .await
                    .expect("a visit"),
            );
        }

        assert_eq!(line.pieces, [0, chunk, 2 * chunk]);
        assert_eq!(visits, [(0, false), (0, false), (1, true)]);
        assert_eq!(
            on_a.0.lock().expect("disk").get(&attached.blob),
            Some(&data)
        );
        assert!(b.store.get_vault(vault).await.expect("get").is_none());
    }

    /// A file of `size` bytes of `item` that `b` lists, with its bytes on `disk` where given.
    async fn attached(
        b: &Replica<MemoryStore>,
        vault: Owner,
        item: ItemId,
        size: usize,
        disk: Option<&Disk>,
    ) -> BlobId {
        use crate::extra::BlobSync as _;
        let attachment = kemlock_domain::Attachment {
            id: kemlock_domain::AttachmentId::random(),
            item,
            owner: vault,
            blob: BlobId::random(),
            size: size as u64,
            status: kemlock_domain::AttachmentStatus::Ready,
            created_at: time::OffsetDateTime::UNIX_EPOCH,
        };
        b.store
            .add_replicated_attachment(&attachment)
            .await
            .expect("attached");
        if let Some(disk) = disk {
            disk.0
                .lock()
                .expect("disk")
                .insert(attachment.blob, vec![7; size]);
        }
        attachment.blob
    }

    /// A vault copied to `b` and saved to there, with a disk on each side.
    async fn saved_at_the_copy() -> (
        Replica<MemoryStore>,
        Replica<MemoryStore>,
        Owner,
        ItemId,
        Disk,
        Disk,
    ) {
        use crate::testing::draft;
        let (a, b, vault) = copied().await;
        let (on_a, on_b) = (Disk::default(), Disk::default());
        let a = a.with_blob_files(Arc::new(on_a.clone()));
        let b = b.with_blob_files(Arc::new(on_b.clone()));
        let item = ItemId::random();
        b.store
            .put(draft(item, vault, None, 1, 1_000))
            .expect("saved at B");
        (a, b, vault, item, on_a, on_b)
    }

    async fn visit(a: &Replica<MemoryStore>, b: &Replica<MemoryStore>) -> (usize, bool) {
        let mut channel = Direct {
            remote: b,
            caller: a.server_id(),
        };
        let until = Instant::now() + std::time::Duration::from_secs(60);
        a.forward_withdrawals(&mut channel, b.server_id(), until)
            .await
            .expect("a visit")
    }

    /// A file uploaded at a third server has a row at B and no bytes there.
    #[tokio::test]
    async fn a_file_the_copy_lists_and_does_not_hold_is_not_waited_for() {
        let (a, b, vault, item, _, _) = saved_at_the_copy().await;
        attached(&b, vault, item, 200, None).await;
        stop_copying(&a, vault).await;

        assert_eq!(visit(&a, &b).await, (1, true));
        assert!(b.store.get_vault(vault).await.expect("get").is_none());
    }

    #[tokio::test]
    async fn a_file_over_this_servers_limit_is_not_taken_back() {
        let (a, b, vault, item, on_a, on_b) = saved_at_the_copy().await;
        let a = a.with_largest_file(|| 100);
        attached(&b, vault, item, 200, Some(&on_b)).await;
        stop_copying(&a, vault).await;

        assert_eq!(visit(&a, &b).await, (0, true));
        assert_eq!(a.kept_by(b.server_id(), vault), Some(Kept::TooLarge));
        assert!(on_a.0.lock().expect("disk").is_empty());
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
    }

    /// Visit after visit, a server gives no more bytes than an hour's share.
    #[tokio::test]
    async fn a_take_back_stops_at_the_hours_share_of_bytes() {
        let (a, b, vault, item, on_a, on_b) = saved_at_the_copy().await;
        let a = a.with_take_back_budget(300);
        for _ in 0..3 {
            attached(&b, vault, item, 200, Some(&on_b)).await;
        }
        stop_copying(&a, vault).await;

        for _ in 0..2 {
            assert_eq!(visit(&a, &b).await, (0, true));
            assert_eq!(a.kept_by(b.server_id(), vault), Some(Kept::Paused));
            assert_eq!(on_a.0.lock().expect("disk").len(), 1);
        }
        assert!(b.store.get_vault(vault).await.expect("get").is_some());
    }
}
