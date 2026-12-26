//! A replica holds a vault only after its own admin accepts it, and the home makes its members'
//! accounts follow the vault.
//!
//! - **Offers.** A vault's home offers it to each replica it names ([`Request::Offer`]). The
//!   replica keeps the offer until its admin accepts or declines; only an accepted vault is
//!   federated here and replicated from the peers. The home asks again at each session, so an
//!   admin's later answer reaches it, and an accepted vault learns a new replica order.
//! - **Member accounts.** The home publishes each member's account as a home record
//!   ([`crate::members`]); a replica applies the records its pull stored as applied.

use crate::error::{FedError, Result};
use crate::extra::{AccountStanding, MemberApply, OfferWrite, StoredOffer};
use crate::home::{HomeRecord, Policy, VaultFederation};
use crate::members::{self, Inherited, MemberAccount, SignedOut};
use crate::message::{OfferState, Request, Response};
use crate::ports::{PeerState, StoredHomeRecord};
use crate::publish::{entity_key, whole_records};
use crate::replicate::{Channel, FedStore, Replica};
use crate::spaces::SpaceRecord;
use kemlock_domain::spaces::MemberState;
use kemlock_domain::{Owner, ServerId, UserId};
use std::collections::HashMap;

const OFFER_CHANGED: &str = "the offer changed since it was read: look again";
/// A peer offered the personal vault of an account this server kept when that peer stopped
/// sharing it.
pub const ACCOUNT_KEPT_HERE: &str = "this server keeps that account as its own since it was last shared, so it doesn't take its personal vault";

/// What an admin was shown of an offer before accepting it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfferTerms {
    pub home: ServerId,
    pub epoch: u64,
    pub replicas: Vec<ServerId>,
}

impl OfferTerms {
    /// Whether the stored offer still says this. An accepted one keeps the set the vault was given,
    /// which holds the servers offered and may hold more.
    fn matches(&self, offer: &StoredOffer) -> bool {
        self.home == offer.home
            && self.epoch == offer.epoch
            && if offer.state == OfferState::Accepted {
                self.replicas.iter().all(|r| offer.replicas.contains(r))
            } else {
                self.replicas == offer.replicas
            }
    }
}

/// The most offers (not yet accepted) this server keeps from one peer. A paired peer can offer any
/// vault id it likes; past this its offers are answered as before and not kept, so it can't fill the
/// table, or the admin's list, with them.
pub const MAX_OFFERS_PER_PEER: usize = 256;

/// Whether the account's bundle parses and carries a valid signature of its own `sig1` key.
fn bundle_is_signed(account: &MemberAccount) -> bool {
    kemlock_crypto::bundle::Bundle::from_bytes(&account.public_bundle)
        .and_then(|bundle| bundle.verify_self_signature(&account.bundle_signature))
        .is_ok()
}

/// Whether every past bundle of the account is the account's own, at the key version it says, below
/// the current one, in ascending order, and carries a valid signature of its own `sig1` key: a copy
/// is the only place a replica learns what a write signed before a key replacement is checked
/// against, so each is held to what a registered bundle is.
fn past_bundles_are_signed(account: &MemberAccount) -> bool {
    let mut last = 0;
    account.past_bundles.iter().all(|past| {
        let ordered = past.key_version > last && past.key_version < account.key_version;
        last = past.key_version;
        ordered
            && kemlock_crypto::bundle::Bundle::from_bytes(&past.public_bundle).is_ok_and(|bundle| {
                bundle.account_id == *account.id.as_bytes()
                    && bundle.key_version == past.key_version
                    && bundle.verify_self_signature(&past.bundle_signature).is_ok()
            })
    })
}

/// Whether the latest `member-account` record of `user` among `records` was made before the first
/// `space-member` record of the same user: the order a home used before replicas needed the member
/// first.
fn account_predates_member(records: &[StoredHomeRecord], user: UserId) -> bool {
    let key = user.0.as_bytes().to_vec();
    let indexes = |kind: &str| -> Vec<u64> {
        records
            .iter()
            .filter(|r| r.record.kind == kind)
            .filter(|r| entity_key(&r.record.payload).as_deref() == Some(key.as_slice()))
            .map(|r| r.record.index)
            .collect()
    };
    match (
        indexes(members::KIND)
            .into_iter()
            .chain(indexes(members::HEIR_KIND))
            .max(),
        indexes(crate::spaces::KIND_MEMBER).into_iter().min(),
    ) {
        (Some(account), Some(member)) => account < member,
        _ => false,
    }
}

/// The account `record` carries in a `member-account` record, or in a `member-heir` one.
fn carried_account(record: &HomeRecord) -> Option<MemberAccount> {
    match record.kind.as_str() {
        members::KIND => MemberAccount::from_payload(&record.payload).ok(),
        members::HEIR_KIND => Inherited::from_payload(&record.payload)
            .ok()
            .map(|heir| heir.account),
        _ => None,
    }
}

/// Of a space's records about one user, in index order: the newest account record, and the
/// signed-out lists that still say something. A list `home`, the space's home now, signed always
/// does. One a former home signed is overtaken by an account record made after it, which names
/// the devices the account had then.
pub(crate) fn about_member<'a>(
    records: impl Iterator<Item = &'a HomeRecord>,
    home: ServerId,
) -> (Option<&'a HomeRecord>, Vec<&'a HomeRecord>) {
    let mut account: Option<&HomeRecord> = None;
    let mut signed_out = Vec::new();
    for record in records {
        match record.kind.as_str() {
            members::KIND | members::HEIR_KIND => account = Some(record),
            members::SIGNED_OUT_KIND => signed_out.push(record),
            _ => {}
        }
    }
    if let Some(account) = account {
        signed_out.retain(|list| list.signer == home || list.index > account.index);
    }
    (account, signed_out)
}

/// Whether `records`, a space's own, hold the word of `server` itself that `account` is its
/// member's: a `member-account` record it signed with the same sealed keys. No other server can
/// make that up, and whoever has the word was told those keys by it.
fn told_by(records: &[HomeRecord], server: ServerId, account: &MemberAccount) -> bool {
    records
        .iter()
        .filter(|r| r.signer == server && r.kind == members::KIND)
        .filter_map(carried_account)
        .any(|said| {
            said.id == account.id && said.sealed_private_keys == account.sealed_private_keys
        })
}

impl<S: FedStore> Replica<S> {
    /// Handles an offer from `peer`, which must be the vault's home: remembers it for the admin, or
    /// says where it stands.
    pub(crate) async fn receive_offer(
        &self,
        peer: ServerId,
        vault: Owner,
        home: ServerId,
        epoch: u64,
        replicas: &[ServerId],
        now: u64,
    ) -> Result<OfferState> {
        let paired = self
            .store
            .get_peer(peer)
            .await?
            .is_some_and(|p| p.state == PeerState::Paired);
        if !paired {
            return Err(FedError::UnknownPeer);
        }
        let me = self.server_id();
        if peer != home {
            return Err(FedError::Refused("only a vault's home offers it"));
        }
        // A home that names its vault's servers and leaves this one out stopped copying here.
        if epoch != 0 && !replicas.contains(&me) && !replicas.contains(&home) {
            self.receive_withdrawal(peer, vault, epoch).await?;
            return Ok(OfferState::Declined);
        }
        if epoch == 0 || !replicas.contains(&me) || replicas.contains(&home) {
            return Err(FedError::Refused(
                "the offer does not name this server as a replica",
            ));
        }
        // The home copies it here again: what was noted when it stopped no longer holds.
        self.notes().stopped.remove(&(peer, vault));
        self.notes().unshared.remove(&(peer, vault));
        if let Some(held) = self.store.get_vault(vault).await? {
            if held.policy == Policy::Federated && held.home == home && held.epoch == epoch {
                // What the home took away goes at once: fewer servers hold the vault. A server
                // this server's admin never accepted waits for the admin, as an offer does: the
                // home can't add servers to the vault here by itself, since a server of the set
                // is trusted with the vault's changes and keys. The vault goes on under the
                // servers that were accepted and are still told, in the order the home gives.
                let kept: Vec<ServerId> = replicas
                    .iter()
                    .copied()
                    .filter(|r| held.replicas.contains(r))
                    .collect();
                if kept != held.replicas {
                    let mut next = held.clone();
                    next.replicas = kept.clone();
                    self.write_over(&held, &next).await?;
                }
                if replicas.iter().any(|r| !held.replicas.contains(r)) {
                    // Raised again, in place of one that was waiting for a set the home has since
                    // changed.
                    self.hold_set_change(vault, home, epoch, replicas, now)
                        .await?;
                } else {
                    self.settle_set_change(vault, home, &kept).await?;
                }
                return Ok(OfferState::Accepted);
            }
            // Held under another home or epoch. Said apart from "nobody asked about this", an
            // answer would tell a paired server that this vault is federated here.
            tracing::info!(%peer, "ignored an offer of a vault this server holds under another home");
            return Ok(OfferState::Pending);
        }
        if self.store.owns_vault(vault).await? {
            // This server kept the account when this peer stopped sharing it. The peer knows the
            // account was here, so it can be told why.
            if let Owner::User(user) = vault
                && self.store.kept_from(user).await? == Some(peer)
            {
                return Err(FedError::Refused(ACCOUNT_KEPT_HERE));
            }
            // The vault's account or space lives here. Said apart from an offer that waits for the
            // admin, "refused" would tell a paired server that this id exists here; the answer is
            // the same, and nothing is kept.
            tracing::info!(%peer, "ignored an offer of a vault that lives on this server");
            return Ok(OfferState::Pending);
        }
        match self.store.offer(vault).await? {
            // Another server's offer waits for the admin. It stays: replaced, the admin could
            // accept this one in its place. Declined, it makes way.
            Some(existing) if existing.home != home && existing.state == OfferState::Pending => {
                tracing::warn!(%peer, "ignored an offer of a vault another server has offered and the admin has not answered");
                Ok(OfferState::Pending)
            }
            Some(mut existing) if existing.home == home => {
                if existing.state == OfferState::Pending
                    && (existing.epoch != epoch || existing.replicas != replicas)
                {
                    existing.epoch = epoch;
                    existing.replicas = replicas.to_vec();
                    self.store.put_offer(&existing).await?;
                }
                Ok(existing.state)
            }
            _ => {
                let kept = self
                    .store
                    .list_offers()
                    .await?
                    .iter()
                    .filter(|o| o.home == home && o.state != OfferState::Accepted)
                    .count();
                if kept >= MAX_OFFERS_PER_PEER {
                    tracing::warn!(%peer, "a peer has more offers waiting than this server keeps: not kept");
                    return Ok(OfferState::Pending);
                }
                self.store
                    .put_offer(&StoredOffer {
                        vault,
                        home,
                        epoch,
                        replicas: replicas.to_vec(),
                        state: OfferState::Pending,
                        received_at: now,
                    })
                    .await?;
                Ok(OfferState::Pending)
            }
        }
    }

    /// Keeps a home's offer of a bigger set for a vault this server already holds, for the admin
    /// (it shows with the other offers, and accepting it adds the servers). One the admin already
    /// declined, or that is already waiting, is not raised again.
    async fn hold_set_change(
        &self,
        vault: Owner,
        home: ServerId,
        epoch: u64,
        replicas: &[ServerId],
        now: u64,
    ) -> Result<()> {
        if let Some(offer) = self.store.offer(vault).await?
            && offer.home == home
            && offer.epoch == epoch
            && offer.replicas == replicas
            && offer.state != OfferState::Accepted
        {
            return Ok(());
        }
        tracing::warn!(%home, ?vault, "the home offered servers this server's admin hasn't accepted: held for the admin");
        self.store
            .put_offer(&StoredOffer {
                vault,
                home,
                epoch,
                replicas: replicas.to_vec(),
                state: OfferState::Pending,
                received_at: now,
            })
            .await?;
        Ok(())
    }

    /// The home no longer offers servers this server's admin hasn't accepted: an offer that was
    /// waiting for them is not waiting any more, and the offer of this vault is as accepted, for
    /// the set it holds now.
    async fn settle_set_change(
        &self,
        vault: Owner,
        home: ServerId,
        replicas: &[ServerId],
    ) -> Result<()> {
        let Some(mut offer) = self.store.offer(vault).await? else {
            return Ok(());
        };
        if offer.home != home || (offer.state == OfferState::Accepted && offer.replicas == replicas)
        {
            return Ok(());
        }
        offer.state = OfferState::Accepted;
        offer.replicas = replicas.to_vec();
        self.store.put_offer(&offer).await?;
        Ok(())
    }

    /// Settles the vault's offer once a promotion has moved its home: whatever an earlier home
    /// asked is not asked any more.
    pub(crate) async fn retire_offer(&self, next: &VaultFederation) -> Result<()> {
        let Some(offer) = self.store.offer(next.owner).await? else {
            return Ok(());
        };
        self.store
            .put_offer(&StoredOffer {
                home: next.home,
                epoch: next.epoch,
                replicas: next.replicas.clone(),
                state: OfferState::Accepted,
                ..offer
            })
            .await?;
        Ok(())
    }

    /// The admin accepts the offered vault: this server now holds it as a replica. An account that
    /// already lives here as a copy from another server is not taken over this way: see
    /// [`accept_offer_rehoming`](Self::accept_offer_rehoming).
    pub async fn accept_offer(&self, vault: Owner) -> Result<VaultFederation> {
        self.accept_offer_rehoming(vault, false).await
    }

    /// [`accept_offer`](Self::accept_offer), where `rehome` says the admin knows the personal
    /// vault's account is a copy that came from another server, and means to make the offering
    /// server its home instead. Without it the offer of such a vault is refused: otherwise one
    /// acceptance of what looks like a new vault would hand a peer an account another peer owns.
    pub async fn accept_offer_rehoming(
        &self,
        vault: Owner,
        rehome: bool,
    ) -> Result<VaultFederation> {
        self.accept_read_offer(vault, rehome, None).await
    }

    /// [`accept_offer_rehoming`](Self::accept_offer_rehoming) for the offer as the admin read it:
    /// refused when the stored one says something else by now.
    pub async fn accept_offer_as_seen(
        &self,
        vault: Owner,
        rehome: bool,
        seen: &OfferTerms,
    ) -> Result<VaultFederation> {
        self.accept_read_offer(vault, rehome, Some(seen)).await
    }

    async fn accept_read_offer(
        &self,
        vault: Owner,
        rehome: bool,
        seen: Option<&OfferTerms>,
    ) -> Result<VaultFederation> {
        let offer = self
            .store
            .offer(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        if seen.is_some_and(|seen| !seen.matches(&offer)) {
            return Err(FedError::Refused(OFFER_CHANGED));
        }
        if offer.state == OfferState::Accepted {
            return self
                .store
                .get_vault(vault)
                .await?
                .ok_or(FedError::UnknownVault);
        }
        if let Owner::User(user) = vault
            && !rehome
            && let AccountStanding::Copy(from) = self.store.account_standing(user).await?
            && from != offer.home
        {
            return Err(FedError::CopyFromAnotherServer);
        }
        let current = self.store.get_vault(vault).await?;
        // A request left over from before a change of home must not put the old one back.
        if current.as_ref().is_some_and(|held| {
            held.supersedes(&VaultFederation {
                epoch: offer.epoch,
                ..VaultFederation::federated(vault, offer.home, Vec::new())
            })
        }) {
            return Err(FedError::Refused(
                "the vault has had another home since this was asked",
            ));
        }
        let held = current.filter(|v| {
            v.policy == Policy::Federated && v.home == offer.home && v.epoch == offer.epoch
        });
        let federation = match held {
            // A bigger set offered for a vault already held: its servers are added to the ones
            // held now, which the home may have taken some of away from since it made the offer.
            Some(mut held) => {
                for server in &offer.replicas {
                    if !held.replicas.contains(server) {
                        held.replicas.push(*server);
                    }
                }
                held
            }
            None => VaultFederation {
                epoch: offer.epoch,
                ..VaultFederation::federated(vault, offer.home, offer.replicas.clone())
            },
        };
        if !federation.holds(self.server_id()) {
            return Err(FedError::Refused("this server is not in the vault's set"));
        }
        let accepted = StoredOffer {
            state: OfferState::Accepted,
            replicas: federation.replicas.clone(),
            ..offer.clone()
        };
        // Written only while the offer still reads as it did: another can arrive at any moment.
        match self
            .store
            .accept_stored_offer(&offer, &accepted, &federation)
            .await?
        {
            OfferWrite::Written => Ok(federation),
            OfferWrite::Changed => Err(FedError::Refused(OFFER_CHANGED)),
            OfferWrite::SpokenForHere => Err(FedError::AccountKeptHere),
        }
    }

    /// The admin declines the offered vault. The home is told at its next session.
    pub async fn decline_offer(&self, vault: Owner) -> Result<()> {
        let mut offer = self
            .store
            .offer(vault)
            .await?
            .ok_or(FedError::UnknownVault)?;
        if offer.state == OfferState::Accepted {
            return Err(FedError::Refused("an accepted vault can't be declined"));
        }
        offer.state = OfferState::Declined;
        self.store.put_offer(&offer).await?;
        Ok(())
    }

    /// Offers `vault` to `peer` over `channel`, and returns where the offer stands there. The
    /// vault must be one this server is the home of, with `peer` among its replicas.
    pub async fn offer_vault<C: Channel>(
        &self,
        channel: &mut C,
        peer: ServerId,
        vault: Owner,
    ) -> Result<OfferState> {
        let settings = self
            .store
            .get_vault(vault)
            .await?
            .filter(|v| v.policy == Policy::Federated && v.home == self.server_id())
            .ok_or(FedError::UnknownVault)?;
        if !settings.replicas.contains(&peer) {
            return Err(FedError::Refused("the peer is not a replica of the vault"));
        }
        let response = channel
            .call(&Request::Offer {
                vault,
                home: settings.home,
                epoch: settings.epoch,
                replicas: settings.replicas.clone(),
            })
            .await?;
        match response {
            Response::OfferStatus { vault: v, state } if v == vault => {
                let mut notes = self.notes();
                if state == OfferState::Pending {
                    notes.awaiting.insert((peer, vault));
                } else {
                    notes.awaiting.remove(&(peer, vault));
                }
                Ok(state)
            }
            Response::Error { detail, .. } => Err(FedError::Remote(detail)),
            _ => Err(FedError::Malformed("an unexpected response to an offer")),
        }
    }

    /// Applies a home record this server stored as applied. A kind this server doesn't know is
    /// kept (for relaying) and otherwise ignored.
    pub(crate) async fn apply_home_record(&self, record: &HomeRecord) {
        let whole;
        let record = if record.kind == crate::parts::KIND {
            let Some(joined) = self.joined_record(record).await else {
                return;
            };
            whole = joined;
            &whole
        } else {
            record
        };
        if crate::chain::is_chain_kind(&record.kind) {
            self.apply_chain_home_record(record.vault, &record.payload)
                .await;
            return;
        }
        if crate::spaces::is_space_kind(&record.kind) {
            self.apply_space_home_record(record.vault, &record.kind, &record.payload)
                .await;
            return;
        }
        if record.kind == crate::signedflag::KIND {
            self.apply_signed_writes_record(record).await;
            return;
        }
        if record.kind == members::SIGNED_OUT_KIND {
            self.apply_signed_out_record(record).await;
            return;
        }
        if record.kind != members::KIND && record.kind != members::HEIR_KIND {
            tracing::debug!(kind = %record.kind, "a home record of a kind this server doesn't apply");
            return;
        }
        self.apply_member_record(record).await;
    }

    /// Whether `user` belongs to `vault` as this server knows it: the owner of a personal vault,
    /// or a confirmed member of a space.
    async fn belongs_to(&self, vault: Owner, user: UserId) -> bool {
        match vault {
            Owner::User(owner) => user == owner,
            Owner::Space(_) => self
                .store
                .member_ids(vault)
                .await
                .is_ok_and(|ids| ids.contains(&user)),
        }
    }

    /// Applies a `member-signed-out` home record this server stored as applied. `false` when the
    /// store failed, so it is worth doing again.
    pub(crate) async fn apply_signed_out_record(&self, record: &HomeRecord) -> bool {
        let gone = match SignedOut::from_payload(&record.payload) {
            Ok(gone) => gone,
            Err(e) => {
                tracing::warn!(error = %e, "a signed-out record is not valid");
                return true;
            }
        };
        if !matches!(record.vault, Owner::Space(_)) {
            return true;
        }
        // A kept account is left out of the space when it is shared again, and the server it was
        // kept from may still sign its devices out.
        let kept = self.store.kept_from(gone.user).await;
        if kept != Ok(Some(record.signer)) && !self.belongs_to(record.vault, gone.user).await {
            return true;
        }
        // The servers this space has a record of the account by. A space whose home was never
        // that of the member has none, so it can't touch the copy.
        let records = match self.held_home_records(record.vault).await {
            Ok(records) => whole_records(&records),
            Err(e) => {
                tracing::warn!(error = %e, "the records of a space could not be read");
                return false;
            }
        };
        let vouched: Vec<ServerId> = records
            .iter()
            .filter(|r| carried_account(r).is_some_and(|a| a.id == gone.user))
            .map(|r| r.signer)
            .collect();
        if let Err(e) = self
            .store
            .sign_out_copied_devices(record.signer, gone.user, &vouched, &gone.devices)
            .await
        {
            tracing::warn!(error = %e, "a member's devices could not be signed out");
            return false;
        }
        true
    }

    /// Whether a stored account record may be applied again, long after it arrived: where no
    /// account is held yet, or over a copy only when `home`, the space's home now, signed it and
    /// the copy is not newer by the account's own versions. A former home's record can be older
    /// than what the account has since become: applied again it would bring back replaced keys,
    /// and the devices signed out with them.
    pub(crate) async fn may_apply_again(
        &self,
        record: &HomeRecord,
        home: ServerId,
    ) -> Result<bool> {
        let Some(account) = carried_account(record) else {
            return Ok(false);
        };
        Ok(match self.store.account_standing(account.id).await? {
            AccountStanding::Unknown => true,
            AccountStanding::Copy(_) if record.signer == home => self
                .store
                .copied_account(account.id)
                .await?
                .is_none_or(|(_, held)| {
                    (held.key_version, held.updated_at) <= (account.key_version, account.updated_at)
                }),
            _ => false,
        })
    }

    /// Whether the account copy a record's entity key names follows `server`.
    async fn follows(&self, key: &[u8], server: ServerId) -> bool {
        let Ok(id) = <[u8; 16]>::try_from(key) else {
            return false;
        };
        let user = UserId(uuid::Uuid::from_bytes(id));
        matches!(
            self.store.account_standing(user).await,
            Ok(AccountStanding::Copy(home)) if home == server
        )
    }

    /// Applies, once, the member records of the kinds a server stored before it knew them: a
    /// replica updated after they arrived keeps them as applied, and is not sent them again.
    pub async fn replay_member_records(&self) -> Result<()> {
        if self.store.member_records_replayed().await? {
            return Ok(());
        }
        // What this server signed itself it has nothing to learn from.
        let me = self.server_id();
        let mut complete = true;
        for settings in self.store.list_vaults().await? {
            if !matches!(settings.owner, Owner::Space(_)) || settings.policy != Policy::Federated {
                continue;
            }
            let records = match self.held_home_records(settings.owner).await {
                Ok(records) => whole_records(&records),
                // One space that can't be read doesn't hold back the others.
                Err(e) => {
                    tracing::warn!(error = %e, "the records of a space could not be read");
                    complete = false;
                    continue;
                }
            };
            let mut by_user: HashMap<Vec<u8>, Vec<&HomeRecord>> = HashMap::new();
            for record in &records {
                if matches!(
                    record.kind.as_str(),
                    members::KIND | members::HEIR_KIND | members::SIGNED_OUT_KIND
                ) && let Some(key) = entity_key(&record.payload)
                {
                    by_user.entry(key).or_default().push(record);
                }
            }
            for (key, of_user) in &by_user {
                let (account, mut standing) = about_member(of_user.iter().copied(), settings.home);
                standing.retain(|record| record.signer != me);
                // Every list first, as a replica that had been up to date applied each when it
                // arrived: however often the space changed homes since, none was passed over.
                let lists: Vec<&HomeRecord> = of_user
                    .iter()
                    .copied()
                    .filter(|r| r.kind == members::SIGNED_OUT_KIND && r.signer != me)
                    .collect();
                for record in &lists {
                    complete &= self.apply_signed_out_record(record).await;
                }
                // Then the newest account record, which gives back what it names: an heir's
                // was never applied, and a home's is applied again for the copy that follows it.
                if let Some(record) = account.filter(|r| r.signer != me) {
                    let wanted = record.kind == members::HEIR_KIND
                        || (!lists.is_empty() && self.follows(key, record.signer).await);
                    if wanted {
                        complete &= match self.may_apply_again(record, settings.home).await {
                            Ok(true) => self.apply_member_record(record).await,
                            Ok(false) => true,
                            // Not known is not "no": looked at again at the next start.
                            Err(_) => false,
                        };
                    }
                }
                // And the lists that still stand after it.
                for record in &standing {
                    complete &= self.apply_signed_out_record(record).await;
                }
            }
        }
        // What the store failed to take is tried again at the next start.
        if complete {
            self.store.mark_member_records_replayed().await?;
        }
        Ok(())
    }

    /// Signs out the devices of the kept account `user` that `origin`, the server it was kept
    /// from, no longer lists. `false` when the store failed, so it is worth doing again.
    ///
    /// Home records are ordered within one vault only, and nothing orders the account records of
    /// two. So what is read is the newest record of every vault `origin` is the home of and still
    /// shares, and a device any of them lists stays: an older record never signs out what a newer
    /// one lists. A space whose records don't have the person as a member any more is left out,
    /// since its account record is as old as the day they left it.
    pub(crate) async fn sign_out_unlisted(&self, origin: ServerId, user: UserId) -> bool {
        let Ok(vaults) = self.store.list_vaults().await else {
            return false;
        };
        let key = user.0.as_bytes();
        let mut listed: Option<Vec<members::MemberDevice>> = None;
        for settings in vaults {
            if settings.home != origin
                || settings.policy != Policy::Federated
                || self.home_stopped_sharing(origin, settings.owner)
            {
                continue;
            }
            // Not read is not "lists nothing": nothing goes until every vault can be read.
            let records = match self.held_home_records(settings.owner).await {
                Ok(records) => whole_records(&records),
                Err(e) => {
                    tracing::warn!(error = %e, "the records of a vault could not be read");
                    return false;
                }
            };
            let newest = |kind: &str| {
                records.iter().rev().find(|r| {
                    r.signer == origin
                        && r.kind == kind
                        && entity_key(&r.payload).as_deref() == Some(key.as_slice())
                })
            };
            let belongs = match settings.owner {
                Owner::User(owner) => owner == user,
                Owner::Space(space) => newest(crate::spaces::KIND_MEMBER).is_some_and(|r| {
                    matches!(
                        SpaceRecord::from_record(space, &r.kind, &r.payload),
                        Ok(Some(SpaceRecord::Member(m))) if m.state == MemberState::Confirmed
                    )
                }),
            };
            let account = newest(members::KIND)
                .and_then(carried_account)
                .filter(|account| belongs && account.id == user);
            if let Some(account) = account {
                listed.get_or_insert_default().extend(account.devices);
            }
        }
        let Some(listed) = listed else {
            return true;
        };
        if let Err(e) = self
            .store
            .sign_out_unlisted_devices(origin, user, &listed)
            .await
        {
            tracing::warn!(error = %e, "a kept account's devices could not be signed out");
            return false;
        }
        true
    }

    /// Applies a `member-account` or `member-heir` home record this server stored as applied.
    /// `false` when the store failed, so it is worth doing again.
    pub(crate) async fn apply_member_record(&self, record: &HomeRecord) -> bool {
        let parsed = if record.kind == members::HEIR_KIND {
            Inherited::from_payload(&record.payload).map(|h| (Some(h.origin), h.account))
        } else {
            MemberAccount::from_payload(&record.payload).map(|account| (None, account))
        };
        let (origin, account) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => {
                tracing::warn!(error = %e, "a member account record is not valid");
                return true;
            }
        };
        if origin.is_some() && !matches!(record.vault, Owner::Space(_)) {
            return true;
        }
        // Kept from the server that signed this, and not allowed yet: the record is refused as a
        // whole, and only the devices it no longer lists are signed out.
        match self.store.kept_from(account.id).await {
            Ok(Some(from)) if origin.is_none() && from == record.signer => {
                return self.sign_out_unlisted(from, account.id).await;
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(error = %e, "a member account could not be read");
                return false;
            }
        }
        // The home may only publish accounts that belong to its vault: the owner of a personal
        // vault, or a confirmed member of a space as this server knows it. Otherwise the home of
        // any vault this server replicates could replace the copy of a user who belongs to
        // another vault, devices and keys included.
        if !self.belongs_to(record.vault, account.id).await {
            tracing::warn!(
                user = %account.id,
                vault = ?record.vault,
                "a member account record for an account that is not in the vault was refused"
            );
            return true;
        }
        // The server keeps only a public-key bundle whose own signature verifies (docs/crypto.md),
        // and a peer's copy is no exception. An account with no keys yet has an empty bundle.
        if !account.public_bundle.is_empty() && !bundle_is_signed(&account) {
            tracing::warn!(
                user = %account.id,
                "a member account record whose public-key bundle does not verify was refused"
            );
            return true;
        }
        if !past_bundles_are_signed(&account) {
            tracing::warn!(
                user = %account.id,
                "a member account record whose past bundles do not verify was refused"
            );
            return true;
        }
        let applied = match origin {
            Some(origin) => {
                self.store
                    .apply_inherited_account(record.vault, record.signer, origin, &account)
                    .await
            }
            None => {
                self.store
                    .apply_member_account(record.vault, record.signer, &account)
                    .await
            }
        };
        match applied {
            Ok(MemberApply::Refused) => tracing::warn!(
                user = %account.id,
                "a member's account was not copied: this server has an account with that id or email"
            ),
            Ok(MemberApply::Applied | MemberApply::Unchanged) => {}
            Err(e) => {
                tracing::warn!(error = %e, "a member account could not be stored");
                return false;
            }
        }
        true
    }

    /// At the home: publishes a home record for every member account of `vault` that changed since
    /// its last record. Returns how many records it made. Does nothing at a replica.
    pub async fn publish_members(&self, vault: Owner) -> Result<usize> {
        let Some(mut publisher) = self.publisher(vault).await? else {
            return Ok(0);
        };
        // Account records a space's home made before its member records (the order before a
        // replica needed the member first) were refused by a replica that caught up later, and an
        // unchanged payload is never made again: such an account is published once more.
        let existing = match vault {
            Owner::Space(_) => self.store.home_records(vault, 0, u32::MAX).await?,
            Owner::User(_) => Vec::new(),
        };
        // A space that was taken over from another home has members whose accounts that home
        // spoke for, and its replicas may hold copies that follow it.
        let taken_over = matches!(vault, Owner::Space(_)) && publisher.taken_over();
        let told = if taken_over {
            whole_records(&existing)
        } else {
            Vec::new()
        };
        for user in self.store.member_ids(vault).await? {
            let key = user.0.as_bytes();
            let (origin, account) = match self.store.member_account(user).await? {
                Some(account) => (None, Some(account)),
                None if !taken_over => (None, None),
                // This server's copy, only where the space has the word of the server it
                // follows: what a former home alone says of a member is published by no one.
                None => match self.store.copied_account(user).await? {
                    Some((follows, account)) if told_by(&told, follows, &account) => {
                        (Some(follows), Some(account))
                    }
                    _ => (None, None),
                },
            };
            // Before the account: the record made now no longer lists what was signed out.
            if taken_over {
                let mut devices = self
                    .store
                    .signed_out_devices(user, members::MAX_SIGNED_OUT)
                    .await?;
                devices.sort_by_key(|device| device.id);
                if !devices.is_empty() || publisher.last(members::SIGNED_OUT_KIND, key).is_some() {
                    let gone = SignedOut { user, devices };
                    self.publish(&mut publisher, members::SIGNED_OUT_KIND, gone.to_payload())
                        .await?;
                }
            }
            let Some(mut account) = account else {
                continue;
            };
            if account_predates_member(&existing, user) {
                publisher.forget(members::KIND, key.to_vec());
                publisher.forget(members::HEIR_KIND, key.to_vec());
            }
            // A replica that doesn't read past bundles refuses the whole record, so they go only
            // when every server of the vault says it does. The record is made again when they do.
            if !self
                .vault_advertises(vault, crate::writes::PAST_BUNDLES_CAPABILITY)
                .await?
            {
                account.past_bundles.clear();
            }
            match origin {
                Some(origin) => {
                    let heir = Inherited { origin, account };
                    self.publish(&mut publisher, members::HEIR_KIND, heir.to_payload())
                        .await?;
                }
                None => {
                    self.publish(&mut publisher, members::KIND, account.to_payload())
                        .await?;
                }
            }
        }
        Ok(publisher.made)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extra::FedAdminRepo as _;
    use crate::memory::MemoryStore;
    use crate::ports::{HomeStatus, VaultRepo};
    use crate::suite::Suite;
    use crate::testing::identity;
    use kemlock_domain::spaces::{CustomPermissions, Member, SpaceRole};
    use kemlock_domain::{DeviceId, DeviceKind, KdfParams, SpaceId, UserId};
    use std::sync::Arc;
    use time::OffsetDateTime;

    const NOW: u64 = 1_800_000_000;

    /// A public-key bundle and its signature by its own key, as an account has.
    fn signed_bundle() -> (Vec<u8>, Vec<u8>) {
        use kemlock_crypto::{bundle::Bundle, kx1, sig1};
        let key = sig1::SigningKey::from_bytes(&[5; 64]);
        let bundle = Bundle {
            account_id: [1; 16],
            key_version: 1,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a key"),
            sig_public: crate::crypto::sign_public(&key).expect("a public key"),
        };
        let signature = bundle.sign(&key).expect("a signature");
        (bundle.to_bytes(), signature)
    }

    fn account(id: UserId) -> MemberAccount {
        let (public_bundle, bundle_signature) = signed_bundle();
        MemberAccount {
            id,
            email: "ada@example.org".to_owned(),
            name: None,
            kdf: KdfParams::new_account([3; 16]),
            wrapped_root_key: vec![1; 80],
            public_bundle,
            bundle_signature,
            sealed_private_keys: vec![4; 200],
            key_version: 1,
            created_at: 1_700_000_000,
            updated_at: 1_700_000_100,
            past_bundles: Vec::new(),
            devices: vec![members::MemberDevice {
                id: kemlock_domain::DeviceId::random(),
                name: "Pixel".to_owned(),
                kind: DeviceKind::KemlockAndroid,
                dpop_jkt: Some("thumbprint".to_owned()),
                created_at: 1_700_000_050,
            }],
        }
    }

    fn record(vault: Owner, signer: ServerId, account: &MemberAccount) -> HomeRecord {
        HomeRecord {
            vault,
            index: crate::home::home_index(1, 1),
            epoch: 1,
            kind: members::KIND.to_owned(),
            payload: account.to_payload(),
            signer,
        }
    }

    fn replica() -> Replica<MemoryStore> {
        let id = identity(1, NOW, &Suite::IMPLEMENTED);
        Replica::new(MemoryStore::new(id.server), Arc::new(id))
    }

    #[tokio::test]
    async fn a_personal_vaults_home_can_only_publish_that_vaults_account() {
        let r = replica();
        let home = ServerId::random();
        let owner = UserId::random();
        let other = UserId::random();
        // The home of the vault of `owner` carries the account of someone else: refused.
        r.apply_home_record(&record(Owner::User(owner), home, &account(other)))
            .await;
        assert!(r.store.applied_accounts().is_empty());
        // Its own account goes through.
        r.apply_home_record(&record(Owner::User(owner), home, &account(owner)))
            .await;
        assert_eq!(r.store.applied_accounts(), vec![(home, owner)]);
    }

    #[tokio::test]
    async fn a_spaces_home_can_only_publish_accounts_of_its_confirmed_members() {
        let r = replica();
        let home = ServerId::random();
        let space = Owner::Space(SpaceId::random());
        let member = UserId::random();
        let stranger = UserId::random();
        r.store.set_members(space, vec![member]);
        r.apply_home_record(&record(space, home, &account(stranger)))
            .await;
        assert!(r.store.applied_accounts().is_empty());
        r.apply_home_record(&record(space, home, &account(member)))
            .await;
        assert_eq!(r.store.applied_accounts(), vec![(home, member)]);
    }
    /// Nothing orders the account records of two vaults, so a device any of the newest ones
    /// lists stays, whichever of them arrived last.
    #[tokio::test]
    async fn an_older_record_signs_out_nothing_a_newer_one_of_a_kept_account_lists() {
        let r = replica();
        let me = r.server_id();
        let origin = ServerId::random();
        let user = UserId::random();
        r.store.set_kept_from(user, origin);
        let listing = |ids: &[DeviceId]| {
            let mut account = account(user);
            account.devices = ids
                .iter()
                .map(|&id| members::MemberDevice {
                    id,
                    ..account.devices[0].clone()
                })
                .collect();
            account
        };
        let mut made = 0;
        let mut held = async |space: SpaceId, kind: &str, payload: Vec<u8>| {
            made += 1;
            let record = HomeRecord {
                vault: Owner::Space(space),
                index: crate::home::home_index(1, made),
                epoch: 1,
                kind: kind.to_owned(),
                payload,
                signer: origin,
            };
            let stored = StoredHomeRecord {
                signed: Vec::new(),
                record: record.clone(),
                status: HomeStatus::Applied,
            };
            r.store.put_home_record(&stored).await.expect("held");
            record
        };
        let [phone, tablet, watch, laptop] = [(); 4].map(|()| DeviceId::random());
        let [first, second, left] = [(); 3].map(|()| SpaceId::random());
        for space in [first, second, left] {
            let vault = Owner::Space(space);
            r.store
                .put_vault(&VaultFederation::federated(vault, origin, vec![me]))
                .await
                .expect("a vault");
        }
        let member = |space| {
            SpaceRecord::Member(Member {
                space,
                user,
                role: SpaceRole::Member,
                custom: CustomPermissions::NONE,
                state: MemberState::Confirmed,
                invited_by: user,
                invited_at: OffsetDateTime::UNIX_EPOCH,
                accepted_at: None,
                sealed_space_key: None,
                sealed_by: None,
                key_version: None,
                confirmation: None,
                revoked_at: None,
            })
            .payload(space)
        };
        let kind = crate::spaces::KIND_MEMBER;
        held(first, kind, member(first)).await;
        held(second, kind, member(second)).await;
        held(first, members::KIND, listing(&[phone, watch]).to_payload()).await;
        held(first, members::KIND, listing(&[phone, tablet]).to_payload()).await;
        let older = held(second, members::KIND, listing(&[phone]).to_payload()).await;
        // Frozen on the day the person left that space.
        let gone = SpaceRecord::MemberGone(user).payload(left);
        held(left, kind, gone).await;
        let frozen = held(left, members::KIND, listing(&[laptop]).to_payload()).await;

        let mut both = vec![phone, tablet];
        both.sort();
        for record in [&older, &frozen] {
            r.apply_home_record(record).await;
        }
        assert_eq!(
            r.store.listed_for_kept(),
            vec![(origin, user, both.clone()), (origin, user, both)]
        );
        assert!(r.store.applied_accounts().is_empty(), "refused as a whole");
    }

    #[tokio::test]
    async fn a_copy_whose_bundle_does_not_verify_under_its_own_key_is_refused() {
        let r = replica();
        let home = ServerId::random();
        let owner = UserId::random();
        let vault = Owner::User(owner);

        let mut forged = account(owner);
        let last = forged.bundle_signature.len() - 1;
        forged.bundle_signature[last] ^= 1;
        r.apply_home_record(&record(vault, home, &forged)).await;
        let mut garbled = account(owner);
        garbled.public_bundle = vec![2; 300];
        r.apply_home_record(&record(vault, home, &garbled)).await;
        // A bundle signed by another key than the one it carries.
        let mut swapped = account(owner);
        swapped.bundle_signature = {
            use kemlock_crypto::{bundle::Bundle, sig1};
            let other = sig1::SigningKey::from_bytes(&[6; 64]);
            Bundle::from_bytes(&swapped.public_bundle)
                .expect("a bundle")
                .sign(&other)
                .expect("a signature")
        };
        r.apply_home_record(&record(vault, home, &swapped)).await;
        assert!(r.store.applied_accounts().is_empty());

        // The real one, and an account with no keys yet, are taken.
        r.apply_home_record(&record(vault, home, &account(owner)))
            .await;
        let mut keyless = account(owner);
        keyless.public_bundle = Vec::new();
        keyless.bundle_signature = Vec::new();
        r.apply_home_record(&record(vault, home, &keyless)).await;
        assert_eq!(r.store.applied_accounts().len(), 2);
    }

    #[tokio::test]
    async fn the_home_cannot_add_servers_to_an_accepted_vault_without_the_admin() {
        use crate::ports::VaultRepo as _;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let (kept, added) = (ServerId::random(), ServerId::random());
        let vault = Owner::Space(SpaceId::random());
        let accepted = VaultFederation::federated(vault, home, vec![me, kept]);
        replica.store.put_vault(&accepted).await.expect("put");

        // A set with a server nobody here accepted is held, and the vault goes on as it was.
        let wider = [me, kept, added];
        let answer = replica
            .receive_offer(home, vault, home, accepted.epoch, &wider, NOW)
            .await;
        assert_eq!(answer, Ok(OfferState::Accepted));
        let held = replica.store.get_vault(vault).await.expect("read");
        assert_eq!(held.expect("held").replicas, accepted.replicas);
        let waiting = replica.store.offer(vault).await.expect("read");
        assert_eq!(
            waiting.expect("kept for the admin").state,
            OfferState::Pending
        );
        // Asking again adds nothing; the admin accepting it adds the servers and nothing else.
        replica
            .receive_offer(home, vault, home, accepted.epoch, &wider, NOW + 1)
            .await
            .expect("again");
        let federation = replica.accept_offer(vault).await.expect("accepted");
        assert_eq!(federation.replicas, wider.to_vec());
        assert_eq!((federation.home, federation.epoch), (home, accepted.epoch));

        // A smaller set is taken as told.
        replica
            .receive_offer(home, vault, home, accepted.epoch, &[me], NOW + 2)
            .await
            .expect("smaller");
        let after = replica.store.get_vault(vault).await.expect("read");
        assert_eq!(after.expect("held").replicas, vec![me]);
    }

    /// A replica that holds a vault with these other replicas besides itself, and the home it is
    /// paired with.
    async fn holding(
        others: &[ServerId],
    ) -> (
        Replica<MemoryStore>,
        ServerId,
        ServerId,
        Owner,
        VaultFederation,
    ) {
        use crate::ports::VaultRepo as _;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::Space(SpaceId::random());
        let mut replicas = vec![me];
        replicas.extend_from_slice(others);
        let accepted = VaultFederation::federated(vault, home, replicas);
        replica.store.put_vault(&accepted).await.expect("put");
        (replica, home, me, vault, accepted)
    }

    #[tokio::test]
    async fn a_home_that_removes_one_server_and_adds_another_has_the_removal_at_once() {
        use crate::ports::VaultRepo as _;
        let (x, y) = (ServerId::random(), ServerId::random());
        let (replica, home, me, vault, accepted) = holding(&[x]).await;

        // X is taken away and Y added in one offer: X goes now, Y waits for the admin.
        let answer = replica
            .receive_offer(home, vault, home, accepted.epoch, &[me, y], NOW)
            .await;
        assert_eq!(answer, Ok(OfferState::Accepted));
        let held = replica.store.get_vault(vault).await.expect("read");
        assert_eq!(held.expect("held").replicas, vec![me]);
        let waiting = replica.store.offer(vault).await.expect("read");
        let waiting = waiting.expect("kept for the admin");
        assert_eq!(
            (waiting.state, waiting.replicas),
            (OfferState::Pending, vec![me, y])
        );

        // Accepting it adds Y to what is held.
        let federation = replica.accept_offer(vault).await.expect("accepted");
        assert_eq!(federation.replicas, vec![me, y]);
    }

    #[tokio::test]
    async fn an_offer_waiting_for_servers_the_home_has_since_taken_away_is_dropped_or_refreshed() {
        use crate::ports::VaultRepo as _;
        let (x, y) = (ServerId::random(), ServerId::random());
        let (replica, home, me, vault, accepted) = holding(&[x]).await;
        let epoch = accepted.epoch;

        // A bigger set waits for the admin.
        replica
            .receive_offer(home, vault, home, epoch, &[me, x, y], NOW)
            .await
            .expect("offer");
        // The home then takes X away and keeps Y: the waiting offer is the new one, and what is
        // held loses X, which accepting the old offer would have put back.
        replica
            .receive_offer(home, vault, home, epoch, &[me, y], NOW + 1)
            .await
            .expect("offer");
        let waiting = replica.store.offer(vault).await.expect("read");
        assert_eq!(waiting.expect("waiting").replicas, vec![me, y]);
        let held = replica.store.get_vault(vault).await.expect("read");
        assert_eq!(held.expect("held").replicas, vec![me]);

        // Then it takes Y away too: nothing waits any more, and accepting what was offered once
        // changes nothing.
        replica
            .receive_offer(home, vault, home, epoch, &[me], NOW + 2)
            .await
            .expect("offer");
        let settled = replica.store.offer(vault).await.expect("read");
        let settled = settled.expect("the offer");
        assert_eq!(
            (settled.state, settled.replicas),
            (OfferState::Accepted, vec![me])
        );
        let federation = replica
            .accept_offer(vault)
            .await
            .expect("nothing to accept");
        assert_eq!(federation.replicas, vec![me]);
    }

    #[tokio::test]
    async fn an_offer_gets_the_same_answer_whether_or_not_the_vault_lives_here() {
        use crate::ports::VaultRepo as _;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let ours = Owner::User(UserId::random());
        let theirs = Owner::User(UserId::random());
        replica.store.set_owned(ours, true);
        replica.store.set_owned(theirs, false);

        // A paired server offers an id that is an account of this server, and one that isn't.
        let about_ours = replica.receive_offer(home, ours, home, 1, &[me], NOW).await;
        let about_theirs = replica
            .receive_offer(home, theirs, home, 1, &[me], NOW)
            .await;
        assert_eq!(about_ours, Ok(OfferState::Pending));
        assert_eq!(
            about_ours, about_theirs,
            "it can't tell which id exists here"
        );
        // Only the one that doesn't live here waits for the admin; nothing is kept for the other.
        assert_eq!(replica.store.offer(ours).await, Ok(None));
        assert!(replica.store.offer(theirs).await.expect("read").is_some());
        // A vault held here under another home is answered the same way.
        let mut held =
            VaultFederation::federated(Owner::User(UserId::random()), ServerId::random(), vec![me]);
        held.epoch = 3;
        replica.store.put_vault(&held).await.expect("put");
        let about_held = replica
            .receive_offer(home, held.owner, home, 1, &[me], NOW)
            .await;
        assert_eq!(about_held, Ok(OfferState::Pending));
        assert_eq!(replica.store.offer(held.owner).await, Ok(None));
    }

    #[tokio::test]
    async fn an_account_that_came_before_its_member_record_is_applied_once_the_member_arrives() {
        use crate::ports::{HomeStatus, StoredHomeRecord};
        use crate::spaces::{KIND_MEMBER, encode_member};
        let r = replica();
        let home = ServerId::random();
        let snapshot = crate::testing::space_snapshot(SpaceId::random());
        let space = Owner::Space(snapshot.state.space.id);
        let member = snapshot.state.members[0].clone();
        let acct = account(member.user);
        r.store
            .put_vault(&VaultFederation::federated(
                space,
                home,
                vec![ServerId::random()],
            ))
            .await
            .expect("a vault");

        // The home made the account record first (as homes did before this change), and the
        // replica refused it for want of the member record. It is stored as applied all the same.
        let made = record(space, home, &acct);
        r.store
            .put_home_record(&StoredHomeRecord {
                signed: Vec::new(),
                record: made.clone(),
                status: HomeStatus::Applied,
            })
            .await
            .expect("stored");
        r.apply_home_record(&made).await;
        assert!(r.store.applied_accounts().is_empty());

        // The member record arrives and the replica knows the member: the account follows, with
        // nothing republished.
        r.store.set_members(space, vec![member.user]);
        r.apply_home_record(&HomeRecord {
            vault: space,
            index: crate::home::home_index(1, 2),
            epoch: 1,
            kind: KIND_MEMBER.to_owned(),
            payload: encode_member(&member),
            signer: home,
        })
        .await;
        assert_eq!(r.store.applied_accounts(), vec![(home, member.user)]);
    }

    #[tokio::test]
    async fn an_account_made_before_its_space_member_record_is_published_once_more() {
        use crate::ports::{HomeStatus, StoredHomeRecord};
        use crate::spaces::{KIND_MEMBER, encode_member};
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia.clone()));
        let snapshot = crate::testing::space_snapshot(SpaceId::random());
        let space = Owner::Space(snapshot.state.space.id);
        let member = snapshot.state.members[0].clone();
        let acct = account(member.user);
        a.federate(space, vec![ServerId::random()])
            .await
            .expect("federate");
        a.store.set_members(space, vec![member.user]);
        a.store.set_member_account(acct.clone());
        let keep = |index: u64, kind: &str, payload: Vec<u8>| StoredHomeRecord {
            signed: Vec::new(),
            record: HomeRecord {
                vault: space,
                index: crate::home::home_index(1, index),
                epoch: 1,
                kind: kind.to_owned(),
                payload,
                signer: ia.server,
            },
            status: HomeStatus::Applied,
        };
        // The old order: the account, then the member.
        a.store
            .put_home_record(&keep(1, members::KIND, acct.to_payload()))
            .await
            .expect("stored");
        a.store
            .put_home_record(&keep(2, KIND_MEMBER, encode_member(&member)))
            .await
            .expect("stored");

        assert_eq!(a.publish_members(space).await.expect("published"), 1);
        assert_eq!(
            a.publish_members(space).await.expect("published"),
            0,
            "once, not at every visit"
        );
    }

    /// A bundle of `id` at `key_version` and its own signature.
    fn bundle_of(id: UserId, key_version: u32, seed: u8) -> members::PastBundle {
        use kemlock_crypto::{bundle::Bundle, kx1, sig1};
        let key = sig1::SigningKey::from_bytes(&[seed; 64]);
        let bundle = Bundle {
            account_id: *id.as_bytes(),
            key_version,
            kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a key"),
            sig_public: crate::crypto::sign_public(&key).expect("a public key"),
        };
        members::PastBundle {
            key_version,
            bundle_signature: bundle.sign(&key).expect("a signature"),
            public_bundle: bundle.to_bytes(),
            superseded_at: 1_700_000_000,
        }
    }

    #[test]
    fn past_bundles_are_the_accounts_own_in_order_below_the_current_key_version() {
        let id = UserId::random();
        let mut acct = account(id);
        acct.key_version = 3;
        assert!(past_bundles_are_signed(&acct), "none is fine");
        acct.past_bundles = vec![bundle_of(id, 1, 5), bundle_of(id, 2, 6)];
        assert!(past_bundles_are_signed(&acct));

        // Another account's bundle, a version that isn't the bundle's, one at or above the current
        // version, one out of order and a signature that isn't the bundle's own all fail.
        let other = vec![bundle_of(UserId::random(), 1, 5)];
        let mislabelled = vec![members::PastBundle {
            key_version: 2,
            ..bundle_of(id, 1, 5)
        }];
        let current = vec![bundle_of(id, 3, 5)];
        let unordered = vec![bundle_of(id, 2, 6), bundle_of(id, 1, 5)];
        let mut forged = bundle_of(id, 1, 5);
        forged.bundle_signature = bundle_of(id, 1, 9).bundle_signature;
        for bad in [other, mislabelled, current, unordered, vec![forged]] {
            acct.past_bundles = bad;
            assert!(!past_bundles_are_signed(&acct));
        }
    }

    #[tokio::test]
    async fn past_bundles_are_published_only_once_every_server_of_the_vault_reads_them() {
        use crate::ports::{Peer, PeerRepo, PeerState};
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let a = Replica::new(MemoryStore::new(ia.server), Arc::new(ia));
        let snapshot = crate::testing::space_snapshot(SpaceId::random());
        let space = Owner::Space(snapshot.state.space.id);
        let member = snapshot.state.members[0].clone();
        let mut acct = account(member.user);
        acct.key_version = 2;
        acct.past_bundles = vec![bundle_of(member.user, 1, 5)];
        let peer = ServerId::random();
        let paired = |suites: Vec<String>| Peer {
            id: peer,
            operator: "Other".to_owned(),
            identity_key: vec![1; 8],
            addresses: vec!["https://other.example.org".to_owned()],
            suites,
            state: PeerState::Paired,
            paired_at: NOW,
            last_seen: None,
        };
        a.store
            .insert_peer(&paired(Vec::new()))
            .await
            .expect("a peer");
        a.federate(space, vec![peer]).await.expect("federate");
        a.store.set_members(space, vec![member.user]);
        a.store.set_member_account(acct.clone());

        let published = |a: &Replica<MemoryStore>| {
            let store = a.store.clone();
            async move {
                let records = store
                    .home_records(space, 0, u32::MAX)
                    .await
                    .expect("records");
                let last = records
                    .iter()
                    .filter(|r| r.record.kind == members::KIND)
                    .max_by_key(|r| r.record.index)
                    .expect("an account record");
                MemberAccount::from_payload(&last.record.payload)
                    .expect("a payload")
                    .past_bundles
                    .len()
            }
        };
        // A server that can't read them is in the vault's set: the record goes without.
        a.publish_members(space).await.expect("published");
        assert_eq!(published(&a).await, 0);

        // It is upgraded and says so: the record is made again, with them.
        let upgraded = paired(vec![crate::writes::PAST_BUNDLES_CAPABILITY.to_owned()]);
        a.store
            .update_peer_descriptor(
                peer,
                &upgraded.operator,
                &upgraded.addresses,
                &upgraded.suites,
            )
            .await
            .expect("updated");
        assert_eq!(a.publish_members(space).await.expect("published"), 1);
        assert_eq!(published(&a).await, 1);
    }

    #[tokio::test]
    async fn a_peer_cannot_fill_the_list_of_offers() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        replica
            .store
            .set_owned(Owner::User(UserId::random()), false);
        for _ in 0..MAX_OFFERS_PER_PEER {
            let vault = Owner::User(UserId::random());
            replica.store.set_owned(vault, false);
            assert_eq!(
                replica
                    .receive_offer(home, vault, home, 1, &[me], NOW)
                    .await,
                Ok(OfferState::Pending)
            );
        }
        assert_eq!(
            replica.store.list_offers().await.expect("list").len(),
            MAX_OFFERS_PER_PEER
        );
        // One more is answered the same way and not kept.
        let one_more = Owner::User(UserId::random());
        replica.store.set_owned(one_more, false);
        assert_eq!(
            replica
                .receive_offer(home, one_more, home, 1, &[me], NOW)
                .await,
            Ok(OfferState::Pending)
        );
        assert_eq!(replica.store.offer(one_more).await, Ok(None));
        assert_eq!(
            replica.store.list_offers().await.expect("list").len(),
            MAX_OFFERS_PER_PEER
        );
    }

    #[tokio::test]
    async fn an_offer_is_accepted_only_as_it_was_read_and_another_server_cannot_replace_it() {
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let third = identity(3, NOW, &Suite::IMPLEMENTED);
        let other = third.server;
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        replica.pin_peer(&third.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        replica.store.set_owned(vault, false);
        replica
            .receive_offer(home, vault, home, 1, &[me], NOW)
            .await
            .expect("offered");
        let read = OfferTerms {
            home,
            epoch: 1,
            replicas: vec![me],
        };
        // Another server's offer of the same vault doesn't take its place.
        assert_eq!(
            replica
                .receive_offer(other, vault, other, 1, &[me], NOW)
                .await,
            Ok(OfferState::Pending)
        );
        let held = replica.store.offer(vault).await.expect("read");
        assert_eq!(held.map(|o| o.home), Some(home));
        // The home widens the set after the admin read it.
        replica
            .receive_offer(home, vault, home, 1, &[me, other], NOW)
            .await
            .expect("offered again");
        assert!(matches!(
            replica.accept_offer_as_seen(vault, false, &read).await,
            Err(FedError::Refused(_))
        ));
        let read = OfferTerms {
            replicas: vec![me, other],
            ..read
        };
        let held = replica
            .accept_offer_as_seen(vault, false, &read)
            .await
            .expect("accepted as read");
        assert_eq!(held.home, home);
    }

    #[tokio::test]
    async fn a_request_left_over_from_before_a_promotion_does_not_restore_the_old_home() {
        use crate::ports::VaultRepo as _;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let other = identity(3, NOW, &Suite::IMPLEMENTED).server;
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        let vault = Owner::User(UserId::random());
        replica.store.set_owned(vault, false);
        replica
            .receive_offer(home, vault, home, 1, &[me, other], NOW)
            .await
            .expect("offered");
        // The vault has moved to another home under the next epoch since.
        let moved = VaultFederation {
            epoch: 2,
            ..VaultFederation::federated(vault, other, vec![me, home])
        };
        replica.store.put_vault(&moved).await.expect("moved");
        assert!(matches!(
            replica.accept_offer(vault).await,
            Err(FedError::Refused(_))
        ));
        assert_eq!(
            replica.store.get_vault(vault).await,
            Ok(Some(moved.clone()))
        );
        replica.retire_offer(&moved).await.expect("settled");
        let offer = replica.store.offer(vault).await.expect("read");
        assert_eq!(
            offer.map(|o| (o.home, o.state)),
            Some((other, OfferState::Accepted))
        );
    }

    #[tokio::test]
    async fn an_account_copied_from_another_server_is_taken_over_only_by_a_rehoming() {
        use crate::extra::{AccountStanding, FedAdminRepo as _};
        use crate::ports::VaultRepo as _;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (offerer, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        replica.pin_peer(&ia.descriptor, NOW).await.expect("pin");
        // This server holds the account as a copy that came from a third server.
        let user = UserId::random();
        let vault = Owner::User(user);
        replica.store.set_owned(vault, false);
        replica
            .store
            .set_account_standing(user, AccountStanding::Copy(ServerId::random()));

        // The offer is kept for the admin, who can't accept it as if the vault were new.
        assert_eq!(
            replica
                .receive_offer(offerer, vault, offerer, 1, &[me], NOW)
                .await,
            Ok(OfferState::Pending)
        );
        assert_eq!(
            replica.accept_offer(vault).await,
            Err(FedError::CopyFromAnotherServer)
        );
        assert!(
            replica
                .store
                .get_vault(vault)
                .await
                .expect("read")
                .is_none()
        );
        // As a re-homing it is accepted, and the offering server is the home.
        let held = replica
            .accept_offer_rehoming(vault, true)
            .await
            .expect("accepted");
        assert_eq!(held.home, offerer);

        // A copy that came from the offering server itself needs no such word.
        let same = UserId::random();
        replica.store.set_owned(Owner::User(same), false);
        replica
            .store
            .set_account_standing(same, AccountStanding::Copy(offerer));
        replica
            .receive_offer(offerer, Owner::User(same), offerer, 1, &[me], NOW)
            .await
            .expect("an offer");
        assert!(replica.accept_offer(Owner::User(same)).await.is_ok());
        assert!(
            replica
                .store
                .offer(Owner::User(same))
                .await
                .expect("read")
                .is_some()
        );
    }
    #[test]
    fn a_former_homes_sign_outs_are_overtaken_by_a_later_account_record() {
        let vault = Owner::Space(SpaceId::random());
        let (former, current) = (ServerId::random(), ServerId::random());
        let at = |signer, epoch, n, kind: &str| HomeRecord {
            vault,
            index: crate::home::home_index(epoch, n),
            epoch,
            kind: kind.to_owned(),
            payload: Vec::new(),
            signer,
        };
        let lists = |records: &[HomeRecord], home| -> Vec<u64> {
            let (_, signed_out) = about_member(records.iter(), home);
            signed_out.iter().map(|record| record.index).collect()
        };
        let old = at(former, 2, 1, members::SIGNED_OUT_KIND);
        let own = at(current, 3, 1, members::SIGNED_OUT_KIND);
        let account = at(current, 3, 2, members::KIND);

        // Alone it stands; an account record made after it overtakes it, and the home's own
        // list stands whichever came first.
        let alone = [old.clone()];
        assert_eq!(lists(&alone, current), [old.index]);
        let all = [old.clone(), own.clone(), account.clone()];
        assert_eq!(lists(&all, current), [own.index]);
        // Nothing newer than it: it stands, though its signer is home no more.
        let later = at(former, 2, 2, members::SIGNED_OUT_KIND);
        let inherited = at(former, 2, 1, members::HEIR_KIND);
        assert_eq!(lists(&[inherited, later.clone()], current), [later.index]);
    }

    /// The records of one space that can't be read don't hold back the other spaces'.
    #[tokio::test]
    async fn one_unreadable_space_does_not_stop_the_replay_of_the_others() {
        use crate::ports::HomeStatus;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (home, me) = (ia.server, ib.server);
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        let user = UserId::random();
        let spaces = [(); 2].map(|()| Owner::Space(SpaceId::random()));
        for vault in spaces {
            replica
                .store
                .put_vault(&VaultFederation::federated(vault, home, vec![me]))
                .await
                .expect("a vault");
            replica.store.set_members(vault, vec![user]);
            let claim = Inherited {
                origin: ServerId::random(),
                account: account(user),
            };
            let held = StoredHomeRecord {
                signed: Vec::new(),
                record: HomeRecord {
                    kind: members::HEIR_KIND.to_owned(),
                    payload: claim.to_payload(),
                    ..record(vault, home, &claim.account)
                },
                status: HomeStatus::Applied,
            };
            replica
                .store
                .put_home_record(&held)
                .await
                .expect("a record");
        }
        replica.store.set_unreadable(spaces[0]);

        assert_eq!(replica.replay_member_records().await, Ok(()));
        assert_eq!(replica.store.applied_accounts(), [(home, user)]);
    }
    /// The replay is the first time a replica hears these records: a former home's sign-out is
    /// applied though that home's own account record followed it and the space has moved on.
    #[tokio::test]
    async fn the_replay_applies_a_former_homes_sign_out() {
        use crate::ports::HomeStatus;
        let ia = identity(1, NOW, &Suite::IMPLEMENTED);
        let ib = identity(2, NOW, &Suite::IMPLEMENTED);
        let (former, me) = (ia.server, ib.server);
        let current = ServerId::random();
        let replica = Replica::new(MemoryStore::new(me), Arc::new(ib));
        let user = UserId::random();
        let vault = Owner::Space(SpaceId::random());
        let settings = VaultFederation {
            epoch: 2,
            ..VaultFederation::federated(vault, current, vec![me])
        };
        replica.store.put_vault(&settings).await.expect("a vault");
        replica.store.set_members(vault, vec![user]);
        let account = account(user);
        let gone = SignedOut {
            user,
            devices: vec![members::SignedOutDevice {
                id: kemlock_domain::DeviceId::random(),
                registered_at: 1_700_000_000,
                jkt: None,
            }],
        };
        let records = [
            (1, members::SIGNED_OUT_KIND, gone.to_payload()),
            (2, members::KIND, account.to_payload()),
        ];
        for (n, kind, payload) in records {
            let held = StoredHomeRecord {
                signed: Vec::new(),
                record: HomeRecord {
                    index: crate::home::home_index(1, n),
                    kind: kind.to_owned(),
                    payload,
                    ..record(vault, former, &account)
                },
                status: HomeStatus::Applied,
            };
            replica
                .store
                .put_home_record(&held)
                .await
                .expect("a record");
        }

        replica
            .store
            .set_account_standing(user, AccountStanding::Copy(former));

        assert_eq!(replica.replay_member_records().await, Ok(()));
        assert_eq!(replica.store.applied_sign_outs(), [(former, user)]);
        // The former home's account record is not put over the copy held.
        assert!(replica.store.applied_accounts().is_empty());
    }
}
