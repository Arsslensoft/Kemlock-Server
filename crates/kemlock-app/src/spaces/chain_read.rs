//! Reading a space's chain: the records, the seal hashes of one record, and the external changes
//! kept for the space's admins (docs/crypto.md, "Space chain": G1 to G5).

use super::chain::{ChainHead, PendingExternal, SpaceChainRepo, StoredRecord, StoredSeal};
use super::ports::SpaceRepo;
use super::support::record;
use crate::authenticate::Actor;
use crate::ports::{Clock, EventLog, StoreError, UserRepo};
use kemlock_domain::SpaceId;
use kemlock_domain::spaces::{MemberState, SpaceRole};
use uuid::Uuid;

/// Why a chain couldn't be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainReadError {
    /// No such space, or the caller isn't an invited or confirmed member of it (G3): a removed
    /// member gets this too, as for every other space route.
    NotFound,
    Forbidden,
    Store(String),
}

impl From<StoreError> for ChainReadError {
    fn from(e: StoreError) -> Self {
        ChainReadError::Store(e.to_string())
    }
}

/// The caller's row in the space, when they are invited, accepted or confirmed.
async fn member_row<R: SpaceRepo>(
    spaces: &R,
    actor: &Actor,
    space: SpaceId,
) -> Result<kemlock_domain::spaces::Member, ChainReadError> {
    spaces
        .memberships(actor.user)
        .await?
        .into_iter()
        .find(|m| m.space == space && m.state != MemberState::Revoked)
        .ok_or(ChainReadError::NotFound)
}

/// The most records one page of a chain holds.
pub const MAX_CHAIN_PAGE_RECORDS: u32 = 500;

/// About the most one page weighs as the route answers it: past this it holds one record only.
pub const MAX_CHAIN_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// One page of a chain, and whether records follow its last one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainPage {
    pub records: Vec<StoredRecord>,
    pub more: bool,
}

/// About what a record weighs in an answer: its bytes in base64, and the JSON around them.
fn answer_size(record: &StoredRecord) -> usize {
    let bytes = record.entry.len()
        + record.signature.len()
        + record.cosignature.as_ref().map_or(0, Vec::len);
    bytes / 3 * 4 + 64
}

/// How many of `records` one page of at most `limit` holds: as many as keep within
/// [`MAX_CHAIN_PAGE_BYTES`], and at least one when there is one.
fn page_len(records: &[StoredRecord], limit: usize) -> usize {
    let mut size = 0;
    records
        .iter()
        .take(limit)
        .take_while(|record| {
            size += answer_size(record);
            size <= MAX_CHAIN_PAGE_BYTES
        })
        .count()
        .max(1)
        .min(records.len())
}

/// `GET /kem/v1/spaces/{id}/chain`: the whole chain, or from a `seq`, or one page of it.
#[derive(Debug)]
pub struct GetChain<R> {
    pub spaces: R,
}

impl<R: SpaceRepo + SpaceChainRepo> GetChain<R> {
    /// The records with `seq >= from`: an empty list past the head or for a space with no chain.
    pub async fn execute(
        &self,
        actor: &Actor,
        space: SpaceId,
        from: u64,
    ) -> Result<Vec<StoredRecord>, ChainReadError> {
        member_row(&self.spaces, actor, space).await?;
        Ok(self.spaces.chain_records(space, from).await?)
    }

    /// The first page of the records with `seq >= from`: at most `limit` of them and about
    /// [`MAX_CHAIN_PAGE_BYTES`], and at least one when there is one.
    pub async fn page(
        &self,
        actor: &Actor,
        space: SpaceId,
        from: u64,
        limit: u32,
    ) -> Result<ChainPage, ChainReadError> {
        member_row(&self.spaces, actor, space).await?;
        let limit = limit.clamp(1, MAX_CHAIN_PAGE_RECORDS);
        // One more than the page holds, to know whether any follow.
        let mut records = self
            .spaces
            .chain_records_up_to(space, from, limit + 1)
            .await?;
        let keep = page_len(&records, limit as usize);
        let more = records.len() > keep;
        records.truncate(keep);
        Ok(ChainPage { records, more })
    }

    /// The head, for a caller who is a member.
    pub async fn head(
        &self,
        actor: &Actor,
        space: SpaceId,
    ) -> Result<Option<ChainHead>, ChainReadError> {
        member_row(&self.spaces, actor, space).await?;
        Ok(self.spaces.chain_head(space).await?)
    }
}

/// `GET /kem/v1/spaces/{id}/chain/{seq}/seals`: the sealed keys record `seq` committed.
#[derive(Debug)]
pub struct GetChainSeals<R> {
    pub spaces: R,
}

impl<R: SpaceRepo + SpaceChainRepo> GetChainSeals<R> {
    /// The boxes of one record, sorted by key then member. A `seq` past the head is not found.
    pub async fn execute(
        &self,
        actor: &Actor,
        space: SpaceId,
        seq: u64,
    ) -> Result<Vec<StoredSeal>, ChainReadError> {
        member_row(&self.spaces, actor, space).await?;
        let head = self
            .spaces
            .chain_head(space)
            .await?
            .ok_or(ChainReadError::NotFound)?;
        if seq > head.seq {
            return Err(ChainReadError::NotFound);
        }
        let mut seals = self.spaces.chain_seals(space, seq).await?;
        seals.sort_by_key(|s| (s.key, s.member, s.version));
        Ok(seals)
    }
}

/// The external changes kept for the space's Owners and Admins to sign as records (mode `queue`).
#[derive(Debug)]
pub struct PendingChanges<R, U, V, C> {
    pub spaces: R,
    pub users: U,
    pub events: V,
    pub clock: C,
}

impl<R: SpaceRepo + SpaceChainRepo, U: UserRepo, V: EventLog, C: Clock> PendingChanges<R, U, V, C> {
    async fn admin(&self, actor: &Actor, space: SpaceId) -> Result<(), ChainReadError> {
        let row = member_row(&self.spaces, actor, space).await?;
        if row.state == MemberState::Confirmed
            && matches!(row.role, SpaceRole::Owner | SpaceRole::Admin)
        {
            Ok(())
        } else {
            Err(ChainReadError::Forbidden)
        }
    }

    pub async fn list(
        &self,
        actor: &Actor,
        space: SpaceId,
    ) -> Result<Vec<PendingExternal>, ChainReadError> {
        self.admin(actor, space).await?;
        let mut list = self.spaces.pending_external(space).await?;
        for item in &mut list {
            if item.email.is_none()
                && let Some(user) = self.users.by_id(item.account).await?
            {
                item.email = Some(user.email.as_str().to_owned());
            }
        }
        Ok(list)
    }

    pub async fn dismiss(
        &self,
        actor: &Actor,
        space: SpaceId,
        id: Uuid,
    ) -> Result<bool, ChainReadError> {
        self.admin(actor, space).await?;
        let gone = self.spaces.dismiss_external(space, id).await?;
        if gone {
            record(
                &self.events,
                actor,
                "space.chain.pending.drop",
                format!("{space}/{id}"),
                self.clock.now(),
            )
            .await;
        }
        Ok(gone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(bytes: usize) -> StoredRecord {
        StoredRecord {
            seq: 0,
            link: [0; 32],
            epoch: 1,
            by: kemlock_domain::UserId::random(),
            at: 0,
            entry: vec![0; bytes],
            signature: Vec::new(),
            cosignature: None,
        }
    }

    #[test]
    fn a_page_stops_at_the_byte_limit_and_holds_at_least_one_record() {
        // Each weighs about 1.3 MB in an answer: three fit in 4 MiB, a fourth does not.
        let records = vec![record(1_000_000); 6];
        assert_eq!(page_len(&records, 500), 3);
        assert_eq!(page_len(&records, 2), 2);
        let large = vec![record(8 * 1024 * 1024); 2];
        assert_eq!(page_len(&large, 500), 1);
        assert_eq!(page_len(&[], 500), 0);
    }
}
