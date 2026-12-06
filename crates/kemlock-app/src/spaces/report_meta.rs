//! A space's sealed report metadata: one opaque blob per space, which the space reports run on
//! clients keep their settings in (the list of critical sites).
//!
//! The server never reads it. It is sealed by a client under the space key, and the server checks
//! only its size and who may write it. Reading takes any confirmed member; writing takes an Owner
//! or Admin. A write names the revision it replaces (`0` when there is none), so two admins can't
//! overwrite each other unseen, and the key version it is sealed under, which must be the space
//! key's current one, so a blob sealed under a replaced key is refused.

use super::error::SpacesError;
use super::ports::SpaceRepo;
use super::support::{load_state, record};
use crate::authenticate::Actor;
use crate::ports::{Clock, EventLog, StoreError};
use kemlock_domain::SpaceId;
use kemlock_domain::spaces::{SpaceError, SpaceRole};
use std::future::Future;
use time::OffsetDateTime;

/// The most a sealed blob may hold, in bytes.
pub const MAX_REPORT_META_BYTES: usize = 64 * 1024;

/// A space's report metadata, as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportMeta {
    pub space: SpaceId,
    /// The sealed blob.
    pub sealed: Vec<u8>,
    /// The version of the space key it is sealed under.
    pub key_version: u32,
    /// 1 for the first write, then one more each time.
    pub revision: u64,
    pub updated_at: OffsetDateTime,
}

/// Where the blobs are kept: one per space.
pub trait ReportMetaRepo: Send + Sync {
    fn report_meta(
        &self,
        space: SpaceId,
    ) -> impl Future<Output = Result<Option<ReportMeta>, StoreError>> + Send;

    /// Stores `meta` if the stored revision is `expected` (`0` for none): `false`, with nothing
    /// stored, when it is another. `meta.revision` is `expected + 1`.
    fn put_report_meta(
        &self,
        meta: ReportMeta,
        expected: u64,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// Why a write of the metadata was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportMetaError {
    /// A rule of the space, or the store.
    Space(SpacesError),
    /// The stored revision isn't the one the write named.
    Stale { current: u64 },
}

impl From<SpacesError> for ReportMetaError {
    fn from(e: SpacesError) -> Self {
        ReportMetaError::Space(e)
    }
}

impl From<StoreError> for ReportMetaError {
    fn from(e: StoreError) -> Self {
        ReportMetaError::Space(e.into())
    }
}

impl From<SpaceError> for ReportMetaError {
    fn from(e: SpaceError) -> Self {
        ReportMetaError::Space(e.into())
    }
}

#[derive(Debug)]
pub struct SpaceReportMeta<R, M, V, C> {
    pub spaces: R,
    pub meta: M,
    pub events: V,
    pub clock: C,
}

impl<R: SpaceRepo, M: ReportMetaRepo, V: EventLog, C: Clock> SpaceReportMeta<R, M, V, C> {
    /// The blob, for any confirmed member; `None` when none was ever written.
    pub async fn get(
        &self,
        actor: &Actor,
        space: SpaceId,
    ) -> Result<Option<ReportMeta>, SpacesError> {
        let state = load_state(&self.spaces, space).await?;
        state.confirmed_actor(actor.user)?;
        Ok(self.meta.report_meta(space).await?)
    }

    /// Replaces the blob, for a confirmed Owner or Admin, while the space isn't waiting for new
    /// keys. `expected` is the revision the writer last saw (`0` for none).
    pub async fn put(
        &self,
        actor: &Actor,
        space: SpaceId,
        sealed: Vec<u8>,
        key_version: u32,
        expected: u64,
    ) -> Result<ReportMeta, ReportMetaError> {
        let state = load_state(&self.spaces, space).await?;
        let me = state.confirmed_actor(actor.user)?;
        if !matches!(me.role, SpaceRole::Owner | SpaceRole::Admin) {
            return Err(SpaceError::Forbidden(
                "only an owner or an admin sets a space's report data",
            )
            .into());
        }
        state.ensure_keys_open()?;
        if sealed.is_empty() {
            return Err(SpaceError::Invalid("the sealed data is empty").into());
        }
        if sealed.len() > MAX_REPORT_META_BYTES {
            return Err(SpaceError::Invalid("the sealed data is over 64 KiB").into());
        }
        if key_version != state.space.key_version {
            return Err(SpaceError::StaleKeyVersion {
                current: state.space.key_version,
            }
            .into());
        }
        let now = self.clock.now();
        let current = self.meta.report_meta(space).await?;
        let stored = current.as_ref().map_or(0, |m| m.revision);
        if stored != expected {
            return Err(ReportMetaError::Stale { current: stored });
        }
        let meta = ReportMeta {
            space,
            sealed,
            key_version,
            revision: expected + 1,
            updated_at: now,
        };
        if !self.meta.put_report_meta(meta.clone(), expected).await? {
            // Another write got in between the read and this one.
            let now_stored = self.meta.report_meta(space).await?;
            return Err(ReportMetaError::Stale {
                current: now_stored.map_or(0, |m| m.revision),
            });
        }
        record(
            &self.events,
            actor,
            "space.report-meta.put",
            space.to_string(),
            now,
        )
        .await;
        Ok(meta)
    }
}
