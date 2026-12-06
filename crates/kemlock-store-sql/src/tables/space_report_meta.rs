//! `space_report_meta`: a space's sealed blob of report settings, one row per space.

use crate::convert::{from_i64, from_i64_u32};
use kemlock_app::ports::StoreError;
use kemlock_app::spaces::ReportMeta;
use kemlock_domain::SpaceId;
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "space_report_meta")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub space_id: Uuid,
    /// Sealed by a client under the space key; never opened here.
    pub sealed: Vec<u8>,
    pub key_version: i64,
    pub revision: i64,
    /// Unix seconds.
    pub updated_at: i64,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("space_id", &self.space_id)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub(crate) fn into_domain(self) -> Result<ReportMeta, StoreError> {
        Ok(ReportMeta {
            space: SpaceId(self.space_id),
            sealed: self.sealed,
            key_version: from_i64_u32(self.key_version, "report meta key version")?,
            revision: from_i64(self.revision, "report meta revision")?,
            updated_at: OffsetDateTime::from_unix_timestamp(self.updated_at)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
        })
    }
}
