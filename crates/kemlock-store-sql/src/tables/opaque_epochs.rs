//! `opaque_epochs`: versioned server OPRF `ServerSetup` records sealed under `ServerSeal`.

use crate::convert::{corrupt, from_i64_u32, utc};
use kemlock_app::ports::StoreError;
use kemlock_domain::{OpaqueEpoch, OpaqueEpochStatus};
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "opaque_epochs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub epoch: i64,
    pub status: String,
    pub sealed_setup: Vec<u8>,
    pub created_at: TimeDateTimeWithTimeZone,
    pub retired_at: Option<TimeDateTimeWithTimeZone>,
    pub sealed_opaque2_setup: Option<Vec<u8>>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub(crate) fn into_domain(self) -> Result<(OpaqueEpoch, Vec<u8>), StoreError> {
        let (meta, sealed_setup, _) = self.into_domain_v2()?;
        Ok((meta, sealed_setup))
    }

    #[allow(clippy::type_complexity)]
    pub(crate) fn into_domain_v2(
        self,
    ) -> Result<(OpaqueEpoch, Vec<u8>, Option<Vec<u8>>), StoreError> {
        let epoch = from_i64_u32(self.epoch, "opaque epoch")?;
        let status =
            OpaqueEpochStatus::parse(&self.status).ok_or_else(|| corrupt("opaque epoch status"))?;
        Ok((
            OpaqueEpoch {
                epoch,
                status,
                created_at: self.created_at,
                retired_at: self.retired_at,
            },
            self.sealed_setup,
            self.sealed_opaque2_setup,
        ))
    }
}

pub(crate) fn active(
    epoch: u32,
    status: OpaqueEpochStatus,
    sealed_setup: Vec<u8>,
    sealed_opaque2_setup: Option<Vec<u8>>,
    created_at: OffsetDateTime,
    retired_at: Option<OffsetDateTime>,
) -> ActiveModel {
    ActiveModel {
        epoch: Set(i64::from(epoch)),
        status: Set(status.as_str().to_owned()),
        sealed_setup: Set(sealed_setup),
        created_at: Set(utc(created_at)),
        retired_at: Set(retired_at.map(utc)),
        sealed_opaque2_setup: Set(sealed_opaque2_setup),
    }
}
