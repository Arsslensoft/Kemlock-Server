//! `report_email_proofs`: an account's proof that it reads its own mailbox, as a keyed hash of the
//! address that was proven.

use crate::convert::utc;
use kemlock_app::reports::EmailProofRecord;
use sea_orm::ActiveValue::Set;
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "report_email_proofs")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    /// HMAC-SHA-256 of the proven address, 32 bytes.
    pub email_mac: Vec<u8>,
    pub proven_at: TimeDateTimeWithTimeZone,
}

impl std::fmt::Debug for Model {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Model")
            .field("user_id", &self.user_id)
            .field("proven_at", &self.proven_at)
            .finish_non_exhaustive()
    }
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub(crate) fn into_domain(self) -> EmailProofRecord {
        EmailProofRecord {
            email_mac: self.email_mac,
            proven_at: self.proven_at,
        }
    }
}

pub(crate) fn active(user: Uuid, email_mac: &[u8], at: OffsetDateTime) -> ActiveModel {
    ActiveModel {
        user_id: Set(user),
        email_mac: Set(email_mac.to_vec()),
        proven_at: Set(utc(at)),
    }
}
