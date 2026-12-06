//! `change_password_requests`: the live asks of a space's managers that the editors of an item
//! change its password. One row per space and item.

use kemlock_app::spaces::ChangePasswordRequest;
use sea_orm::entity::prelude::*;
use time::OffsetDateTime;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "change_password_requests")]
pub struct Model {
    pub id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub space_id: Uuid,
    #[sea_orm(primary_key, auto_increment = false)]
    pub item_id: Uuid,
    pub requested_by: Uuid,
    /// Unix seconds.
    pub requested_at: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

impl Model {
    pub(crate) fn into_domain(self) -> ChangePasswordRequest {
        ChangePasswordRequest {
            id: self.id,
            space: kemlock_domain::SpaceId(self.space_id),
            item: kemlock_domain::ItemId(self.item_id),
            requested_by: kemlock_domain::UserId(self.requested_by),
            requested_at: OffsetDateTime::from_unix_timestamp(self.requested_at)
                .unwrap_or(OffsetDateTime::UNIX_EPOCH),
        }
    }
}
