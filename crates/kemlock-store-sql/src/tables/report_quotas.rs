//! `report_quotas`: per account and kind, how much of a daily allowance of the security reports is
//! used (breached-account lookups, mails that prove the email). Kept in the database so the count
//! holds across restarts and replicas. No row means nothing used.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "report_quotas")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: Uuid,
    /// What is counted: `DailyCount::code`.
    #[sea_orm(primary_key, auto_increment = false)]
    pub kind: i16,
    /// When the current window began (Unix seconds).
    pub window_start: i64,
    /// What was used in the window.
    pub count: i64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
