//! `TwoFactorRepo` on `two_factor`.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::two_factor;
use kemlock_app::ports::{StoreError, TwoFactor, TwoFactorMethod, TwoFactorRepo};
use kemlock_domain::UserId;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder};

impl TwoFactorRepo for SqlStore {
    async fn list(&self, user: UserId) -> Result<Vec<TwoFactor>, StoreError> {
        two_factor::Entity::find()
            .filter(two_factor::Column::UserId.eq(user.0))
            .order_by_asc(two_factor::Column::Method)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(two_factor::Model::into_domain)
            .collect()
    }

    async fn put(&self, enrolment: &TwoFactor) -> Result<(), StoreError> {
        let conflict =
            OnConflict::columns([two_factor::Column::UserId, two_factor::Column::Method])
                .update_columns([
                    two_factor::Column::SealedSecret,
                    two_factor::Column::Enabled,
                    two_factor::Column::CreatedAt,
                ])
                .to_owned();
        let inserted = two_factor::Entity::insert(two_factor::active(enrolment))
            .on_conflict(conflict)
            .exec(self.writer())
            .await;
        match inserted {
            Ok(_) => {}
            // MySQL counts a replaced row with identical values as zero rows affected.
            Err(sea_orm::DbErr::RecordNotInserted) => {}
            Err(err) if is_unique_violation(&err) => return Err(StoreError::Duplicate),
            Err(err) => return Err(map_db(err)),
        }
        Ok(())
    }

    /// One conditional update on the secret read: a removal or a new enrolment since leaves it
    /// alone.
    async fn replace_if_sealed(&self, from: &[u8], to: &TwoFactor) -> Result<bool, StoreError> {
        let method = two_factor::method_str(to.method).to_owned();
        let updated = two_factor::Entity::update_many()
            .col_expr(
                two_factor::Column::SealedSecret,
                Expr::value(to.sealed_secret.clone()),
            )
            .col_expr(two_factor::Column::Enabled, Expr::value(to.enabled))
            .filter(two_factor::Column::UserId.eq(to.user.0))
            .filter(two_factor::Column::Method.eq(method))
            .filter(two_factor::Column::SealedSecret.eq(from.to_vec()))
            .exec(self.writer())
            .await
            .store()?;
        Ok(updated.rows_affected == 1)
    }

    async fn accept_totp_step(&self, user: UserId, step: u64) -> Result<bool, StoreError> {
        let step =
            i64::try_from(step).map_err(|_| StoreError::Backend("a TOTP step too large".into()))?;
        // One statement, so of two sign-ins presenting the same code exactly one changes the row.
        let result = two_factor::Entity::update_many()
            .col_expr(two_factor::Column::LastUsedStep, Expr::value(step))
            .filter(two_factor::Column::UserId.eq(user.0))
            .filter(two_factor::Column::Method.eq(two_factor::method_str(TwoFactorMethod::Totp)))
            .filter(
                Condition::any()
                    .add(two_factor::Column::LastUsedStep.is_null())
                    .add(two_factor::Column::LastUsedStep.lt(step)),
            )
            .exec(self.writer())
            .await
            .store()?;
        Ok(result.rows_affected == 1)
    }

    async fn remove(&self, user: UserId, method: TwoFactorMethod) -> Result<(), StoreError> {
        two_factor::Entity::delete_many()
            .filter(two_factor::Column::UserId.eq(user.0))
            .filter(two_factor::Column::Method.eq(two_factor::method_str(method)))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}
