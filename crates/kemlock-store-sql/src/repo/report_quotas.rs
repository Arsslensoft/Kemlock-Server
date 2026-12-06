//! `ReportQuotas` on `report_quotas`.
//!
//! A reservation reads the account's row, works out the next state with [`Quota::reserve`], and
//! writes it back only if the row still holds what was read (a compare-and-swap, as
//! `second_step_attempts` does), so two requests never both read the same count. The loop gives up
//! after [`RESERVE_RETRIES`] lost races and refuses with a one-second wait.

use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::report_quotas;
use kemlock_app::ports::StoreError;
use kemlock_app::reports::{DAILY_WINDOW_SECS, DailyCount, Quota, ReportQuotas};
use kemlock_app::second_step_guard::Reservation;
use kemlock_domain::UserId;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::Expr;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

/// How many times a change retries after another request changed the row under it.
const RESERVE_RETRIES: u32 = 32;

impl SqlStore {
    /// The account's row of `what`, read from the writer: a replica's lagging copy would hand out
    /// uses that were already spent.
    async fn quota_row(
        &self,
        user: UserId,
        what: DailyCount,
    ) -> Result<Option<report_quotas::Model>, StoreError> {
        report_quotas::Entity::find_by_id((user.0, what.code()))
            .one(self.writer())
            .await
            .store()
    }

    /// Moves the stored state from `row` (what was read; none if there was no row) to `after`.
    /// `Ok(true)` when it moved, `Ok(false)` when another request changed the row first.
    async fn move_quota(
        &self,
        user: UserId,
        what: DailyCount,
        row: Option<&report_quotas::Model>,
        after: Quota,
    ) -> Result<bool, StoreError> {
        match row {
            None => {
                let inserted = report_quotas::Entity::insert(report_quotas::ActiveModel {
                    user_id: Set(user.0),
                    kind: Set(what.code()),
                    window_start: Set(after.window_start),
                    count: Set(after.count),
                })
                .exec(self.writer())
                .await;
                match inserted {
                    Ok(_) => Ok(true),
                    // Another request made the row first: read it and add to it.
                    Err(err) if is_unique_violation(&err) => Ok(false),
                    Err(err) => Err(map_db(err)),
                }
            }
            Some(row) => {
                let moved = report_quotas::Entity::update_many()
                    .col_expr(
                        report_quotas::Column::WindowStart,
                        Expr::value(after.window_start),
                    )
                    .col_expr(report_quotas::Column::Count, Expr::value(after.count))
                    .filter(report_quotas::Column::UserId.eq(user.0))
                    .filter(report_quotas::Column::Kind.eq(what.code()))
                    .filter(report_quotas::Column::WindowStart.eq(row.window_start))
                    .filter(report_quotas::Column::Count.eq(row.count))
                    .exec(self.writer())
                    .await
                    .store()?;
                Ok(moved.rows_affected == 1)
            }
        }
    }
}

fn quota_of(row: Option<&report_quotas::Model>) -> Quota {
    row.map(|row| Quota {
        window_start: row.window_start,
        count: row.count,
    })
    .unwrap_or_default()
}

impl ReportQuotas for SqlStore {
    async fn reserve_daily(
        &self,
        user: UserId,
        what: DailyCount,
        now: i64,
        limit: u32,
    ) -> Result<Reservation, StoreError> {
        for _ in 0..RESERVE_RETRIES {
            let row = self.quota_row(user, what).await?;
            let before = quota_of(row.as_ref());
            let (after, answer) = before.reserve(now, limit, DAILY_WINDOW_SECS);
            if after == before || self.move_quota(user, what, row.as_ref(), after).await? {
                return Ok(answer);
            }
        }
        Ok(Reservation::Wait(1))
    }

    async fn refund_daily(
        &self,
        user: UserId,
        what: DailyCount,
        now: i64,
    ) -> Result<(), StoreError> {
        for _ in 0..RESERVE_RETRIES {
            let Some(row) = self.quota_row(user, what).await? else {
                return Ok(());
            };
            let before = quota_of(Some(&row));
            let after = before.refund(now, DAILY_WINDOW_SECS);
            if after == before || self.move_quota(user, what, Some(&row), after).await? {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_app::ports::UserRepo;
    use kemlock_domain::{Email, KdfParams, Role, User};
    use time::OffsetDateTime;
    use time::macros::datetime;
    use uuid::Uuid;

    const AT: OffsetDateTime = datetime!(2026-12-05 10:00:00 UTC);

    async fn store_with_user() -> (SqlStore, UserId) {
        let store = SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory store");
        let user = User {
            id: UserId::random(),
            email: Email::parse("ada@example.org").expect("valid"),
            name: None,
            role: Role::User,
            kdf: KdfParams::new_account([1; 16]),
            opaque_record: None,
            wrapped_root_key: vec![2; 92],
            public_bundle: vec![3; 100],
            bundle_signature: vec![4; 100],
            sealed_private_keys: vec![5; 100],
            key_version: 1,
            security_stamp: Uuid::new_v4(),
            created_at: AT,
            updated_at: AT,
        };
        UserRepo::insert(&store, &user).await.expect("a user");
        (store, user.id)
    }

    #[tokio::test]
    async fn a_day_allows_the_limit_and_refuses_the_rest_until_it_ends() {
        let (store, user) = store_with_user().await;
        for _ in 0..3 {
            let got = store
                .reserve_daily(user, DailyCount::BreachLookup, 1_000, 3)
                .await;
            assert_eq!(got, Ok(Reservation::Granted));
        }
        let over = store
            .reserve_daily(user, DailyCount::BreachLookup, 1_500, 3)
            .await;
        assert_eq!(
            over,
            Ok(Reservation::Wait(
                u64::try_from(DAILY_WINDOW_SECS - 500).expect("positive")
            ))
        );
        let next_day = store
            .reserve_daily(user, DailyCount::BreachLookup, 1_000 + DAILY_WINDOW_SECS, 3)
            .await;
        assert_eq!(next_day, Ok(Reservation::Granted), "a new window");
    }

    #[tokio::test]
    async fn the_kinds_count_apart_and_a_refund_gives_a_use_back() {
        let (store, user) = store_with_user().await;
        let lookups = DailyCount::BreachLookup;
        let mails = DailyCount::ProofMail;
        assert_eq!(
            store.reserve_daily(user, lookups, 1_000, 1).await,
            Ok(Reservation::Granted)
        );
        assert!(matches!(
            store.reserve_daily(user, lookups, 1_001, 1).await,
            Ok(Reservation::Wait(_))
        ));
        assert_eq!(
            store.reserve_daily(user, mails, 1_001, 1).await,
            Ok(Reservation::Granted),
            "a mail is not a lookup"
        );
        store
            .refund_daily(user, lookups, 1_002)
            .await
            .expect("refunded");
        assert_eq!(
            store.reserve_daily(user, lookups, 1_003, 1).await,
            Ok(Reservation::Granted),
            "the refunded use is free again"
        );
        // Refunding what was never used, or twice, never goes below none.
        store.refund_daily(user, mails, 1_004).await.expect("ok");
        store.refund_daily(user, mails, 1_005).await.expect("ok");
        assert_eq!(
            store.reserve_daily(user, mails, 1_006, 1).await,
            Ok(Reservation::Granted)
        );
        assert!(matches!(
            store.reserve_daily(user, mails, 1_007, 1).await,
            Ok(Reservation::Wait(_))
        ));
    }

    #[tokio::test]
    async fn the_count_survives_a_new_handle_on_the_same_database_and_goes_with_the_account() {
        let (store, user) = store_with_user().await;
        store
            .reserve_daily(user, DailyCount::ProofMail, 1_000, 1)
            .await
            .expect("reserved");
        // What a restarted process or another replica sees: the same rows.
        let again = store.clone();
        assert!(matches!(
            again
                .reserve_daily(user, DailyCount::ProofMail, 1_001, 1)
                .await,
            Ok(Reservation::Wait(_))
        ));
        assert!(
            store
                .reserve_daily(UserId::random(), DailyCount::ProofMail, 1_000, 1)
                .await
                .is_err(),
            "the foreign key holds"
        );
    }
}
