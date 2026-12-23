//! `RecoveryCodeRepo` on `two_factor_recovery`.

use crate::error::{StoreResult, map_db};
use crate::owner_lock::begin_locked;
use crate::store::SqlStore;
use crate::tables::{two_factor, two_factor_recovery};
use kemlock_app::ports::StoreError;
use kemlock_app::two_step::RecoveryCodeRepo;
use kemlock_domain::UserId;
use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use time::OffsetDateTime;

impl RecoveryCodeRepo for SqlStore {
    async fn recovery_code(&self, user: UserId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(two_factor_recovery::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .map(|row| row.sealed_code))
    }

    async fn put_recovery_code_if_absent(
        &self,
        user: UserId,
        sealed: &[u8],
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let inserted =
            two_factor_recovery::Entity::insert(two_factor_recovery::active(user.0, sealed, at))
                .on_conflict(
                    OnConflict::column(two_factor_recovery::Column::UserId)
                        .do_nothing()
                        .to_owned(),
                )
                .exec(self.writer())
                .await;
        match inserted {
            Ok(_) => Ok(true),
            // The account has a code already: the conflict did nothing.
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(false),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn replace_recovery_code(
        &self,
        user: UserId,
        was: Option<&[u8]>,
        sealed: &[u8],
        at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let txn = begin_locked(self, user).await?;
        let held = two_factor_recovery::Entity::find_by_id(user.0)
            .one(&txn)
            .await
            .store()?
            .map(|row| row.sealed_code);
        if held.as_deref() != was {
            return Ok(false);
        }
        two_factor_recovery::Entity::delete_by_id(user.0)
            .exec(&txn)
            .await
            .store()?;
        two_factor_recovery::Entity::insert(two_factor_recovery::active(user.0, sealed, at))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(true)
    }

    async fn remove_recovery_code(&self, user: UserId) -> Result<bool, StoreError> {
        let removed = two_factor_recovery::Entity::delete_many()
            .filter(two_factor_recovery::Column::UserId.eq(user.0))
            .exec(self.writer())
            .await
            .store()?
            .rows_affected;
        Ok(removed > 0)
    }

    async fn spend_recovery_code(&self, user: UserId, sealed: &[u8]) -> Result<bool, StoreError> {
        // Under the account's lock, so no method is turned on between the two deletes.
        let txn = begin_locked(self, user).await?;
        let spent = two_factor_recovery::Entity::delete_many()
            .filter(two_factor_recovery::Column::UserId.eq(user.0))
            .filter(two_factor_recovery::Column::SealedCode.eq(sealed.to_vec()))
            .exec(&txn)
            .await
            .store()?
            .rows_affected;
        if spent == 0 {
            return Ok(false);
        }
        two_factor::Entity::delete_many()
            .filter(two_factor::Column::UserId.eq(user.0))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_app::ports::{TwoFactor, TwoFactorMethod, TwoFactorRepo, UserRepo};
    use kemlock_domain::{Email, KdfParams, Role, User};
    use time::macros::datetime;
    use uuid::Uuid;

    const AT: OffsetDateTime = datetime!(2026-11-25 10:00:00 UTC);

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
    async fn spending_the_code_removes_it_and_every_method_or_nothing() {
        let (store, user) = store_with_user().await;
        TwoFactorRepo::put(
            &store,
            &TwoFactor {
                user,
                method: TwoFactorMethod::Totp,
                sealed_secret: vec![7; 40],
                enabled: true,
                created_at: AT,
            },
        )
        .await
        .expect("a method");
        store
            .put_recovery_code_if_absent(user, &[1, 2, 3], AT)
            .await
            .expect("a code");

        assert_eq!(store.spend_recovery_code(user, &[9]).await, Ok(false));
        assert_eq!(
            TwoFactorRepo::list(&store, user).await.expect("list").len(),
            1,
            "another code takes nothing"
        );
        assert_eq!(store.spend_recovery_code(user, &[1, 2, 3]).await, Ok(true));
        assert_eq!(store.recovery_code(user).await, Ok(None));
        assert!(
            TwoFactorRepo::list(&store, user)
                .await
                .expect("list")
                .is_empty()
        );
        assert_eq!(store.spend_recovery_code(user, &[1, 2, 3]).await, Ok(false));
    }

    #[tokio::test]
    async fn a_code_is_stored_once_read_back_and_removed_once() {
        let (store, user) = store_with_user().await;
        assert_eq!(store.recovery_code(user).await, Ok(None));
        assert_eq!(store.remove_recovery_code(user).await, Ok(false));

        assert_eq!(
            store
                .put_recovery_code_if_absent(user, &[1, 2, 3], AT)
                .await,
            Ok(true)
        );
        assert_eq!(
            store
                .put_recovery_code_if_absent(user, &[9, 9, 9], AT)
                .await,
            Ok(false),
            "an account that has a code keeps it"
        );
        assert_eq!(store.recovery_code(user).await, Ok(Some(vec![1, 2, 3])));

        // Replaced only while it is the one that was read.
        assert_eq!(
            store
                .replace_recovery_code(user, Some(&[9]), &[6], AT)
                .await,
            Ok(false)
        );
        assert_eq!(
            store.replace_recovery_code(user, None, &[6], AT).await,
            Ok(false)
        );
        assert_eq!(
            store
                .replace_recovery_code(user, Some(&[1, 2, 3]), &[6], AT)
                .await,
            Ok(true)
        );
        assert_eq!(store.recovery_code(user).await, Ok(Some(vec![6])));

        assert_eq!(store.remove_recovery_code(user).await, Ok(true));
        assert_eq!(
            store.remove_recovery_code(user).await,
            Ok(false),
            "the second of two racing calls finds nothing"
        );
        assert_eq!(store.recovery_code(user).await, Ok(None));
        assert_eq!(
            store.put_recovery_code_if_absent(user, &[4, 5], AT).await,
            Ok(true),
            "and a new one can be made after"
        );
    }
}
