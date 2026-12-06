//! `EmailProofRepo` on `report_email_proofs`.

use crate::error::{StoreResult, map_db};
use crate::store::SqlStore;
use crate::tables::report_email_proofs;
use kemlock_app::ports::StoreError;
use kemlock_app::reports::{EmailProofRecord, EmailProofRepo};
use kemlock_domain::UserId;
use sea_orm::EntityTrait;
use sea_orm::sea_query::OnConflict;
use time::OffsetDateTime;

impl EmailProofRepo for SqlStore {
    async fn email_proof(&self, user: UserId) -> Result<Option<EmailProofRecord>, StoreError> {
        Ok(report_email_proofs::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .map(report_email_proofs::Model::into_domain))
    }

    /// An upsert on the account: a new proof replaces the one before.
    async fn put_email_proof(
        &self,
        user: UserId,
        email_mac: &[u8],
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let conflict = OnConflict::column(report_email_proofs::Column::UserId)
            .update_columns([
                report_email_proofs::Column::EmailMac,
                report_email_proofs::Column::ProvenAt,
            ])
            .to_owned();
        let written =
            report_email_proofs::Entity::insert(report_email_proofs::active(user.0, email_mac, at))
                .on_conflict(conflict)
                .exec(self.writer())
                .await;
        match written {
            Ok(_) => Ok(()),
            Err(err) => Err(map_db(err)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_app::ports::UserRepo;
    use kemlock_domain::{Email, KdfParams, Role, User};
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
    async fn a_proof_is_kept_replaced_and_read_back() {
        let (store, user) = store_with_user().await;
        assert_eq!(store.email_proof(user).await, Ok(None));

        store
            .put_email_proof(user, &[1; 32], AT)
            .await
            .expect("a proof is kept");
        let first = store
            .email_proof(user)
            .await
            .expect("it reads")
            .expect("there is one");
        assert_eq!(first.email_mac, vec![1; 32]);
        assert_eq!(first.proven_at, AT);

        let later = datetime!(2026-12-06 11:30:00 UTC);
        store
            .put_email_proof(user, &[2; 32], later)
            .await
            .expect("a new proof replaces it");
        let second = store
            .email_proof(user)
            .await
            .expect("it reads")
            .expect("there is one");
        assert_eq!(second.email_mac, vec![2; 32]);
        assert_eq!(second.proven_at, later);
    }

    #[tokio::test]
    async fn a_proof_for_no_account_is_refused() {
        let (store, _) = store_with_user().await;
        assert!(
            store
                .put_email_proof(UserId::random(), &[1; 32], AT)
                .await
                .is_err(),
            "the foreign key holds"
        );
    }
}
