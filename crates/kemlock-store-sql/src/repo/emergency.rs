//! `EmergencyRepo` on `emergency_access`.

use crate::convert::utc;
use crate::error::StoreResult;
use crate::owner_lock::begin_locked_at;
use crate::store::SqlStore;
use crate::tables::emergency_access;
use kemlock_app::emergency::EmergencyRepo;
use kemlock_app::ports::StoreError;
use kemlock_domain::unlock::{EmergencyGrant, EmergencyState, GrantId};
use kemlock_domain::{Email, UserId};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::{ColumnTrait, Condition, EntityTrait, QueryFilter, QueryOrder};
use time::OffsetDateTime;

fn into_grants(rows: Vec<emergency_access::Model>) -> Result<Vec<EmergencyGrant>, StoreError> {
    rows.into_iter()
        .map(emergency_access::Model::into_domain)
        .collect()
}

impl EmergencyRepo for SqlStore {
    /// `Duplicate` when the grantor already named that email (the unique index refuses it).
    async fn insert_grant(&self, grant: &EmergencyGrant) -> Result<(), StoreError> {
        emergency_access::Entity::insert(emergency_access::active(grant)?)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn grant(&self, id: GrantId) -> Result<Option<EmergencyGrant>, StoreError> {
        emergency_access::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .map(emergency_access::Model::into_domain)
            .transpose()
    }

    async fn grants_of_grantor(&self, grantor: UserId) -> Result<Vec<EmergencyGrant>, StoreError> {
        into_grants(
            emergency_access::Entity::find()
                .filter(emergency_access::Column::GrantorId.eq(grantor.0))
                .order_by_asc(emergency_access::Column::CreatedAt)
                .order_by_asc(emergency_access::Column::Id)
                .all(self.reader())
                .await
                .store()?,
        )
    }

    async fn grants_for_email(&self, email: &Email) -> Result<Vec<EmergencyGrant>, StoreError> {
        into_grants(
            emergency_access::Entity::find()
                .filter(emergency_access::Column::GranteeEmail.eq(email.as_str()))
                .order_by_asc(emergency_access::Column::CreatedAt)
                .order_by_asc(emergency_access::Column::Id)
                .all(self.reader())
                .await
                .store()?,
        )
    }

    /// `UPDATE … WHERE id = ? AND state = ?`: of the grantor's refusal and the timer's approval
    /// racing, the update that finds the old state wins and the other changes no row.
    async fn save_grant(
        &self,
        grant: &EmergencyGrant,
        from: EmergencyState,
    ) -> Result<bool, StoreError> {
        self.save_grant_at(grant, from, None, None).await
    }

    /// The same, and (each only when given) only if the row's `updated_at` is still `version`, and
    /// only if the grantor's key is still at `key_version`. A grant that was refused and asked for
    /// again is running again with a new wait, in the same state as when it was read, but it is
    /// not the grant the timer read.
    async fn save_grant_at(
        &self,
        grant: &EmergencyGrant,
        from: EmergencyState,
        version: Option<OffsetDateTime>,
        key_version: Option<u32>,
    ) -> Result<bool, StoreError> {
        write_grant(self, grant, from, version, key_version).await
    }

    async fn recovering_grants(&self) -> Result<Vec<EmergencyGrant>, StoreError> {
        into_grants(
            emergency_access::Entity::find()
                .filter(
                    emergency_access::Column::State.eq(EmergencyState::RecoveryInitiated.as_str()),
                )
                .order_by_asc(emergency_access::Column::RecoveryInitiatedAt)
                .all(self.reader())
                .await
                .store()?,
        )
    }

    async fn request_told_at(&self, id: GrantId) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(emergency_access::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .and_then(|row| row.request_told_at))
    }

    async fn request_first_told_at(
        &self,
        id: GrantId,
    ) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(emergency_access::Entity::find_by_id(id.0)
            .one(self.reader())
            .await
            .store()?
            .and_then(|row| row.request_first_told_at))
    }

    async fn note_request_mailed(
        &self,
        id: GrantId,
        since: OffsetDateTime,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        self.note_request_seen(id, since, at).await?;
        let row = emergency_access::ActiveModel {
            request_told_at: Set(Some(utc(at.max(since)))),
            ..Default::default()
        };
        emergency_access::Entity::update_many()
            .set(row)
            .filter(emergency_access::Column::Id.eq(id.0))
            .filter(request_runs(since))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// One `UPDATE`, so of two warnings racing the first one stays.
    async fn note_request_seen(
        &self,
        id: GrantId,
        since: OffsetDateTime,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = emergency_access::ActiveModel {
            // A replica whose clock is a little behind would else note a time before the request.
            request_first_told_at: Set(Some(utc(at.max(since)))),
            ..Default::default()
        };
        emergency_access::Entity::update_many()
            .set(row)
            .filter(emergency_access::Column::Id.eq(id.0))
            .filter(request_runs(since))
            .filter(
                Condition::any()
                    .add(emergency_access::Column::RequestFirstToldAt.is_null())
                    .add(emergency_access::Column::RequestFirstToldAt.lt(utc(since))),
            )
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn remove_grant(&self, id: GrantId) -> Result<(), StoreError> {
        emergency_access::Entity::delete_by_id(id.0)
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}

/// The request that began at `since` is the one running: a mail about an earlier one, refused while
/// the mail was on its way, is no warning about the next.
fn request_runs(since: OffsetDateTime) -> Condition {
    Condition::all()
        .add(emergency_access::Column::State.eq(EmergencyState::RecoveryInitiated.as_str()))
        .add(emergency_access::Column::RecoveryInitiatedAt.lte(utc(since)))
}

/// Writes the grant's mutable fields when its state is `from` (and, when given, its `updated_at`
/// is `version`), under the grantor's lock; a wrap for a key version that is no longer the
/// account's (`key_version`, when given) is refused. Says whether a row was written.
async fn write_grant(
    store: &SqlStore,
    grant: &EmergencyGrant,
    from: EmergencyState,
    version: Option<OffsetDateTime>,
    key_version: Option<u32>,
) -> Result<bool, StoreError> {
    // A request that begins has had no warning yet, whatever an earlier one had.
    let begins = grant.state == EmergencyState::RecoveryInitiated && from != grant.state;
    let mutable = emergency_access::ActiveModel {
        id: NotSet,
        grantor_id: NotSet,
        grantee_email: NotSet,
        grantee_id: Set(grant.grantee.map(|u| u.0)),
        kind: NotSet,
        wait_days: NotSet,
        state: Set(grant.state.as_str().to_owned()),
        sealed_key: Set(grant.sealed_key.clone()),
        recovery_initiated_at: Set(grant.recovery_initiated_at.map(utc)),
        created_at: NotSet,
        updated_at: Set(utc(grant.updated_at)),
        request_told_at: if begins { Set(None) } else { NotSet },
        request_first_told_at: if begins { Set(None) } else { NotSet },
    };
    // The grant may hold a box of the grantor's root key: written under the grantor's lock.
    let txn = begin_locked_at(store, grant.grantor, key_version).await?;
    let mut update = emergency_access::Entity::update_many()
        .set(mutable)
        .filter(emergency_access::Column::Id.eq(grant.id.0))
        .filter(emergency_access::Column::State.eq(from.as_str()));
    if let Some(version) = version {
        update = update.filter(emergency_access::Column::UpdatedAt.eq(utc(version)));
    }
    let result = update.exec(&txn).await.store()?;
    txn.commit().await.store()?;
    Ok(result.rows_affected == 1)
}
