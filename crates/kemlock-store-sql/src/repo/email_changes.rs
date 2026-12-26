//! `ProfileRepo` on `sso_identities`, `email_changes`, and the two writes that replace an account's
//! sign-in records.

use super::items::lock_meta;
use crate::convert::utc;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::store::SqlStore;
use crate::tables::federation::vault_federation;
use crate::tables::federation_wiring::replicated_accounts;
use crate::tables::items::owner_parts;
use crate::tables::sso::identities;
use crate::tables::{email_changes, emergency_access, users};
use kemlock_app::ports::StoreError;
use kemlock_app::profile::ProfileRepo;
use kemlock_domain::{Email, EmailChange, Owner, ServerId, User, UserId, UserResilience};
use kemlock_federation::home::Policy;
use sea_orm::ActiveValue::Set;
use sea_orm::sea_query::{Expr, OnConflict};
use sea_orm::{
    ColumnTrait, Condition, ConnectionTrait, DatabaseTransaction, EntityTrait, QueryFilter,
    TransactionTrait,
};

/// Commits only when the write happened (`Ok(true)`); anything else, a write that did not apply
/// included, rolls everything back, and the outcome is handed on.
async fn finish(
    txn: DatabaseTransaction,
    outcome: Result<bool, StoreError>,
    what: &str,
) -> Result<bool, StoreError> {
    match outcome {
        Ok(true) => {
            txn.commit().await.store()?;
            Ok(true)
        }
        other => {
            if let Err(rollback) = txn.rollback().await {
                tracing::warn!(%rollback, "rollback after {what} failed");
            }
            other
        }
    }
}

/// Credential version columns written alongside the sign-in record in one statement.
struct CredentialVersions {
    opaque_epoch: u32,
    auth_protocol_version: u8,
    secret_key_version: u8,
}

/// Whether an account with no password may be given one: not a copy another server speaks for,
/// and not one this server kept that no admin has allowed. Asked in the writing transaction under
/// the lock account records are applied under, so neither can land in between.
async fn may_gain_a_password(
    txn: &DatabaseTransaction,
    me: ServerId,
    user: UserId,
) -> Result<bool, StoreError> {
    lock_meta(txn).await?;
    let Some(copy) = replicated_accounts::Entity::find_by_id(user.0)
        .one(txn)
        .await
        .store()?
    else {
        return Ok(true);
    };
    let (owner_type, owner_id) = owner_parts(Owner::User(user));
    let home = vault_federation::Entity::find_by_id((owner_type, owner_id))
        .one(txn)
        .await
        .store()?
        .filter(|row| row.policy == Policy::Federated.as_str())
        .map_or(copy.home, |row| row.home);
    Ok(home == me.0 && !(copy.home == me.0 && copy.origin.is_some()))
}

/// Writes the sign-in records of `after` (and its address, when `address`, and its credential
/// versions, when `versions`) over the account's row while the row still is as `before` read it:
/// the same `updated_at` and security stamp. Only these columns are written, so nothing else on
/// the row (such as `allow_web_vault`) is put back to what `before` held. `false` when no row
/// matched, and `Duplicate` when the address is taken.
async fn update_account(
    db: &DatabaseTransaction,
    me: ServerId,
    before: &User,
    after: &User,
    address: bool,
    versions: Option<CredentialVersions>,
) -> Result<bool, StoreError> {
    if before.opaque_record.is_none()
        && after.opaque_record.is_some()
        && !may_gain_a_password(db, me, before.id).await?
    {
        return Ok(false);
    }
    let (opaque_v1, opaque_v2, auth_ver) = users::split_opaque_records(&after.opaque_record);
    let mut row = users::ActiveModel {
        opaque_record: Set(opaque_v1),
        opaque2_record: Set(opaque_v2.clone()),
        kdf_memory_kib: Set(i64::from(after.kdf.memory_kib)),
        kdf_iterations: Set(i64::from(after.kdf.iterations)),
        kdf_parallelism: Set(i64::from(after.kdf.parallelism)),
        kdf_salt: Set(after.kdf.salt.clone()),
        wrapped_root_key: Set(after.wrapped_root_key.clone()),
        security_stamp: Set(after.security_stamp),
        updated_at: Set(utc(after.updated_at)),
        ..Default::default()
    };
    if let Some(versions) = versions {
        row.opaque_epoch = Set(i64::from(versions.opaque_epoch.max(1)));
        row.auth_protocol_version = Set(i64::from(versions.auth_protocol_version.max(1)));
        row.secret_key_version = Set(i64::from(versions.secret_key_version));
    } else if opaque_v2.is_some() {
        row.auth_protocol_version = Set(auth_ver);
    }
    if address {
        row.email = Set(after.email.as_str().to_owned());
    }
    let written = users::Entity::update_many()
        .set(row)
        .filter(users::Column::Id.eq(before.id.0))
        .filter(users::Column::UpdatedAt.eq(utc(before.updated_at)))
        .filter(users::Column::SecurityStamp.eq(before.security_stamp))
        .exec(db)
        .await;
    match written {
        Ok(result) => Ok(result.rows_affected == 1),
        Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
        Err(err) => Err(map_db(err)),
    }
}

/// Points the emergency-access grants of `user` at `new`: the grants the account is the contact
/// of, and the invitations still waiting at `old`. A grantor who has a grant to `new` already
/// (the unique index allows one grant per grantor and address) keeps the other as it was, still
/// tied to the account by its id.
async fn move_emergency<C: ConnectionTrait>(
    db: &C,
    user: UserId,
    old: &Email,
    new: &Email,
) -> Result<(), StoreError> {
    let rows = emergency_access::Entity::find()
        .filter(
            Condition::any()
                .add(emergency_access::Column::GranteeId.eq(user.0))
                .add(
                    Condition::all()
                        .add(emergency_access::Column::GranteeEmail.eq(old.as_str()))
                        .add(emergency_access::Column::GranteeId.is_null()),
                ),
        )
        .all(db)
        .await
        .store()?;
    for row in rows {
        if row.grantee_email == new.as_str() {
            continue;
        }
        let clash = emergency_access::Entity::find()
            .filter(emergency_access::Column::GrantorId.eq(row.grantor_id))
            .filter(emergency_access::Column::GranteeEmail.eq(new.as_str()))
            .one(db)
            .await
            .store()?
            .is_some();
        if clash {
            continue;
        }
        emergency_access::Entity::update_many()
            .col_expr(
                emergency_access::Column::GranteeEmail,
                Expr::value(new.as_str().to_owned()),
            )
            .filter(emergency_access::Column::Id.eq(row.id))
            .exec(db)
            .await
            .store()?;
    }
    Ok(())
}

impl ProfileRepo for SqlStore {
    async fn has_sso_identity(&self, user: UserId) -> Result<bool, StoreError> {
        Ok(identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .one(self.reader())
            .await
            .store()?
            .is_some())
    }

    /// An upsert on the account: a new ask replaces the one before, whose link stops working.
    async fn put_email_change(&self, change: &EmailChange) -> Result<(), StoreError> {
        let conflict = OnConflict::column(email_changes::Column::UserId)
            .update_columns([
                email_changes::Column::Email,
                email_changes::Column::TokenHash,
                email_changes::Column::OpaqueRecord,
                email_changes::Column::KdfMemoryKib,
                email_changes::Column::KdfIterations,
                email_changes::Column::KdfParallelism,
                email_changes::Column::KdfSalt,
                email_changes::Column::WrappedRootKey,
                email_changes::Column::KeyVersion,
                email_changes::Column::OpaqueEpoch,
                email_changes::Column::AuthProtocolVersion,
                email_changes::Column::SecretKeyVersion,
                email_changes::Column::RequestedAt,
                email_changes::Column::ExpiresAt,
            ])
            .to_owned();
        let written = email_changes::Entity::insert(email_changes::active(change))
            .on_conflict(conflict)
            .exec(self.writer())
            .await;
        match written {
            Ok(_) => Ok(()),
            // MySQL counts a replaced row with identical values as zero rows affected.
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn email_change_of(&self, user: UserId) -> Result<Option<EmailChange>, StoreError> {
        email_changes::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .map(email_changes::Model::into_domain)
            .transpose()
    }

    /// Reads the change by its token's hash from the writer, so a link opened right after it was
    /// mailed finds it. The row stays: `apply_email_change` deletes it with the change it makes.
    async fn email_change_by_token(
        &self,
        token_hash: [u8; 32],
    ) -> Result<Option<EmailChange>, StoreError> {
        email_changes::Entity::find()
            .filter(email_changes::Column::TokenHash.eq(token_hash.to_vec()))
            .one(self.writer())
            .await
            .store()?
            .map(email_changes::Model::into_domain)
            .transpose()
    }

    async fn set_name(&self, user: UserId, name: Option<&str>) -> Result<bool, StoreError> {
        let written = users::Entity::update_many()
            .col_expr(users::Column::Name, Expr::value(name.map(str::to_owned)))
            .filter(users::Column::Id.eq(user.0))
            .exec(self.writer())
            .await
            .store()?;
        if written.rows_affected == 1 {
            return Ok(true);
        }
        // MySQL counts a row written with the value it had as not affected.
        Ok(users::Entity::find_by_id(user.0)
            .one(self.writer())
            .await
            .store()?
            .is_some())
    }

    async fn remove_email_change(&self, user: UserId) -> Result<(), StoreError> {
        email_changes::Entity::delete_many()
            .filter(email_changes::Column::UserId.eq(user.0))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    /// One transaction: the conditional update of the account's row, and the removal of its
    /// pending change.
    async fn replace_credentials(&self, before: &User, after: &User) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            if !update_account(&txn, self.origin(), before, after, false, None).await? {
                return Ok(false);
            }
            email_changes::Entity::delete_many()
                .filter(email_changes::Column::UserId.eq(before.id.0))
                .exec(&txn)
                .await
                .store()?;
            Ok::<bool, StoreError>(true)
        }
        .await;
        finish(txn, outcome, "replacing an account's credentials").await
    }

    /// One transaction: the conditional update of the account's row together with its credential
    /// versions (`opaque_epoch`, `auth_protocol_version`, `secret_key_version`), and the removal
    /// of any pending change of address. Never writes `allow_web_vault`.
    async fn replace_credentials_and_resilience(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
    ) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            let versions = CredentialVersions {
                opaque_epoch: resilience.opaque_epoch,
                auth_protocol_version: resilience.auth_protocol_version,
                secret_key_version: resilience.secret_key_version,
            };
            if !update_account(&txn, self.origin(), before, after, false, Some(versions)).await? {
                return Ok(false);
            }
            email_changes::Entity::delete_many()
                .filter(email_changes::Column::UserId.eq(before.id.0))
                .exec(&txn)
                .await
                .store()?;
            Ok::<bool, StoreError>(true)
        }
        .await;
        finish(txn, outcome, "replacing an account's credentials").await
    }

    /// One transaction: the conditional update of the account's row, the OPRF epoch and
    /// protocol version of `resilience`, and the removal of any pending change of address (which
    /// was made under the older epoch and must not be applied over the re-keyed record).
    async fn rekey_credentials(
        &self,
        before: &User,
        after: &User,
        resilience: UserResilience,
    ) -> Result<bool, StoreError> {
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            if !update_account(&txn, self.origin(), before, after, false, None).await? {
                return Ok(false);
            }
            // Only the two columns the re-key is about: the web-vault switch and the key version
            // are read before this transaction and can have been changed since (the switch does not
            // move `updated_at`), so they are not written back.
            let row = users::ActiveModel {
                opaque_epoch: Set(i64::from(resilience.opaque_epoch.max(1))),
                auth_protocol_version: Set(i64::from(resilience.auth_protocol_version.max(1))),
                ..Default::default()
            };
            users::Entity::update_many()
                .set(row)
                .filter(users::Column::Id.eq(before.id.0))
                .exec(&txn)
                .await
                .store()?;
            email_changes::Entity::delete_many()
                .filter(email_changes::Column::UserId.eq(before.id.0))
                .exec(&txn)
                .await
                .store()?;
            Ok::<bool, StoreError>(true)
        }
        .await;
        finish(txn, outcome, "re-keying an account's credentials").await
    }

    /// One transaction: the conditional update of the account's row (including the pending
    /// change's `opaque_epoch`, `auth_protocol_version`, and `secret_key_version`), the deletion
    /// of this very change (found by its user and its token's hash, so of two openings of the link
    /// at once one applies it), and the move of the emergency-access grants. Refuses with
    /// [`StoreError::EmailChangeStale`] when any of the three credential versions is missing (a
    /// pre-migration row) or behind what the account currently holds. When the change was already
    /// gone, the update is rolled back with it.
    async fn apply_email_change(
        &self,
        change: &EmailChange,
        before: &User,
        after: &User,
    ) -> Result<bool, StoreError> {
        let (Some(opaque_epoch), Some(auth_protocol_version), Some(secret_key_version)) = (
            change.opaque_epoch,
            change.auth_protocol_version,
            change.secret_key_version,
        ) else {
            return Err(StoreError::EmailChangeStale);
        };
        let txn = self.writer().begin().await.store()?;
        let outcome = async {
            let Some(current) = users::Entity::find_by_id(before.id.0)
                .one(&txn)
                .await
                .store()?
            else {
                return Ok(false);
            };
            let current_res = current.resilience()?;
            if opaque_epoch < current_res.opaque_epoch
                || auth_protocol_version < current_res.auth_protocol_version
                || secret_key_version < current_res.secret_key_version
            {
                return Err(StoreError::EmailChangeStale);
            }
            let versions = CredentialVersions {
                opaque_epoch,
                auth_protocol_version,
                secret_key_version,
            };
            if !update_account(&txn, self.origin(), before, after, true, Some(versions)).await? {
                return Ok(false);
            }
            let spent = email_changes::Entity::delete_many()
                .filter(email_changes::Column::UserId.eq(change.user.0))
                .filter(email_changes::Column::TokenHash.eq(change.token_hash.to_vec()))
                .exec(&txn)
                .await
                .store()?
                .rows_affected;
            if spent != 1 {
                return Ok(false);
            }
            move_emergency(&txn, change.user, &before.email, &after.email).await?;
            Ok::<bool, StoreError>(true)
        }
        .await;
        finish(txn, outcome, "applying a change of address").await
    }
}
