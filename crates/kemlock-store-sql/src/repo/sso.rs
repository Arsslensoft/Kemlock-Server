//! The SSO ports on `sso_settings`, `sso_identities` and `verified_domains`.

use crate::convert::utc;
use crate::error::{StoreResult, is_unique_violation, map_db};
use crate::repo::users::insert_account;
use crate::store::SqlStore;
use crate::tables::space_chain::pending;
use crate::tables::sso::{domains, identities, sessions, settings};
use kemlock_app::admin::SettingsRepo;
use kemlock_app::ports::{StoreError, UserRepo};
use kemlock_app::spaces::ExternalSource;
use kemlock_app::sso::{
    SsoIdentity, SsoIdentityRepo, SsoSession, SsoSettings, SsoSettingsRepo, VerifiedDomain,
    VerifiedDomainRepo,
};
use kemlock_domain::{User, UserId};
use sea_orm::ActiveValue::{NotSet, Set};
use sea_orm::sea_query::OnConflict;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter, QueryOrder, TransactionTrait};
use time::OffsetDateTime;

impl SsoSettingsRepo for SqlStore {
    async fn sso_settings(&self) -> Result<Option<SsoSettings>, StoreError> {
        settings::Entity::find_by_id(settings::ROW_ID)
            .one(self.reader())
            .await
            .store()?
            .map(settings::Model::into_domain)
            .transpose()
    }

    async fn put_sso_settings(&self, value: &SsoSettings) -> Result<(), StoreError> {
        let conflict = OnConflict::column(settings::Column::Id)
            .update_columns([
                settings::Column::Enabled,
                settings::Column::DisplayName,
                settings::Column::Issuer,
                settings::Column::ClientId,
                settings::Column::SealedClientSecret,
                settings::Column::Scopes,
                settings::Column::AllowUnknownEmailVerification,
                settings::Column::LinkByEmail,
                settings::Column::CreateAccounts,
                settings::Column::RequireVerifiedDomain,
                settings::Column::GroupRules,
                settings::Column::UpdatedAt,
            ])
            .to_owned();
        let row = settings::active(value);
        let held = settings::Entity::find_by_id(settings::ROW_ID)
            .one(self.reader())
            .await
            .store()?;
        // New rules are new questions: what the old ones asked, and an admin dismissed or
        // answered, may be asked again. Dropped first, so a failed save loses nothing that can't
        // be queued again.
        let changed = held.is_some_and(
            |held| !matches!(&row.group_rules, Set(rules) if *rules == held.group_rules),
        );
        if changed {
            pending::Entity::delete_many()
                .filter(pending::Column::Source.eq(ExternalSource::Sso.as_str()))
                .filter(pending::Column::Status.ne("pending"))
                .exec(self.writer())
                .await
                .store()?;
        }
        let written = settings::Entity::insert(row)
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
}

impl SsoIdentityRepo for SqlStore {
    async fn find_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<SsoIdentity>, StoreError> {
        Ok(
            identities::Entity::find_by_id((issuer.to_owned(), subject.to_owned()))
                .one(self.reader())
                .await
                .store()?
                .map(identities::Model::into_domain),
        )
    }

    async fn insert_identity(&self, identity: &SsoIdentity) -> Result<(), StoreError> {
        identities::Entity::insert(identities::active(identity))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }

    async fn insert_account_with_identity<U: UserRepo>(
        &self,
        _users: &U,
        user: &User,
        identity: &SsoIdentity,
    ) -> Result<(), StoreError> {
        let txn = self.writer().begin().await.store()?;
        insert_account(&txn, user).await?;
        identities::Entity::insert(identities::active(identity))
            .exec(&txn)
            .await
            .store()?;
        txn.commit().await.store()
    }

    async fn identities_of(&self, user: UserId) -> Result<Vec<SsoIdentity>, StoreError> {
        Ok(identities::Entity::find()
            .filter(identities::Column::UserId.eq(user.0))
            .order_by_asc(identities::Column::LinkedAt)
            .order_by_asc(identities::Column::Issuer)
            .order_by_asc(identities::Column::Subject)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(identities::Model::into_domain)
            .collect())
    }

    async fn touch_identity(
        &self,
        issuer: &str,
        subject: &str,
        email: &str,
        at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let row = identities::ActiveModel {
            issuer: NotSet,
            subject: NotSet,
            user_id: NotSet,
            email: Set(email.to_owned()),
            linked_at: NotSet,
            last_login_at: Set(utc(at)),
            confirmed: NotSet,
        };
        let result = identities::Entity::update_many()
            .set(row)
            .filter(identities::Column::Issuer.eq(issuer))
            .filter(identities::Column::Subject.eq(subject))
            .exec(self.writer())
            .await
            .store()?;
        if result.rows_affected == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn record_sso_session(&self, session: &SsoSession) -> Result<(), StoreError> {
        self.put_sso_session(session).await
    }

    async fn sso_sessions(
        &self,
        issuer: &str,
        subject: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<SsoSession>, StoreError> {
        self.find_sso_sessions(issuer, subject, session_id).await
    }
}

impl SqlStore {
    /// One row per device: a later sign-in of the same device replaces it. Both `DeviceRepo` and
    /// `SsoIdentityRepo` write through here (a second step signs the device in through the first).
    pub(crate) async fn put_sso_session(&self, session: &SsoSession) -> Result<(), StoreError> {
        let conflict = OnConflict::column(sessions::Column::DeviceId)
            .update_columns([
                sessions::Column::UserId,
                sessions::Column::Issuer,
                sessions::Column::Subject,
                sessions::Column::SessionId,
                sessions::Column::StartedAt,
            ])
            .to_owned();
        let written = sessions::Entity::insert(sessions::active(session))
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

    pub(crate) async fn find_sso_sessions(
        &self,
        issuer: &str,
        subject: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<SsoSession>, StoreError> {
        // A token that names neither a subject nor a session names no one.
        if subject.is_none() && session_id.is_none() {
            return Ok(Vec::new());
        }
        let mut query = sessions::Entity::find().filter(sessions::Column::Issuer.eq(issuer));
        if let Some(subject) = subject {
            query = query.filter(sessions::Column::Subject.eq(subject));
        }
        if let Some(session_id) = session_id {
            // With a subject too: that session, or a device recorded with no session id (a provider
            // that sent none then). With a session id alone: only that session.
            query = if subject.is_some() {
                query.filter(
                    sea_orm::Condition::any()
                        .add(sessions::Column::SessionId.eq(session_id))
                        .add(sessions::Column::SessionId.is_null()),
                )
            } else {
                query.filter(sessions::Column::SessionId.eq(session_id))
            };
        }
        Ok(query
            .all(self.writer())
            .await
            .store()?
            .into_iter()
            .map(sessions::Model::into_domain)
            .collect())
    }
}

/// The settings row that remembers a missed proof. By token, not domain: a domain can be longer
/// than the key column, and a claim made again starts over.
fn missing_key(token: &str) -> String {
    format!("sso.domain_missing.{token}")
}

impl VerifiedDomainRepo for SqlStore {
    async fn domain_claim(&self, domain: &str) -> Result<Option<VerifiedDomain>, StoreError> {
        Ok(domains::Entity::find_by_id(domain.to_owned())
            .one(self.reader())
            .await
            .store()?
            .map(domains::Model::into_domain))
    }

    async fn domain_claims(&self) -> Result<Vec<VerifiedDomain>, StoreError> {
        Ok(domains::Entity::find()
            .order_by_asc(domains::Column::Domain)
            .all(self.reader())
            .await
            .store()?
            .into_iter()
            .map(domains::Model::into_domain)
            .collect())
    }

    async fn put_domain_claim(&self, claim: &VerifiedDomain) -> Result<(), StoreError> {
        let conflict = OnConflict::column(domains::Column::Domain)
            .update_columns([
                domains::Column::Token,
                domains::Column::CreatedAt,
                domains::Column::VerifiedAt,
            ])
            .to_owned();
        let written = domains::Entity::insert(domains::active(claim))
            .on_conflict(conflict)
            .exec(self.writer())
            .await;
        match written {
            Ok(_) => Ok(()),
            Err(sea_orm::DbErr::RecordNotInserted) => Ok(()),
            Err(err) if is_unique_violation(&err) => Err(StoreError::Duplicate),
            Err(err) => Err(map_db(err)),
        }
    }

    async fn update_domain_claim(&self, claim: &VerifiedDomain) -> Result<bool, StoreError> {
        let done = domains::Entity::update_many()
            .set(domains::ActiveModel {
                verified_at: Set(claim.verified_at.map(utc)),
                ..Default::default()
            })
            .filter(domains::Column::Domain.eq(claim.domain.as_str()))
            .filter(domains::Column::Token.eq(claim.token.as_str()))
            .exec(self.writer())
            .await
            .store()?;
        Ok(done.rows_affected > 0)
    }

    async fn domain_proof_missing_since(
        &self,
        token: &str,
    ) -> Result<Option<OffsetDateTime>, StoreError> {
        Ok(self
            .setting(&missing_key(token))
            .await?
            .and_then(|value| value.parse().ok())
            .and_then(|seconds| OffsetDateTime::from_unix_timestamp(seconds).ok()))
    }

    async fn set_domain_proof_missing_since(
        &self,
        token: &str,
        since: Option<OffsetDateTime>,
    ) -> Result<(), StoreError> {
        let key = missing_key(token);
        match since {
            Some(since) => {
                self.put_setting(&key, &since.unix_timestamp().to_string())
                    .await
            }
            None => self.delete_setting(&key).await,
        }
    }

    async fn remove_domain_claim(&self, domain: &str) -> Result<(), StoreError> {
        domains::Entity::delete_many()
            .filter(domains::Column::Domain.eq(domain))
            .exec(self.writer())
            .await
            .store()?;
        Ok(())
    }
}
