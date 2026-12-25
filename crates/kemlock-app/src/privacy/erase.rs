//! Erase account: removes an account and what hangs on it (GDPR Art. 17, CCPA delete). The web
//! vault's "Delete account" calls it after the person proves the password again
//! ([`Reauthenticate`]); the admin console's "Erase user" calls it for a request.
//!
//! `erase_account` removes the items, files, Sends, devices, refresh tokens and sign-in log of the
//! account and strips its name and email from the event log. Backups are not touched: they age out
//! under the backup retention. With a grace period set (up to 30 days) a person's own request only
//! schedules the erasure and ends their sessions; the retention job erases the account when it is
//! due. An admin's erasure is always at once.

use super::Requester;
use super::ports::{AccountEraser, ErasedRows, ErasureFiles, PrivacyLog, PrivacySettings};
use crate::devices::DeviceNotices;
use crate::error::AppError;
use crate::notices::{AccountDeletedNotice, Notice, Notices};
use crate::platform::{Platform, random_uuid};
use crate::ports::{Clock, Event, PasswordAuth, SecretSeal, StoreError, UserRepo};
use crate::sealed::{LoginState, PURPOSE_LOGIN, PURPOSE_LOGIN_V2, account_mark};
use crate::sign_in::credential_id;
use crate::spaces::OWNER_REQUIRED;
use kemlock_domain::{User, UserId};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

/// How many files an erasure deletes before it answers. The rest stay queued for the file job,
/// so a large vault doesn't run into the request timeout.
const DELETED_AT_ONCE: usize = 200;

/// What an erasure that would leave the server with no admin is refused with.
const LAST_ADMIN_REFUSAL: &str = "the last admin can't be deleted";

/// What an erasure that would leave a space with members and no owner is refused with.
const ONLY_OWNER: &str = "the account is the only owner of a space with other members: hand it over or delete the space first";

/// Checks that the person asking still knows the password: the last message of an OPAQUE login
/// whose first message the same device's key started. The session already passed the second step,
/// so the password is all a re-check needs.
#[derive(Debug)]
pub struct Reauthenticate<U, P, S, C> {
    pub users: U,
    pub auth: P,
    pub seal: S,
    pub clock: C,
}

fn same(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

impl<U: UserRepo, P: PasswordAuth, S: SecretSeal, C: Clock> Reauthenticate<U, P, S, C> {
    /// `login_state` is what `POST /auth/opaque/start` answered, `finalization` the client's last
    /// OPAQUE message, `jkt` the thumbprint of the DPoP key that signed this request. Succeeds
    /// only for the account's own password. The caller makes the login state good once.
    pub async fn execute(
        &self,
        user: UserId,
        login_state: &[u8],
        finalization: &[u8],
        jkt: &str,
    ) -> Result<(), AppError> {
        let account = self
            .users
            .by_id(user)
            .await?
            .ok_or(AppError::Unauthorized)?;
        let resilience = self.users.resilience(user).await?;
        let purpose = if resilience.auth_protocol_version == 2 {
            PURPOSE_LOGIN_V2
        } else {
            PURPOSE_LOGIN
        };
        let plain = self
            .seal
            .open(purpose, login_state)
            .map_err(|_| AppError::Invalid("the login state is invalid"))?;
        let state =
            LoginState::decode(&plain).ok_or(AppError::Invalid("the login state is invalid"))?;
        if self.clock.now().unix_timestamp() >= state.expires_at {
            return Err(AppError::Invalid("the login has expired"));
        }
        if !same(&state.credential_id, &credential_id(account.email.as_str()))
            || !same(&state.jkt, jkt)
            || state.account != account_mark(&account)
        {
            return Err(AppError::Unauthorized);
        }
        if resilience.auth_protocol_version == 2 {
            self.auth
                .opaque2_login_finish(&state.opaque, finalization)
                .map(|_session_key| ())
                .map_err(|_| AppError::Unauthorized)
        } else {
            self.auth
                .login_finish(&state.opaque, finalization)
                .map(|_session_key| ())
                .map_err(|_| AppError::Unauthorized)
        }
    }
}

/// Deletes the files erasures queued and left behind, taking each off the queue once it is gone.
/// The server's file job runs it, so a timeout, a restart or a storage error costs a delay and not
/// the file. Returns how many went.
pub async fn delete_queued_files<E: AccountEraser, F: ErasureFiles>(
    eraser: &E,
    files: &F,
) -> Result<u64, StoreError> {
    let mut deleted = 0;
    for blob in eraser.queued_blobs().await? {
        match files.delete_blob(blob).await {
            Ok(()) => {
                eraser.blob_deleted(blob).await?;
                deleted += 1;
            }
            Err(e) => tracing::warn!(error = %e, "couldn't delete a queued file"),
        }
    }
    Ok(deleted)
}

/// What an erasure did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasureReport {
    pub rows: ErasedRows,
    /// Files deleted before answering.
    pub files_deleted: u64,
    /// Files that couldn't be deleted. They stay queued, and the file job tries again.
    pub files_failed: u64,
}

/// The outcome of asking for an erasure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Erasure {
    /// The account is gone.
    Erased(ErasureReport),
    /// The deleted-account grace period is on: sessions ended, erasure due then.
    Scheduled { due: OffsetDateTime },
}

#[derive(Debug)]
pub struct EraseAccount<U, E, F, P, L, C> {
    pub users: U,
    pub eraser: E,
    pub files: F,
    pub settings: P,
    pub log: L,
    pub env: C,
    /// Where the word that an account is gone is sent from.
    pub notices: Notices,
}

impl<U, E, F, P, L, C> EraseAccount<U, E, F, P, L, C>
where
    U: UserRepo,
    E: AccountEraser,
    F: ErasureFiles,
    P: PrivacySettings,
    L: PrivacyLog,
    C: Platform,
{
    /// Erases `user`, or schedules it when `requested_by` is the account and the settings give
    /// deleted accounts a grace period. Refused while the account is the only owner of a space
    /// that still has other members, or the last admin who could sign in.
    pub async fn execute(
        &self,
        user: UserId,
        requested_by: Requester,
    ) -> Result<Erasure, AppError> {
        let account = self.users.by_id(user).await?.ok_or(AppError::NotFound)?;
        if !self.eraser.blocking_spaces(user).await?.is_empty() {
            return Err(AppError::Invalid(ONLY_OWNER));
        }
        // Before anything is scheduled: a scheduled account can't sign in to take it back.
        if account.is_admin() && self.eraser.is_last_admin(user).await? {
            return Err(AppError::Invalid(LAST_ADMIN_REFUSAL));
        }
        let grace = match requested_by {
            Requester::Account => self.settings.retention().await?.deleted_account_grace_days,
            Requester::Admin(_) | Requester::Retention => 0,
        };
        if grace == 0 {
            return self
                .erase_now(account, requested_by, false)
                .await?
                .ok_or(AppError::NotFound);
        }
        let now = self.env.now();
        if let Some(due) = self.eraser.scheduled_erasure(user).await? {
            // An earlier try may have scheduled it and failed before ending the sessions.
            self.users
                .set_security_stamp(user, random_uuid(&self.env), now)
                .await?;
            return Ok(Erasure::Scheduled { due });
        }
        let due = now + Duration::days(i64::from(grace));
        // The store looks for another admin again as it writes: one may have scheduled their
        // own deletion since the check above.
        match self.eraser.schedule_erasure(user, now, due).await {
            Err(StoreError::Backend(why)) if why == super::LAST_ADMIN => {
                return Err(AppError::Invalid(LAST_ADMIN_REFUSAL));
            }
            other => other?,
        }
        // The sessions end now: a new stamp makes every token of the account stale. Only the
        // stamp is written, so a rotation that finished meanwhile keeps its keys.
        self.users
            .set_security_stamp(user, random_uuid(&self.env), now)
            .await?;
        self.record("account.erase_scheduled", Some(user), None)
            .await;
        Ok(Erasure::Scheduled { due })
    }

    /// Erases an account that is due, or that an admin asked to erase. The retention job calls
    /// this for each account `due_erasures` names. The grace period can end after another owner
    /// stepped down, so the check of `execute` runs again: an erasure that would leave a space with
    /// members and no owner is held (refused now, tried again at the next run). `None` when the
    /// erasure was cancelled since it was named.
    pub async fn erase_due(&self, user: UserId) -> Result<Option<Erasure>, AppError> {
        let account = self.users.by_id(user).await?.ok_or(AppError::NotFound)?;
        if !self.eraser.blocking_spaces(user).await?.is_empty() {
            return Err(AppError::Invalid(ONLY_OWNER));
        }
        self.erase_now(account, Requester::Retention, true).await
    }

    /// Erases at once. With `scheduled`, only while the erasure is still on the schedule and due.
    async fn erase_now(
        &self,
        account: User,
        requested_by: Requester,
        scheduled: bool,
    ) -> Result<Option<Erasure>, AppError> {
        // Read before the row goes. An address nobody confirmed may be a stranger's: it gets no
        // word of the account.
        let confirmed = !self.users.email_unconfirmed(account.id).await?;
        // The store checks the owners again in the erasure's own transaction: an owner may have
        // stepped down since `blocking_spaces` was read. It also refuses the last admin.
        let outcome = if scheduled {
            self.eraser.erase_due_user(&account, self.env.now()).await
        } else {
            self.eraser.erase_user(&account).await.map(Some)
        };
        let rows = match outcome {
            Err(StoreError::Backend(why)) if why == OWNER_REQUIRED => {
                return Err(AppError::Invalid(ONLY_OWNER));
            }
            Err(StoreError::Backend(why)) if why == super::LAST_ADMIN => {
                return Err(AppError::Invalid(LAST_ADMIN_REFUSAL));
            }
            other => other?,
        };
        let Some(rows) = rows else {
            return Ok(None);
        };
        // The account is gone either way; unmarked, a copy stays erased.
        if matches!(requested_by, Requester::Admin(_))
            && let Err(e) = self
                .eraser
                .erased_by_admin(account.id, rows.vault_held)
                .await
        {
            tracing::warn!(error = %e, "couldn't note that an admin erased the account");
        }

        // The event holds no name or email, and names the admin who acted, never the erased
        // account. It goes first: deleting the files can outlast the request.
        let actor = match requested_by {
            Requester::Admin(admin) => Some(admin),
            Requester::Account | Requester::Retention => None,
        };
        self.record("account.erased", actor, None).await;
        if confirmed {
            self.notices
                .send(Notice::AccountDeleted(AccountDeletedNotice {
                    to: account.email.clone(),
                    at: self.env.now(),
                }))
                .await;
        }

        for fellow in &rows.fellows {
            self.notices.nudge_quietly(*fellow);
        }

        let mut files_deleted = 0u64;
        let mut files_failed = 0u64;
        for blob in rows.blobs.iter().take(DELETED_AT_ONCE) {
            match self.files.delete_blob(*blob).await {
                Ok(()) => files_deleted += 1,
                Err(e) => {
                    files_failed += 1;
                    tracing::warn!(error = %e, "couldn't delete a file of an erased account");
                }
            }
        }

        Ok(Some(Erasure::Erased(ErasureReport {
            rows,
            files_deleted,
            files_failed,
        })))
    }

    /// Writes an event; the erasure has happened, so a log failure is only logged.
    async fn record(&self, action: &'static str, actor: Option<UserId>, target: Option<String>) {
        let event = Event {
            actor,
            device: None,
            action,
            target,
            at: self.env.now(),
        };
        if let Err(e) = self.log.record_event(event, None).await {
            tracing::warn!(action, error = %e, "couldn't record an event");
        }
    }
}
