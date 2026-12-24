//! The retention job: deletes what has outlived its retention period (design, "Privacy and
//! compliance", retention table). It runs daily on one replica at a time.
//!
//! - the event log after `event_log_days`, the sign-in log after `sign_in_log_days`;
//! - full addresses after `full_ip_days` (at once when full addresses are off);
//! - tombstones after 180 days, device approvals once they have expired for a day;
//! - refresh tokens once they have expired, and revoked families a token lifetime after;
//! - the email log after `email_log_days`;
//! - accounts still held for an unconfirmed address once their link has run out (nobody owned the
//!   address, and the hold would otherwise keep it from its owner for good).
//!
//! **Trash is not purged here.** A Klavidor item keeps its trash flag and date inside the ciphertext
//! (`ItemFormat::Kem1`), which only the account's devices can open: the server sees a live item
//! and cannot tell that it is in the trash. The Klavidor apps empty their own trash on their own
//! schedule, by an ordinary delete that leaves a tombstone like any other.
//!
//! **Tombstones of erased accounts** are not left to the 180-day purge: erasing an account deletes
//! every row of its vault, tombstones included, with its sync horizon, in the same transaction
//! (`AccountEraser::erase_user`), so nothing of it waits for this job.
//!
//! Backups age out in the backup job, which owns the archives, and accounts waiting out their
//! grace period are erased by [`EraseAccount::erase_due`](super::EraseAccount::erase_due).

use super::ports::{PrivacySettings, RetentionStore};
use crate::config::AuthConfig;
use crate::devices::ApprovalRepo;
use crate::error::AppError;
use crate::ports::{Clock, ItemStore};
use kemlock_domain::privacy::Retention;
use time::Duration;

/// What one run removed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetentionReport {
    pub events: u64,
    pub sign_ins: u64,
    pub full_ips_dropped: u64,
    pub tombstones: u64,
    pub approvals: u64,
    pub refresh_tokens: u64,
    pub email_log: u64,
    /// Held signups whose link ran out, erased.
    pub held_signups: u64,
}

#[derive(Debug)]
pub struct RunRetention<S, R, I, A, C> {
    pub settings: S,
    pub store: R,
    pub items: I,
    pub approvals: A,
    pub clock: C,
}

impl<S, R, I, A, C> RunRetention<S, R, I, A, C>
where
    S: PrivacySettings,
    R: RetentionStore,
    I: ItemStore,
    A: ApprovalRepo,
    C: Clock,
{
    /// One pass with the saved retention settings. A step that fails stops the pass with its
    /// error; what ran before it stays done, and the next run starts over.
    pub async fn execute(&self) -> Result<RetentionReport, AppError> {
        let retention = self.settings.retention().await?;
        self.execute_with(&retention).await
    }

    /// One pass with `retention`.
    pub async fn execute_with(&self, retention: &Retention) -> Result<RetentionReport, AppError> {
        let now = self.clock.now();
        let mut report = RetentionReport {
            events: self.store.purge_events(retention.event_cutoff(now)).await?,
            sign_ins: self
                .store
                .purge_sign_ins(retention.sign_in_cutoff(now))
                .await?,
            ..RetentionReport::default()
        };

        // With full addresses off, none may remain from when they were on.
        let full_before = if retention.keeps_full_ips() {
            retention.full_ip_cutoff(now)
        } else {
            now
        };
        report.full_ips_dropped = self.store.drop_full_ips(full_before).await?;

        report.tombstones = self
            .items
            .purge_tombstones(Retention::tombstone_cutoff(now))
            .await?;
        report.approvals = self
            .approvals
            .purge_requests(now - Duration::days(1))
            .await?;
        // Every refresh adds a row, so a device that stays in use adds thousands a month.
        report.refresh_tokens = self
            .store
            .purge_refresh_tokens(now, now - AuthConfig::default().refresh_ttl)
            .await?;

        report.email_log = self
            .store
            .purge_email_log(retention.email_log_cutoff(now))
            .await?;
        // A signup whose address was never confirmed, once its link has run out.
        report.held_signups = self.store.purge_held_signups(now).await?;
        Ok(report)
    }
}
