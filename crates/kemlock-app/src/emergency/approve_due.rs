//! The emergency-access timer: approves requests whose wait has ended.
//!
//! A job for a tokio interval. Several replicas may run it at once: each approval is a
//! compare-and-set from `RecoveryInitiated`, so a grant is approved once, and the grantor's
//! refusal racing the timer has exactly one winner.

use super::ports::{EmergencyEvent, EmergencyNotice, EmergencyNotices, EmergencyRepo};
use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{Event, EventLog, UserRepo};
use kemlock_domain::unlock::{EmergencyGrant, EmergencyState};
use time::{Duration, OffsetDateTime};

#[derive(Debug)]
pub struct ApproveDue<U, R, N, E, V> {
    pub users: U,
    pub grants: R,
    pub notices: N,
    pub env: E,
    pub events: V,
}

impl<U: UserRepo, R: EmergencyRepo, N: EmergencyNotices, E: Platform, V: EventLog>
    ApproveDue<U, R, N, E, V>
{
    /// Approves every running request whose wait has ended and tells both parties. Returns how
    /// many this call approved.
    pub async fn execute(&self) -> Result<u64, AppError> {
        let now = self.env.now();
        let mut approved = 0;
        for mut grant in self.grants.recovering_grants().await? {
            if !grant.is_due(now) {
                if let Err(e) = self.remind(&grant, now).await {
                    tracing::warn!(error = %e, "couldn't tell a grantor of a running request");
                }
                continue;
            }
            // As read: the timer writes only over this very version of the grant.
            let version = grant.updated_at;
            // The grantor's account is disabled or erasing: the grant is inactive, and the wait
            // that has run out is not an approval until the account is back.
            if self.users.account_disabled(grant.grantor).await?
                || self.users.erasure_pending(grant.grantor).await?.is_some()
            {
                continue;
            }
            if grant.approve_due(now).is_err() {
                continue;
            }
            if !self
                .grants
                .save_grant_at(
                    &grant,
                    EmergencyState::RecoveryInitiated,
                    Some(version),
                    None,
                )
                .await?
            {
                // The grantor refused (and the contact perhaps asked again: a new wait), or another
                // replica approved, in the meantime.
                continue;
            }
            approved += 1;
            let event = Event {
                actor: None,
                device: None,
                action: "emergency.approve_due",
                target: Some(grant.id.to_string()),
                at: now,
            };
            if let Err(e) = self.events.record(event).await {
                tracing::warn!(error = %e, "couldn't record an event");
            }
            self.tell_both(&grant).await;
        }
        Ok(approved)
    }

    /// Tells the grantor of a running request again when the mail about it didn't go out, and once
    /// more in the last day of the wait.
    async fn remind(&self, grant: &EmergencyGrant, now: OffsetDateTime) -> Result<(), AppError> {
        let (Some(since), Some(due)) = (grant.recovery_initiated_at, grant.due_at()) else {
            return Ok(());
        };
        let told = self
            .grants
            .request_told_at(grant.id)
            .await?
            .filter(|at| *at >= since);
        let last_day = due - Duration::days(1);
        if told.is_some_and(|at| now < last_day || at >= last_day) {
            return Ok(());
        }
        if self.users.account_disabled(grant.grantor).await?
            || self.users.erasure_pending(grant.grantor).await?.is_some()
        {
            return Ok(());
        }
        let Some(grantor) = self.users.by_id(grant.grantor).await? else {
            return Ok(());
        };
        // The days that are left, a started one counted whole.
        let left = ((due - now).whole_seconds().max(0) + 86_399) / 86_400;
        let notice = EmergencyNotice {
            to: grantor.email,
            grant: grant.id,
            event: EmergencyEvent::RecoveryInitiated,
            kind: grant.kind,
            wait_days: u32::try_from(left).unwrap_or(grant.wait_days),
        };
        let mailed = self.notices.notify_checked(notice).await;
        if mailed {
            self.grants.set_request_told_at(grant.id, now).await?;
        }
        // In the last day the devices are told every hour until a mail gets out, if one can.
        if mailed || now >= last_day {
            self.notices.nudge(grant.grantor);
        }
        Ok(())
    }

    async fn tell_both(&self, grant: &EmergencyGrant) {
        let notice = |to| EmergencyNotice {
            to,
            grant: grant.id,
            event: EmergencyEvent::Approved,
            kind: grant.kind,
            wait_days: grant.wait_days,
        };
        self.notices
            .notify(notice(grant.grantee_email.clone()))
            .await;
        match self.users.by_id(grant.grantor).await {
            Ok(Some(grantor)) => self.notices.notify(notice(grantor.email)).await,
            Ok(None) => {}
            Err(e) => tracing::warn!(error = %e, "couldn't look up a grantor to tell"),
        }
    }
}
