//! The emergency-access timer: approves requests whose wait has ended and whose owner had a
//! warning in time.
//!
//! A job for a tokio interval. Several replicas may run it at once: each approval is a
//! compare-and-set from `RecoveryInitiated`, so a grant is approved once, and the grantor's
//! refusal racing the timer has exactly one winner.

use super::ports::{EmergencyEvent, EmergencyNotice, EmergencyNotices, EmergencyRepo};
use crate::error::AppError;
use crate::platform::Platform;
use crate::ports::{Event, EventLog, UserRepo};
use kemlock_domain::unlock::{EmergencyGrant, EmergencyState, WARNING_LEAD};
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
    /// Approves every running request whose wait has ended, once its owner has had a warning for
    /// [`WARNING_LEAD`], and tells both parties. Returns how many this call approved.
    pub async fn execute(&self) -> Result<u64, AppError> {
        let now = self.env.now();
        let mut approved = 0;
        for mut grant in self.grants.recovering_grants().await? {
            let first_told = self.grants.request_first_told_at(grant.id).await?;
            if !grant.may_open(now, first_told) {
                if let Err(e) = self.remind(&grant, first_told, now).await {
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
            if grant.approve_due(now, first_told).is_err() {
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

    /// Tells the grantor of a running request again when the mail about it didn't go out or no
    /// warning is noted for it, and once more in the last day of the wait.
    async fn remind(
        &self,
        grant: &EmergencyGrant,
        first_told: Option<OffsetDateTime>,
        now: OffsetDateTime,
    ) -> Result<(), AppError> {
        let (Some(since), Some(due)) = (grant.recovery_initiated_at, grant.due_at()) else {
            return Ok(());
        };
        let mailed_at = self
            .grants
            .request_told_at(grant.id)
            .await?
            .filter(|at| *at >= since);
        let warned = grant.warned_at(first_told);
        let last_day = due - Duration::days(1);
        // A request mailed before warnings were noted is told again, or it would never open.
        if warned.is_some() && mailed_at.is_some_and(|at| now < last_day || at >= last_day) {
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
        // The days until access can open, a started one counted whole. A first warning sent now
        // leaves its lead even when the wait has already ended.
        let opens = grant
            .opens_at(warned.or(Some(now)))
            .unwrap_or(now + WARNING_LEAD);
        let left = ((opens - now).whole_seconds().max(0) + 86_399) / 86_400;
        let notice = EmergencyNotice {
            to: grantor.email.clone(),
            grantor: Some(grantor.email),
            contact: grant.grantee_email.clone(),
            grant: grant.id,
            event: EmergencyEvent::RecoveryInitiated,
            kind: grant.kind,
            wait_days: u32::try_from(left).unwrap_or(grant.wait_days),
        };
        let mailed = self.notices.notify_checked(notice).await;
        if mailed {
            self.grants
                .note_request_mailed(grant.id, since, now)
                .await?;
        }
        // From the last day on, the devices are told every hour until a mail gets out, if one can.
        if mailed || now >= last_day {
            self.notices.nudge(grant.grantor);
        }
        Ok(())
    }

    async fn tell_both(&self, grant: &EmergencyGrant) {
        let grantor = match self.users.by_id(grant.grantor).await {
            Ok(found) => found.map(|user| user.email),
            Err(e) => {
                tracing::warn!(error = %e, "couldn't look up a grantor to tell");
                None
            }
        };
        let notice = |to| EmergencyNotice {
            to,
            grantor: grantor.clone(),
            contact: grant.grantee_email.clone(),
            grant: grant.id,
            event: EmergencyEvent::Approved,
            kind: grant.kind,
            wait_days: grant.wait_days,
        };
        self.notices
            .notify(notice(grant.grantee_email.clone()))
            .await;
        if let Some(grantor) = grantor.clone() {
            self.notices.notify(notice(grantor)).await;
        }
    }
}
