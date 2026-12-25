//! Ports of emergency access.

use crate::ports::StoreError;
use kemlock_domain::unlock::{EmergencyGrant, EmergencyKind, EmergencyState, GrantId};
use kemlock_domain::{Email, UserId};
use std::future::Future;
use time::OffsetDateTime;

/// Emergency-access grants (`emergency_access`).
pub trait EmergencyRepo: Send + Sync {
    /// Stores a new grant. `Duplicate` when the grantor already has a grant for that email.
    fn insert_grant(
        &self,
        grant: &EmergencyGrant,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn grant(
        &self,
        id: GrantId,
    ) -> impl Future<Output = Result<Option<EmergencyGrant>, StoreError>> + Send;

    /// The grants a grantor made, oldest first.
    fn grants_of_grantor(
        &self,
        grantor: UserId,
    ) -> impl Future<Output = Result<Vec<EmergencyGrant>, StoreError>> + Send;

    /// The grants that name an email as their contact, oldest first.
    fn grants_for_email(
        &self,
        email: &Email,
    ) -> impl Future<Output = Result<Vec<EmergencyGrant>, StoreError>> + Send;

    /// A compare-and-set: writes the grant's mutable fields (contact, state, sealed key, request
    /// time, update time) only when the stored state is `from`, and says whether it did. Of a
    /// grantor's refusal and the timer's approval racing, one wins.
    fn save_grant(
        &self,
        grant: &EmergencyGrant,
        from: EmergencyState,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// [`save_grant`](EmergencyRepo::save_grant) with two more checks, each skipped when `None`.
    ///
    /// `version`: the grant must be as it was read, its `updated_at` (which every step moves)
    /// still `version`. Checking the state alone lets a request that was refused and asked for
    /// again, so that it is running again with a new wait, be approved by a timer that read the
    /// earlier one (the state went round and came back).
    ///
    /// `key_version`: for a grant that carries a box of the grantor's root key made for that
    /// version: a store that can read the grantor's account refuses (`StaleKeyVersion`) a box
    /// for a version that is no longer the account's. Every store implements the check.
    ///
    /// Says whether it wrote.
    fn save_grant_at(
        &self,
        grant: &EmergencyGrant,
        from: EmergencyState,
        version: Option<OffsetDateTime>,
        key_version: Option<u32>,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Every grant whose request is running. The timer picks the ones whose wait has ended.
    fn recovering_grants(
        &self,
    ) -> impl Future<Output = Result<Vec<EmergencyGrant>, StoreError>> + Send;

    /// When the grantor was last mailed about the grant's request, if ever.
    fn request_told_at(
        &self,
        id: GrantId,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, StoreError>> + Send;

    /// When a warning about a request of the grant first reached the grantor, by mail or on one of
    /// their devices. It may be of an earlier request: see [`EmergencyGrant::warned_at`].
    fn request_first_told_at(
        &self,
        id: GrantId,
    ) -> impl Future<Output = Result<Option<OffsetDateTime>, StoreError>> + Send;

    /// Notes that the mail about the request that began at `since` went out at `at`: the
    /// last-mailed time moves, and the first-told time is set when this request has none yet.
    fn note_request_mailed(
        &self,
        id: GrantId,
        since: OffsetDateTime,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Notes that one of the grantor's devices was shown the request: only the first-told time, so
    /// a mail that didn't go out is still tried and the last-day reminder still goes out.
    fn note_request_seen(
        &self,
        id: GrantId,
        since: OffsetDateTime,
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;

    fn remove_grant(&self, id: GrantId) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// What happened to a grant, for the email to the other party.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmergencyEvent {
    /// To the contact: someone named you.
    Invited,
    /// To the grantor: the contact accepted and waits for you to confirm them.
    Accepted,
    /// To the contact: the grantor confirmed you.
    Confirmed,
    /// To the grantor: the contact asked for access; refuse before the wait ends if it isn't right.
    RecoveryInitiated,
    /// To both: the wait is over and the contact may now fetch the key.
    Approved,
    /// To the contact: the grantor approved before the wait was over.
    ApprovedEarly,
    /// To the contact: the grantor refused.
    Rejected,
}

/// An email about a grant. Best effort, like every notice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmergencyNotice {
    pub to: Email,
    /// Whose vault it is about, when their account could be read.
    pub grantor: Option<Email>,
    pub contact: Email,
    pub grant: GrantId,
    pub event: EmergencyEvent,
    pub kind: EmergencyKind,
    pub wait_days: u32,
}

pub trait EmergencyNotices: Send + Sync {
    /// Tells the grantor's signed-in devices to look, beside any mail: a server may have no way
    /// to send one. The nudge itself says nothing.
    fn nudge(&self, _grantor: UserId) {}

    fn notify(&self, notice: EmergencyNotice) -> impl Future<Output = ()> + Send;

    /// [`notify`](EmergencyNotices::notify), and whether the mail went out, so the owner's notice
    /// of a request can be tried again. The default can't tell, so it says yes.
    fn notify_checked(&self, notice: EmergencyNotice) -> impl Future<Output = bool> + Send {
        async move {
            self.notify(notice).await;
            true
        }
    }
}

impl EmergencyNotices for crate::devices::LogNotices {
    async fn notify(&self, notice: EmergencyNotice) {
        tracing::info!(
            grant = %notice.grant,
            event = ?notice.event,
            "an emergency-access notice (no mail sender is configured)"
        );
    }

    /// Nothing is sent, so it doesn't count as a warning.
    async fn notify_checked(&self, notice: EmergencyNotice) -> bool {
        self.notify(notice).await;
        false
    }
}
