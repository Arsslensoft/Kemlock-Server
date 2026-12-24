//! Admin actions are recorded in the event log, with the admin's name and truncated address, and
//! the other admins get a mail about each one (design, "Identity and SSO", Admins), so a stolen
//! admin session can't change the server unseen.

use super::ports::{AdminEvent, AdminEventRepo, AdminUserRepo, Mailer, Notice};
use crate::authenticate::Actor;
use crate::ports::{Clock, StoreError};
use kemlock_domain::unlock::truncate_ip;
use std::net::IpAddr;
use time::format_description::well_known::Rfc3339;

#[derive(Debug)]
pub struct Audit<V, U, M, C> {
    pub events: V,
    pub users: U,
    pub mail: M,
    pub clock: C,
}

impl<V: AdminEventRepo, U: AdminUserRepo, M: Mailer, C: Clock> Audit<V, U, M, C> {
    /// Records `action` on `target` as done by `actor`, then mails the other admins what
    /// `summary` says. Neither failing undoes the action, which has happened; both are logged.
    pub async fn record(
        &self,
        actor: &Actor,
        ip: Option<IpAddr>,
        action: &str,
        target: Option<String>,
        summary: &str,
    ) {
        // Not fail-fast, so this never errors.
        let _ = self
            .write_and_tell(Some(actor), ip, action, target, summary, false)
            .await;
    }

    /// [`Audit::record`] for what the server did by itself: the event has no actor, and every
    /// admin is told.
    pub async fn record_by_server(&self, action: &str, target: Option<String>, summary: &str) {
        // Not fail-fast, so this never errors.
        let _ = self
            .write_and_tell(None, None, action, target, summary, false)
            .await;
    }

    /// [`Audit::record`] for an action that must not happen unseen: it fails, before anyone is
    /// told, when the event can't be written, so the caller can refuse to go on. Mailing the
    /// other admins is still best effort.
    pub async fn record_checked(
        &self,
        actor: &Actor,
        ip: Option<IpAddr>,
        action: &str,
        target: Option<String>,
        summary: &str,
    ) -> Result<(), StoreError> {
        self.write_and_tell(Some(actor), ip, action, target, summary, true)
            .await
    }

    async fn write_and_tell(
        &self,
        actor: Option<&Actor>,
        ip: Option<IpAddr>,
        action: &str,
        target: Option<String>,
        summary: &str,
        fail_fast: bool,
    ) -> Result<(), StoreError> {
        let at = self.clock.now();
        let ip = ip.map(truncate_ip);
        let event = AdminEvent {
            actor: actor.map(|a| a.user),
            device: actor.map(|a| a.device),
            action: action.to_owned(),
            target: target.clone(),
            ip: ip.clone(),
            at,
        };
        if let Err(e) = self.events.record_admin_event(event).await {
            tracing::error!(action, error = %e, "couldn't record an admin action");
            if fail_fast {
                return Err(e);
            }
        }
        if !self.mail.configured() {
            return Ok(());
        }
        let admins = match self.users.admins().await {
            Ok(admins) => admins,
            Err(e) => {
                tracing::warn!(error = %e, "couldn't list the admins to tell");
                return Ok(());
            }
        };
        let who = match actor {
            Some(actor) => admins
                .iter()
                .find(|a| a.id == actor.user)
                .map_or_else(|| "an admin".to_owned(), |a| a.email.as_str().to_owned()),
            None => "The server itself".to_owned(),
        };
        let when = at.format(&Rfc3339).unwrap_or_default();
        for admin in admins
            .into_iter()
            .filter(|a| actor.is_none_or(|actor| a.id != actor.user))
        {
            let body = format!(
                "{who} did this on your Klavidor Server:\n\n{summary}\n\n\
                 Action: {action}\nTarget: {}\nTime: {when}\nAddress: {}\n\n\
                 If you don't know about this, open the event log in the admin console.\n",
                target.as_deref().unwrap_or("-"),
                ip.as_deref().unwrap_or("unknown"),
            );
            let notice = Notice {
                to: admin.email,
                subject: format!("Klavidor Server admin action: {summary}"),
                body,
            };
            if let Err(e) = self.mail.send(notice).await {
                tracing::warn!(action, error = %e, "couldn't mail an admin about an action");
            }
        }
        Ok(())
    }
}
