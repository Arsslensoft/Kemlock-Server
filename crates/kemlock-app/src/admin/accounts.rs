//! The account report: which accounts lack two-step sign-in, a Recovery Kit, or have a device that
//! hasn't been used for a while.
//!
//! It reads what the server already keeps (the accounts, their second steps and passkeys, their
//! Recovery Kits, their devices' last activity) and nothing of any vault. Accounts are listed in
//! email order. `missing` names what to look for; an account is listed when it lacks **any** of
//! the named things, and all of them when none is named.
//!
//! The server keeps no state for whether an account's email was ever verified (only SSO domains
//! have one), so there is no such column.

use super::error::AdminError;
use super::events::{MAX_EXPORT_ROWS, csv_field};
use super::ports::{AccountFacts, AdminUserRepo};
use super::users::MAX_USER_PAGE;
use crate::ports::Clock;
use kemlock_domain::UserId;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

/// A device is stale after this many days without activity, unless the caller says otherwise.
pub const DEFAULT_STALE_DAYS: u32 = 90;
/// The fewest days a caller may ask for.
pub const MIN_STALE_DAYS: u32 = 1;
/// The most days a caller may ask for.
pub const MAX_STALE_DAYS: u32 = 3650;

/// The threshold in days a request means: its own, or the default, kept between the bounds.
pub fn stale_days_of(asked: Option<u32>) -> u32 {
    asked
        .unwrap_or(DEFAULT_STALE_DAYS)
        .clamp(MIN_STALE_DAYS, MAX_STALE_DAYS)
}

/// What an account may be missing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// No second-step method and no passkey.
    TwoStep,
    /// No Recovery Kit.
    RecoveryKit,
    /// A device with no activity for the threshold's days.
    Stale,
}

impl Missing {
    /// The name a request uses: `twoStep`, `recoveryKit` or `stale`.
    pub fn parse(text: &str) -> Option<Missing> {
        match text {
            "twoStep" => Some(Missing::TwoStep),
            "recoveryKit" => Some(Missing::RecoveryKit),
            "stale" => Some(Missing::Stale),
            _ => None,
        }
    }
}

/// One account of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRow {
    pub id: UserId,
    pub email: String,
    pub created_at: OffsetDateTime,
    pub disabled: bool,
    /// A confirmed second-step method.
    pub two_step: bool,
    /// At least one passkey.
    pub security_key: bool,
    pub recovery_kit: bool,
    pub devices: u32,
    pub last_device_activity: Option<OffsetDateTime>,
    /// Some device has had no activity for the threshold's days.
    pub stale_device: bool,
}

impl AccountRow {
    fn of(facts: &AccountFacts, cutoff: OffsetDateTime) -> AccountRow {
        AccountRow {
            id: facts.id,
            email: facts.email.clone(),
            created_at: facts.created_at,
            disabled: facts.disabled,
            two_step: facts.two_step,
            security_key: facts.security_key,
            recovery_kit: facts.recovery_kit,
            devices: facts.devices,
            last_device_activity: facts.last_device_activity,
            stale_device: facts.oldest_device_activity.is_some_and(|at| at < cutoff),
        }
    }

    fn lacks(&self, what: Missing) -> bool {
        match what {
            Missing::TwoStep => !(self.two_step || self.security_key),
            Missing::RecoveryKit => !self.recovery_kit,
            Missing::Stale => self.stale_device,
        }
    }

    fn matches(&self, missing: &[Missing]) -> bool {
        missing.is_empty() || missing.iter().any(|m| self.lacks(*m))
    }
}

/// How many accounts lack each thing, over every account whatever the filter.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AccountSummary {
    pub accounts: u64,
    pub missing_two_step: u64,
    pub missing_recovery_kit: u64,
    pub stale: u64,
}

/// One page of the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountPage {
    pub rows: Vec<AccountRow>,
    /// Every account that matches, not only this page.
    pub total: u64,
    pub summary: AccountSummary,
    /// The threshold in force, after the bounds.
    pub stale_days: u32,
}

#[derive(Debug)]
pub struct AccountReport<R, C> {
    pub repos: R,
    pub clock: C,
}

impl<R: AdminUserRepo, C: Clock> AccountReport<R, C> {
    /// Every account as a row, in email order, with the threshold in force.
    async fn rows(&self, stale_days: Option<u32>) -> Result<(Vec<AccountRow>, u32), AdminError> {
        let days = stale_days_of(stale_days);
        let cutoff = self.clock.now() - Duration::days(i64::from(days));
        let mut rows: Vec<AccountRow> = self
            .repos
            .account_facts()
            .await?
            .iter()
            .map(|facts| AccountRow::of(facts, cutoff))
            .collect();
        rows.sort_by(|a, b| a.email.cmp(&b.email).then(a.id.cmp(&b.id)));
        Ok((rows, days))
    }

    /// One page of the accounts that match `missing`.
    pub async fn page(
        &self,
        missing: &[Missing],
        stale_days: Option<u32>,
        limit: u32,
        offset: u64,
    ) -> Result<AccountPage, AdminError> {
        let (rows, days) = self.rows(stale_days).await?;
        let mut summary = AccountSummary::default();
        for row in &rows {
            summary.accounts += 1;
            summary.missing_two_step += u64::from(row.lacks(Missing::TwoStep));
            summary.missing_recovery_kit += u64::from(row.lacks(Missing::RecoveryKit));
            summary.stale += u64::from(row.lacks(Missing::Stale));
        }
        let matching: Vec<AccountRow> = rows.into_iter().filter(|r| r.matches(missing)).collect();
        let total = matching.len() as u64;
        let rows = matching
            .into_iter()
            .skip(usize::try_from(offset).unwrap_or(usize::MAX))
            .take(limit.clamp(1, MAX_USER_PAGE) as usize)
            .collect();
        Ok(AccountPage {
            rows,
            total,
            summary,
            stale_days: days,
        })
    }

    /// Every account that matches, as CSV (at most [`MAX_EXPORT_ROWS`]; the second value says the
    /// export was cut short). A cell a spreadsheet would run as a formula is neutralised.
    pub async fn export_csv(
        &self,
        missing: &[Missing],
        stale_days: Option<u32>,
    ) -> Result<(String, bool), AdminError> {
        let (rows, _) = self.rows(stale_days).await?;
        let mut out = String::from(
            "user_id,email,created_at,two_step,security_key,recovery_kit,devices,\
             last_device_activity,stale_device,disabled\r\n",
        );
        for (count, row) in rows.iter().filter(|r| r.matches(missing)).enumerate() {
            if count >= MAX_EXPORT_ROWS {
                return Ok((out, true));
            }
            csv_row(&mut out, row);
        }
        Ok((out, false))
    }
}

fn csv_row(out: &mut String, row: &AccountRow) {
    let time = |at: Option<OffsetDateTime>| {
        at.and_then(|at| at.format(&Rfc3339).ok())
            .unwrap_or_default()
    };
    let flag = |on: bool| String::from(if on { "true" } else { "false" });
    let fields: [String; 10] = [
        row.id.to_string(),
        row.email.clone(),
        time(Some(row.created_at)),
        flag(row.two_step),
        flag(row.security_key),
        flag(row.recovery_kit),
        row.devices.to_string(),
        time(row.last_device_activity),
        flag(row.stale_device),
        flag(row.disabled),
    ];
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        csv_field(out, field);
    }
    out.push_str("\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-05 12:00:00 UTC);

    #[test]
    fn the_threshold_is_kept_between_one_day_and_ten_years() {
        assert_eq!(stale_days_of(None), 90);
        assert_eq!(stale_days_of(Some(0)), 1);
        assert_eq!(stale_days_of(Some(30)), 30);
        assert_eq!(stale_days_of(Some(3650)), 3650);
        assert_eq!(stale_days_of(Some(100_000)), 3650);
    }

    #[test]
    fn what_may_be_missing_is_named_as_the_requests_name_it() {
        assert_eq!(Missing::parse("twoStep"), Some(Missing::TwoStep));
        assert_eq!(Missing::parse("recoveryKit"), Some(Missing::RecoveryKit));
        assert_eq!(Missing::parse("stale"), Some(Missing::Stale));
        for other in ["", "two_step", "TwoStep", "neverVerified", "stale "] {
            assert_eq!(Missing::parse(other), None, "{other:?}");
        }
    }

    fn facts(email: &str) -> AccountFacts {
        AccountFacts {
            id: UserId::random(),
            email: email.to_owned(),
            created_at: NOW - Duration::days(400),
            disabled: false,
            two_step: true,
            security_key: false,
            recovery_kit: true,
            devices: 1,
            last_device_activity: Some(NOW),
            oldest_device_activity: Some(NOW),
        }
    }

    #[test]
    fn a_security_key_stands_in_for_a_second_step() {
        let cutoff = NOW - Duration::days(90);
        let mut bare = facts("a@example.org");
        bare.two_step = false;
        assert!(AccountRow::of(&bare, cutoff).lacks(Missing::TwoStep));
        bare.security_key = true;
        assert!(!AccountRow::of(&bare, cutoff).lacks(Missing::TwoStep));
    }

    #[test]
    fn a_device_is_stale_only_past_the_cutoff_and_an_account_with_none_is_not() {
        let cutoff = NOW - Duration::days(90);
        let mut old = facts("a@example.org");
        old.oldest_device_activity = Some(cutoff - Duration::seconds(1));
        assert!(AccountRow::of(&old, cutoff).stale_device);
        old.oldest_device_activity = Some(cutoff);
        assert!(
            !AccountRow::of(&old, cutoff).stale_device,
            "exactly at the cutoff"
        );
        old.devices = 0;
        old.oldest_device_activity = None;
        assert!(!AccountRow::of(&old, cutoff).stale_device);
    }

    #[test]
    fn an_account_matches_when_it_lacks_any_named_thing_and_every_account_when_none_is_named() {
        let cutoff = NOW - Duration::days(90);
        let mut no_kit = facts("a@example.org");
        no_kit.recovery_kit = false;
        let row = AccountRow::of(&no_kit, cutoff);
        assert!(row.matches(&[]));
        assert!(row.matches(&[Missing::RecoveryKit]));
        assert!(row.matches(&[Missing::TwoStep, Missing::RecoveryKit]));
        assert!(!row.matches(&[Missing::TwoStep, Missing::Stale]));
    }

    #[test]
    fn a_cell_that_starts_like_a_formula_gets_a_quote_in_front() {
        for (value, cell) in [
            ("=1+1", "\"'=1+1\""),
            ("+1", "\"'+1\""),
            ("-1", "\"'-1\""),
            ("@sum", "\"'@sum\""),
            ("\tx", "\"'\tx\""),
            ("\rx", "\"'\rx\""),
            ("a=b", "a=b"),
            ("", ""),
        ] {
            let mut out = String::new();
            csv_field(&mut out, value);
            assert_eq!(out, cell, "{value:?}");
        }
    }

    #[test]
    fn a_csv_row_neutralises_a_formula_and_quotes_a_comma() {
        let cutoff = NOW - Duration::days(90);
        let mut hostile = facts("=cmd|' /C calc'!A0@example.org");
        hostile.last_device_activity = None;
        let mut out = String::new();
        csv_row(&mut out, &AccountRow::of(&hostile, cutoff));
        assert!(
            out.contains(",\"'=cmd|' /C calc'!A0@example.org\","),
            "{out}"
        );
        assert!(out.ends_with("\r\n"));

        let mut plain = String::new();
        csv_row(
            &mut plain,
            &AccountRow::of(&facts("a,b@example.org"), cutoff),
        );
        assert!(plain.contains(",\"a,b@example.org\","), "{plain}");
    }
}
