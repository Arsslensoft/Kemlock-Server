//! Security reports, the server's part: the ports the report routes call out to, and the checks
//! on what they take.
//!
//! The reports themselves run on the device. The server does three things for them, and never
//! sees vault content: it looks one email address up in Have I Been Pwned with the operator's own
//! key ([`BreachLookup`]), it serves the breach, 2FA and passkey lists ([`ReportLists`]), and it
//! remembers that an account proved it reads its own mailbox ([`EmailProofRepo`]).
//!
//! The email address of a lookup is never logged, stored, cached or put in an error: nothing here
//! formats one, and the types that carry one redact it from `Debug`.

use crate::error::AppError;
use crate::notices::BoxFuture;
use crate::ports::StoreError;
use kemlock_crypto::hash;
use kemlock_domain::{Email, UserId};
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use time::OffsetDateTime;

/// How many lookups one account may make in a day.
pub const ACCOUNT_LOOKUPS_PER_DAY: u32 = 20;

/// How many lookups the whole server sends to Have I Been Pwned in a minute: the lowest tier of its
/// keys allows 10, so no number of accounts can drive the operator's key over it.
pub const SERVER_LOOKUPS_PER_MINUTE: u32 = 10;

/// What an admin set for the reports (the `reports` group of the settings).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ReportsSettings {
    /// `breach_lookup_enabled`.
    pub lookup_enabled: bool,
    /// `breach_lookup_vault_emails`: an address other than the account's own may be looked up.
    pub vault_emails: bool,
    /// `report_lists_fetch`: the server fetches the lists from their sources.
    pub lists_fetch: bool,
    /// `hibp_api_key`, opened.
    pub hibp_key: Option<String>,
}

impl ReportsSettings {
    /// Whether lookups work: the switch is on and a key is set.
    pub fn lookup_available(&self) -> bool {
        self.lookup_enabled
            && self
                .hibp_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty())
    }
}

impl fmt::Debug for ReportsSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key never shows, only whether there is one.
        f.debug_struct("ReportsSettings")
            .field("lookup_enabled", &self.lookup_enabled)
            .field("vault_emails", &self.vault_emails)
            .field("lists_fetch", &self.lists_fetch)
            .field("hibp_key_set", &self.hibp_key.is_some())
            .finish()
    }
}

/// Where the report routes read the admin's settings, at each call, so a change saved in the
/// console counts at once.
pub trait ReportsConfig: Send + Sync {
    fn current(&self) -> BoxFuture<'_, Result<ReportsSettings, AppError>>;
}

/// A breach, cut down to what the reports show: the fields of the contract and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breach {
    pub name: String,
    pub title: String,
    pub domain: String,
    /// `YYYY-MM-DD`.
    pub breach_date: String,
    pub data_classes: Vec<String>,
    pub is_verified: bool,
}

/// Why a lookup gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    /// Have I Been Pwned asked for a pause: this many seconds.
    RateLimited { retry_after: u64 },
    /// It couldn't be asked, or answered with something unusable (a refused key, an error, a
    /// timeout, a body too large).
    Unavailable,
}

/// Asks Have I Been Pwned which breaches an address is in.
pub trait BreachLookup: Send + Sync {
    /// The breaches of `email` (already checked and lower-cased), with the operator's `key`. An
    /// address that is in none is `Ok` with an empty list.
    fn breached_account<'a>(
        &'a self,
        key: &'a str,
        email: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Breach>, LookupError>>;
}

/// The lists the reports compare a vault with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportList {
    Breaches,
    TwoFactor,
    Passkeys,
}

impl ReportList {
    /// The list a path segment names: `breaches`, `two-factor` or `passkeys`.
    pub fn from_path(segment: &str) -> Option<Self> {
        match segment {
            "breaches" => Some(ReportList::Breaches),
            "two-factor" => Some(ReportList::TwoFactor),
            "passkeys" => Some(ReportList::Passkeys),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ReportList::Breaches => "breaches",
            ReportList::TwoFactor => "two-factor",
            ReportList::Passkeys => "passkeys",
        }
    }
}

/// A list as served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListBody {
    pub bytes: Arc<[u8]>,
    /// A strong validator of `bytes`, quoted.
    pub etag: String,
    /// The source's own JSON as the server fetched it (`true`), or the copy bundled in the
    /// release (`false`). The two differ in shape: see `docs/security-reports.md`.
    pub fetched: bool,
}

/// Serves the lists: fetched from their sources and cached, or the bundled copies.
pub trait ReportLists: Send + Sync {
    /// `list`, fetched from its source when `fetch` is on (at most once an hour, and any failure
    /// falls back to the bundled copy). It never fails: the bundled copy is always there.
    fn list(&self, list: ReportList, fetch: bool) -> BoxFuture<'_, ListBody>;
}

/// What is kept of an account's proof: a keyed hash of the address that was proven, and when.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailProofRecord {
    pub email_mac: Vec<u8>,
    pub proven_at: OffsetDateTime,
}

impl fmt::Debug for EmailProofRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailProofRecord")
            .field("proven_at", &self.proven_at)
            .finish_non_exhaustive()
    }
}

/// Where the proofs are kept: one per account.
pub trait EmailProofRepo: Send + Sync {
    fn email_proof(
        &self,
        user: UserId,
    ) -> impl Future<Output = Result<Option<EmailProofRecord>, StoreError>> + Send;

    /// Keeps the proof, replacing the account's earlier one.
    fn put_email_proof(
        &self,
        user: UserId,
        email_mac: &[u8],
        at: OffsetDateTime,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
}

/// The keyed hash of `email` that is stored in place of it. `key` is a secret of the server; the
/// address is compared trimmed and lower-cased, as [`clean_email`] gives it.
pub fn email_mac(key: &[u8], email: &str) -> [u8; 32] {
    let mut data = Vec::with_capacity(email.len() + 32);
    data.extend_from_slice(b"kemlock/v1/reports-email-proof\0");
    data.extend_from_slice(email.as_bytes());
    hash::hmac_sha256(key, &data)
}

/// Whether the stored proof is for `email` (clean, as [`clean_email`] gives it), compared in
/// constant time.
pub fn proof_matches(record: &EmailProofRecord, key: &[u8], email: &str) -> bool {
    hash::ct_eq(&record.email_mac, &email_mac(key, email))
}

/// `raw` as an address the lookup takes: trimmed and lower-cased, at most 254 bytes, one `@` with
/// something before it and a dotted domain after it, and no blanks. Control characters are
/// refused too, so nothing can reach the request's path as anything but text.
pub fn clean_email(raw: &str) -> Option<String> {
    if raw.chars().any(char::is_control) {
        return None;
    }
    Email::parse(raw).ok().map(|e| e.as_str().to_owned())
}

/// Whether two addresses are the same one: trimmed and compared without case.
pub fn same_address(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn an_address_is_cleaned_or_refused() {
        assert_eq!(
            clean_email("  Ada@Example.ORG "),
            Some("ada@example.org".to_owned())
        );
        for bad in [
            "",
            "ada",
            "ada@",
            "@example.org",
            "ada@example",
            "a b@example.org",
            "a@@example.org",
            "ada@example.org\n",
            "ada\u{0}@example.org",
        ] {
            assert_eq!(clean_email(bad), None, "{bad:?}");
        }
        assert_eq!(
            clean_email(&format!("{}@example.org", "a".repeat(250))),
            None
        );
    }

    #[test]
    fn addresses_compare_trimmed_and_without_case() {
        assert!(same_address(" Ada@Example.org", "ada@example.ORG "));
        assert!(!same_address("ada@example.org", "bob@example.org"));
    }

    #[test]
    fn the_stored_proof_is_keyed_and_bound_to_the_address() {
        let key = [7u8; 32];
        let record = EmailProofRecord {
            email_mac: email_mac(&key, "ada@example.org").to_vec(),
            proven_at: datetime!(2026-12-05 10:00 UTC),
        };
        assert!(proof_matches(&record, &key, "ada@example.org"));
        assert!(
            !proof_matches(&record, &key, "ada@example.net"),
            "a changed address voids it"
        );
        assert!(
            !proof_matches(&record, &[8u8; 32], "ada@example.org"),
            "another key opens nothing"
        );
        assert!(
            !record
                .email_mac
                .windows(15)
                .any(|w| w == b"ada@example.org"),
            "the address isn't in the stored value"
        );
    }

    #[test]
    fn debug_output_keeps_the_key_out() {
        let settings = ReportsSettings {
            lookup_enabled: true,
            hibp_key: Some("0123456789abcdef".to_owned()),
            ..ReportsSettings::default()
        };
        assert!(!format!("{settings:?}").contains("0123456789abcdef"));
        assert!(settings.lookup_available());
        assert!(!ReportsSettings::default().lookup_available());
        assert!(
            !ReportsSettings {
                lookup_enabled: true,
                hibp_key: Some("  ".to_owned()),
                ..ReportsSettings::default()
            }
            .lookup_available(),
            "a blank key is no key"
        );
    }

    #[test]
    fn lists_are_named_by_their_path() {
        for list in [
            ReportList::Breaches,
            ReportList::TwoFactor,
            ReportList::Passkeys,
        ] {
            assert_eq!(ReportList::from_path(list.as_str()), Some(list));
        }
        assert_eq!(ReportList::from_path("strength"), None);
        assert_eq!(ReportList::from_path("../breaches"), None);
        assert_eq!(ReportList::from_path(""), None);
    }
}
