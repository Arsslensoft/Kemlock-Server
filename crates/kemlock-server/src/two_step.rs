//! The second step beyond an authenticator app and a security key, wired: emailed codes.
//!
//! The settings come from the environment:
//!
//! | setting | default |
//! |---|---|
//! | `KEMLOCK_EMAIL_2FA` | on while the server can mail: `KEMLOCK_SMTP_HOST`, or SMTP saved in the admin console, live |
//! | `KEMLOCK_EMAIL_TOKEN_SIZE` | 6 (at least 6) |
//! | `KEMLOCK_EMAIL_EXPIRATION_TIME` | 600 seconds |
//! | `KEMLOCK_EMAIL_ATTEMPTS_LIMIT` | 3 |

use crate::app::RunError;
use kemlock_api_kem::TwoStepRuntime;
use kemlock_app::notices::Notices;
use kemlock_app::two_step::{MailReady, TwoStepSettings};
use kemlock_notify::mail::SmtpConfig;
use kemlock_store_sql::SqlStore;

/// The lowest number of digits an emailed code may have.
const MIN_TOKEN_SIZE: u8 = 6;

fn flag(get: &dyn Fn(&str) -> Option<String>, name: &'static str) -> Result<Option<bool>, String> {
    match get(name) {
        None => Ok(None),
        Some(value) => match value.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => Ok(Some(true)),
            "false" | "0" | "no" | "off" => Ok(Some(false)),
            _ => Err(format!("{name} must be true or false, not {value:?}")),
        },
    }
}

fn number<T: std::str::FromStr>(
    get: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
    default: T,
) -> Result<T, String> {
    match get(name) {
        None => Ok(default),
        Some(value) => value
            .parse()
            .map_err(|_| format!("{name} must be a number, not {value:?}")),
    }
}

/// The settings of the second steps from a lookup. `mail_configured` says whether the server can
/// send mail, which turns emailed codes on unless `KEMLOCK_EMAIL_2FA` says otherwise. Without that
/// flag the offer follows the live mailer from then on (`email_follows_mailer`), so SMTP saved in
/// the admin console after the start turns emailed codes on.
pub fn settings_from(
    get: &dyn Fn(&str) -> Option<String>,
    mail_configured: bool,
) -> Result<TwoStepSettings, String> {
    let email_flag = flag(get, "KEMLOCK_EMAIL_2FA")?;
    let email_enabled = email_flag.unwrap_or(mail_configured);
    let email_follows_mailer = email_flag.is_none();
    let mut email_token_size = number(get, "KEMLOCK_EMAIL_TOKEN_SIZE", 6u8)?;
    if email_token_size < MIN_TOKEN_SIZE {
        if email_enabled {
            return Err(format!(
                "KEMLOCK_EMAIL_TOKEN_SIZE must be at least {MIN_TOKEN_SIZE}"
            ));
        }
        // Codes are off now but may come on with the mailer: they get the shortest size allowed.
        email_token_size = MIN_TOKEN_SIZE;
    }
    Ok(TwoStepSettings {
        email_enabled,
        email_follows_mailer,
        email_token_size,
        email_expiration_secs: number(get, "KEMLOCK_EMAIL_EXPIRATION_TIME", 600u32)?,
        email_attempts_limit: number(get, "KEMLOCK_EMAIL_ATTEMPTS_LIMIT", 3u8)?,
        email_mail: kemlock_app::two_step::MailReady::default(),
    })
}

/// What the API is given for the second steps.
pub struct TwoStepWiring {
    pub settings: TwoStepSettings,
    pub notices: Notices,
}

impl std::fmt::Debug for TwoStepWiring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TwoStepWiring")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

impl TwoStepWiring {
    /// For the Klavidor API's routes.
    pub fn runtime(&self, store: SqlStore) -> TwoStepRuntime<SqlStore> {
        TwoStepRuntime {
            challenges: store,
            notices: self.notices.clone(),
            settings: self.settings.clone(),
        }
    }
}

/// Reads the settings and makes the clients. `notices` is the sender the mail goes out through.
pub fn wire(
    env: &dyn Fn(&str) -> Option<String>,
    notices: Notices,
) -> Result<TwoStepWiring, RunError> {
    // The start's view of mail (the environment alone); without `KEMLOCK_EMAIL_2FA` the offer then
    // follows the live mailer, so SMTP saved in the admin console counts.
    let mail = matches!(SmtpConfig::from_lookup(env), Ok(Some(_)));
    let get = |name: &str| {
        env(name)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    let mut settings = settings_from(&get, mail)
        .map_err(|e| RunError::Config(format!("two-step settings: {e}")))?;
    // What the live mailer says, asked at each use by everything holding a copy of the settings.
    settings.email_mail = MailReady::of(&notices);

    if settings.email_enabled {
        tracing::info!("emailed two-step codes are on");
    }
    Ok(TwoStepWiring { settings, notices })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn lookup<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        let map: HashMap<&str, &str> = vars.iter().copied().collect();
        move |name| map.get(name).map(|v| (*v).to_owned())
    }

    #[test]
    fn nothing_is_offered_without_settings_but_the_defaults() {
        let settings = settings_from(&lookup(&[]), false).expect("valid");
        assert_eq!(
            settings,
            TwoStepSettings {
                // No `KEMLOCK_EMAIL_2FA`: the offer follows the mailer.
                email_follows_mailer: true,
                ..TwoStepSettings::default()
            }
        );
        assert_eq!(settings.email_token_size, 6);
        assert_eq!(settings.email_expiration_secs, 600);
        assert_eq!(settings.email_attempts_limit, 3);
    }

    #[test]
    fn emailed_codes_follow_the_mailer_unless_set() {
        assert!(
            settings_from(&lookup(&[]), true)
                .expect("valid")
                .email_enabled
        );
        // The flag, set either way, is honoured and the mailer is not followed.
        let off = settings_from(&lookup(&[("KEMLOCK_EMAIL_2FA", "false")]), true).expect("valid");
        assert!(!off.email_enabled && !off.email_follows_mailer);
        let on = settings_from(&lookup(&[("KEMLOCK_EMAIL_2FA", "true")]), false).expect("valid");
        assert!(on.email_enabled && !on.email_follows_mailer);
        // Without it the offer follows the live mailer, whatever the start said.
        assert!(
            settings_from(&lookup(&[]), false)
                .expect("valid")
                .email_follows_mailer
        );
        assert!(
            settings_from(&lookup(&[("KEMLOCK_EMAIL_2FA", "true")]), false)
                .expect("valid")
                .email_enabled
        );
        let tuned = settings_from(
            &lookup(&[
                ("KEMLOCK_EMAIL_TOKEN_SIZE", "8"),
                ("KEMLOCK_EMAIL_EXPIRATION_TIME", "120"),
                ("KEMLOCK_EMAIL_ATTEMPTS_LIMIT", "5"),
            ]),
            true,
        )
        .expect("valid");
        assert_eq!(
            (
                tuned.email_token_size,
                tuned.email_expiration_secs,
                tuned.email_attempts_limit
            ),
            (8, 120, 5)
        );
    }

    #[test]
    fn bad_values_are_said_so() {
        let short =
            settings_from(&lookup(&[("KEMLOCK_EMAIL_TOKEN_SIZE", "4")]), true).expect_err("short");
        assert!(short.contains("at least 6"), "{short}");
        // A short size doesn't matter while codes are off.
        let off =
            settings_from(&lookup(&[("KEMLOCK_EMAIL_TOKEN_SIZE", "4")]), false).expect("fine");
        assert_eq!(off.email_token_size, 6);
        let flag =
            settings_from(&lookup(&[("KEMLOCK_EMAIL_2FA", "maybe")]), false).expect_err("flag");
        assert!(flag.contains("KEMLOCK_EMAIL_2FA"), "{flag}");
        let count = settings_from(&lookup(&[("KEMLOCK_EMAIL_ATTEMPTS_LIMIT", "many")]), false)
            .expect_err("count");
        assert!(count.contains("KEMLOCK_EMAIL_ATTEMPTS_LIMIT"), "{count}");
    }
}
