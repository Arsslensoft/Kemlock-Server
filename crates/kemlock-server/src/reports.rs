//! The security reports, wired: the Have I Been Pwned lookup, the breach, 2FA and passkey lists,
//! and the admin's settings for them (`breach_lookup_enabled`, `hibp_api_key`,
//! `breach_lookup_vault_emails`, `report_lists_fetch`; docs/security-reports.md).
//!
//! The settings are read at each call from the same layers as every other setting (the environment,
//! the config file, what the console saved), so a change counts at once and the key is opened only
//! for the call that needs it.

use crate::adapters::ServerCrypto;
use crate::app::RunError;
use crate::live::Layered;
use crate::two_step::TwoStepWiring;
use kemlock_api_kem::ReportsRuntime;
use kemlock_app::AppError;
use kemlock_app::admin::{AdminError, SettingView, Settings};
use kemlock_app::notices::BoxFuture;
use kemlock_app::reports::{ReportsConfig, ReportsSettings};
use kemlock_reports::{Hibp, Lists};
use kemlock_store_sql::SqlStore;
use std::sync::Arc;

/// The reports' settings, read from the settings store.
pub struct SavedReportsSettings {
    settings: Settings<SqlStore, ServerCrypto, Layered>,
}

impl std::fmt::Debug for SavedReportsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedReportsSettings")
            .finish_non_exhaustive()
    }
}

impl SavedReportsSettings {
    pub fn new(store: SqlStore, crypto: ServerCrypto, env: Layered) -> Self {
        SavedReportsSettings {
            settings: Settings {
                repo: store,
                seal: crypto,
                env,
            },
        }
    }

    async fn read(&self) -> Result<ReportsSettings, AdminError> {
        let views = self.settings.list().await?;
        let on = |key: &str| {
            views
                .iter()
                .find(|view: &&SettingView| view.definition.key == key)
                .and_then(|view| view.value.as_deref())
                .is_some_and(is_on)
        };
        let key = match self.settings.secret("hibp_api_key").await? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .ok()
                .map(|text| text.trim().to_owned())
                .filter(|text| !text.is_empty()),
            None => None,
        };
        Ok(ReportsSettings {
            lookup_enabled: on("breach_lookup_enabled"),
            vault_emails: on("breach_lookup_vault_emails"),
            lists_fetch: on("report_lists_fetch"),
            hibp_key: key,
        })
    }
}

fn is_on(text: &str) -> bool {
    matches!(
        text.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    )
}

/// An admin error as the application's: a store failure says so; the rest can't come from a read.
fn app_error(error: AdminError) -> AppError {
    match error {
        AdminError::App(error) => error,
        other => AppError::Store(other.to_string()),
    }
}

impl ReportsConfig for SavedReportsSettings {
    fn current(&self) -> BoxFuture<'_, Result<ReportsSettings, AppError>> {
        Box::pin(async move { self.read().await.map_err(app_error) })
    }
}

/// What the report routes are given: the lookup and the lists (the only outbound calls), the
/// settings and the store of proofs.
pub fn runtime(
    store: &SqlStore,
    two_step: &TwoStepWiring,
    crypto: ServerCrypto,
    env: Layered,
) -> Result<ReportsRuntime<SqlStore>, RunError> {
    let hibp = Hibp::new().map_err(|e| RunError::Config(format!("security reports: {e}")))?;
    let lists = Lists::new().map_err(|e| RunError::Config(format!("security reports: {e}")))?;
    Ok(ReportsRuntime {
        repo: store.clone(),
        notices: two_step.notices.clone(),
        two_step: two_step.settings.clone(),
        config: Arc::new(SavedReportsSettings::new(store.clone(), crypto, env)),
        lookup: Arc::new(hibp),
        lists: Arc::new(lists),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kemlock_app::admin::Change;
    use kemlock_crypto::opaque::OpaqueServer;
    use kemlock_crypto::seal::ServerSeal;
    use std::collections::BTreeMap;

    fn crypto() -> ServerCrypto {
        ServerCrypto::new(ServerSeal::new(&[9u8; 32]), OpaqueServer::generate())
    }

    fn layered(env: &[(&str, &str)]) -> Layered {
        let env: BTreeMap<String, String> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        Layered::new(move |name| env.get(name).cloned(), BTreeMap::new())
    }

    async fn store() -> SqlStore {
        SqlStore::connect("sqlite::memory:")
            .await
            .expect("an in-memory store connects")
    }

    async fn save(store: &SqlStore, pairs: &[(&str, &str)]) {
        let settings = Settings {
            repo: store.clone(),
            seal: crypto(),
            env: layered(&[]),
        };
        let changes = pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), Change::Set((*v).to_owned())))
            .collect();
        settings.apply(&changes).await.expect("saved");
    }

    #[tokio::test]
    async fn everything_is_off_until_an_admin_turns_it_on() {
        let store = store().await;
        let config = SavedReportsSettings::new(store, crypto(), layered(&[]));
        let settings = config.current().await.expect("settings");
        assert_eq!(settings, ReportsSettings::default());
        assert!(!settings.lookup_available());
    }

    #[tokio::test]
    async fn saved_settings_and_the_sealed_key_are_read_at_each_call() {
        let store = store().await;
        let config = SavedReportsSettings::new(store.clone(), crypto(), layered(&[]));
        save(
            &store,
            &[
                ("breach_lookup_enabled", "true"),
                ("hibp_api_key", "0123456789abcdef"),
                ("report_lists_fetch", "yes"),
            ],
        )
        .await;
        let settings = config.current().await.expect("settings");
        assert!(settings.lookup_enabled);
        assert!(!settings.vault_emails);
        assert!(settings.lists_fetch);
        assert_eq!(settings.hibp_key.as_deref(), Some("0123456789abcdef"));
        assert!(settings.lookup_available());
        let stored = store
            .setting("setting.hibp_api_key")
            .await
            .expect("read")
            .expect("stored");
        assert!(!stored.contains("0123456789abcdef"), "sealed in the store");

        save(&store, &[("breach_lookup_enabled", "false")]).await;
        assert!(!config.current().await.expect("settings").lookup_available());
    }

    #[tokio::test]
    async fn the_environment_sets_the_key_and_the_switches() {
        let store = store().await;
        let env = layered(&[
            ("KEMLOCK_BREACH_LOOKUP_ENABLED", "1"),
            ("KEMLOCK_BREACH_LOOKUP_VAULT_EMAILS", "true"),
            ("KEMLOCK_HIBP_API_KEY", " fedcba9876543210 "),
        ]);
        let settings = SavedReportsSettings::new(store, crypto(), env)
            .current()
            .await
            .expect("settings");
        assert!(settings.lookup_enabled && settings.vault_emails);
        assert!(!settings.lists_fetch);
        assert_eq!(settings.hibp_key.as_deref(), Some("fedcba9876543210"));
    }
}
