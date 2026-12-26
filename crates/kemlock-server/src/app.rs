//! The composition root: reads the keys, connects the store, wires the API over it, and serves.

use crate::adapters::ServerCrypto;
use crate::client_addr;
use crate::config::Config;
use crate::federation::{self, ApiGate, Replication};
use crate::files::{self, Files};
use crate::health::{self, HealthState};
use crate::jobs;
use crate::keys::{self, KeyError};
use crate::listener::{ServeLimits, serve};
use crate::live::{self, Layered, SettingsWatch, SwitchMailer};
use crate::notify;
use crate::passkeys;
use crate::security_headers;
use crate::sends::{self, SendJobs};
use crate::shared_keys;
use crate::source;
use crate::sso;
use crate::two_step;
use axum::Router;
use axum::http::StatusCode;
use kemlock_api_fed::AdminGate;
use kemlock_api_kem::{Api, ApiConfig, ApiSecrets, JwsTokenSigner};
use kemlock_app::AuthConfig;
use kemlock_app::admin::AcceptInvite;
use kemlock_app::ports::Zeroizing;
use kemlock_crypto::hash;
use kemlock_crypto::seal::ServerSeal;
use kemlock_federation::{Connector, PairingLink, Replica};
use kemlock_store_sql::SqlStore;
use std::sync::Arc;
use std::time::Duration;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::{MakeSpan, TraceLayer};

/// The span of a request: the method and the path, never the query. Several routes carry a secret
/// in the query (`?token=` on attachments and invites, `?t=` on Sends), and tower-http's default
/// span records the whole URI at DEBUG.
#[derive(Debug, Clone, Copy, Default)]
struct PathOnlySpan;

impl<B> MakeSpan<B> for PathOnlySpan {
    fn make_span(&mut self, request: &axum::http::Request<B>) -> tracing::Span {
        tracing::debug_span!(
            "request",
            method = %request.method(),
            path = %request.uri().path(),
            version = ?request.version(),
        )
    }
}

/// How long a request may take before it is answered 408. WebSockets are upgraded long before.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How long an unpairing may take: what only the other server holds is taken back first.
const UNPAIR_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a request for `path` may take.
fn time_limit(path: &str) -> Duration {
    if path.starts_with("/admin/v1/federation/peers/") && path.ends_with("/unpair") {
        UNPAIR_TIMEOUT
    } else {
        REQUEST_TIMEOUT
    }
}

/// Answers 408 to a request that takes longer than its [`time_limit`].
async fn request_timeout(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let limit = time_limit(request.uri().path());
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

/// How long a POST to the space chain may take. A key replacement is one request of up to 32 MiB,
/// which the route reads at 256 KiB a second or faster (two and a half minutes at most, after a 30 second start),
/// so the two chain POST routes have a timeout of their own and enforce the rate themselves. The
/// other chain routes keep [`REQUEST_TIMEOUT`].
const CHAIN_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long a request to the file or Send routes may take before it is answered 408. These routes
/// are merged after [`REQUEST_TIMEOUT`] so large uploads and on-demand federated blob fetches have
/// more than 30 seconds, while slow-drip uploads remain bounded by a 30-minute request deadline.
/// A 100 MiB file on a slow link takes well over 5 minutes, so a shorter deadline fails it.
pub const UPLOAD_REQUEST_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Wraps a file or Send router with an upload request deadline, answering `408 Request Timeout`
/// when a request exceeds `timeout`.
fn with_upload_timeout(router: Router, timeout: Duration) -> Router {
    router.layer(TimeoutLayer::with_status_code(
        StatusCode::REQUEST_TIMEOUT,
        timeout,
    ))
}

/// The timeout of the chain routes: [`CHAIN_TIMEOUT`] for a POST (an append, or the answer to a
/// queued change), [`REQUEST_TIMEOUT`] for the reads and the dismissal.
async fn chain_timeout(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let limit = if request.method() == axum::http::Method::POST {
        CHAIN_TIMEOUT
    } else {
        REQUEST_TIMEOUT
    };
    match tokio::time::timeout(limit, next.run(request)).await {
        Ok(response) => response,
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error(transparent)]
    Keys(#[from] KeyError),
    #[error("can't use the data folder {path}: {source}")]
    DataFolder {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("can't open the database: {0}")]
    Store(String),
    #[error("{0}")]
    Config(String),
    #[error("can't listen on {address}: {source}")]
    Listen {
        address: String,
        #[source]
        source: std::io::Error,
    },
    #[error("the FIPS check failed: {0}")]
    Fips(String),
    #[error("the server stopped: {0}")]
    Serve(std::io::Error),
}

/// Everything wired, before it listens.
pub struct Built {
    pub api: Api<SqlStore, ServerCrypto, JwsTokenSigner>,
    pub store: SqlStore,
    /// The API, `/alive` and `/health`, with request tracing and timeouts.
    pub router: Router,
    /// What the attachment job needs; `run` starts it.
    pub files: Files,
    /// What the job that deletes due Sends needs; `run` starts it.
    pub send_jobs: SendJobs,
    /// The federation engine over the store.
    pub replica: Arc<Replica<SqlStore>>,
    /// The replication job and the other background work of federation; `run` starts it.
    pub replication: Arc<dyn Replication>,
    /// The saved settings, watched; `run` starts the polling and the applying.
    pub settings: Arc<SettingsWatch>,
    /// The mail sender the settings switch to another SMTP server.
    pub mailer: SwitchMailer,
    /// Outgoing email notices used by background jobs (such as `ApproveDue`).
    pub notices: kemlock_app::notices::Notices,
    /// Mail to the admins about what the server did.
    pub admin_mail: kemlock_notify::mail::AdminMail,
    /// Makes the push relays follow the saved settings.
    pub push: crate::notify::PushFollower,
}

impl std::fmt::Debug for Built {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Built").finish_non_exhaustive()
    }
}

/// Secrets for the API, derived from `server.key` so one file backs them all.
fn derive_secrets(server_key: &[u8; 32]) -> ApiSecrets {
    ApiSecrets {
        prelogin: hash::hmac_sha256(server_key, b"kemlock/v1/prelogin-secret"),
        dpop_nonce: hash::hmac_sha256(server_key, b"kemlock/v1/dpop-nonce-key"),
    }
}

/// What a failed FIPS check of the crypto module costs: the server logs why and does not start.
/// A FIPS build that served requests from a library not in FIPS mode would be the silent fallback
/// the build exists to prevent.
#[cfg(any(feature = "fips", test))]
fn refuse_unless_fips<E: std::fmt::Display>(check: Result<(), E>) -> Result<(), RunError> {
    check.map_err(|e| {
        let why = format!(
            "the linked aws-lc-rs is not the AWS-LC FIPS module in FIPS mode, or its self-test \
             failed ({e})"
        );
        tracing::error!(error = %why, "refusing to start: the FIPS module check failed");
        RunError::Fips(why)
    })
}

/// Reads or makes the keys, connects the store (which migrates it) and wires the API, with the
/// network client federation reaches its peers with.
pub async fn build(config: &Config) -> Result<Built, RunError> {
    build_with(config, federation::production).await
}

/// [`build`] with the connector and the pairing link federation uses to reach its peers chosen by
/// the caller: the gate test runs three servers in one process over channels.
pub async fn build_with<C, F>(config: &Config, make: F) -> Result<Built, RunError>
where
    C: Connector + 'static,
    F: FnOnce(&Arc<Replica<SqlStore>>) -> Result<(C, Arc<dyn PairingLink>), RunError>,
{
    // A FIPS build serves nothing until the module says it is in FIPS mode.
    #[cfg(feature = "fips")]
    refuse_unless_fips(kemlock_crypto::fips::verify())?;
    keys::create_data_folder(&config.data_folder).map_err(|source| RunError::DataFolder {
        path: config.data_folder.display().to_string(),
        source,
    })?;
    // A mistyped setting stops the start here, before anything is touched.
    let file = live::read_file_settings(config.config_file.as_deref()).map_err(RunError::Config)?;
    let set = Layered::from_config(config, file);
    for warning in live::check_settings(&set) {
        tracing::warn!("{warning}");
    }
    for name in live::retired_settings(&set, config.config_file.as_deref()) {
        tracing::warn!("{name} is retired and does nothing: remove it from the settings");
    }
    for key in live::unknown_file_keys(config.config_file.as_deref()) {
        tracing::warn!(
            key,
            "the config file has a key nothing reads: is it mistyped?"
        );
    }
    match keys::remove_old_token_key(&config.data_folder) {
        Ok(true) => tracing::info!("deleted the old token key (rsa_key.pem) from the data folder"),
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "couldn't delete the old token key from the data folder")
        }
    }
    // Before any key is read or made: a restore that was cut off has some still beside their places.
    if let Some(why) = crate::restore::unfinished_restore(&config.data_folder) {
        return Err(RunError::Config(why));
    }
    // Wiped when `build` returns: the seal keeps its own copy, which it wipes on drop.
    let server_key = Zeroizing::new(keys::load_or_create_server_key(
        &config.data_folder,
        config.server_key.as_deref(),
    )?);
    let seal = ServerSeal::new(&server_key);

    // A backup, restore or drill that was killed leaves the database in plain behind.
    kemlock_backup::remove_abandoned_work(&config.data_folder, std::time::SystemTime::now());
    // On PostgreSQL and MySQL a backup archive goes first when backups are set up; SQLite is
    // copied by the store itself.
    crate::backups::before_migration(config)
        .await
        .map_err(RunError::Config)?;
    let store = SqlStore::connect(&config.database_url)
        .await
        .map_err(|e| RunError::Store(e.to_string()))?;
    // A server with a data folder of its own has no note of a restore that did not finish: the
    // database says so too.
    if store
        .restore_unfinished()
        .await
        .map_err(|e| RunError::Store(e.to_string()))?
    {
        return Err(RunError::Config(
            "a restore into this database did not finish: run the same `kemlock-cli restore` again \
             before starting the server"
                .to_owned(),
        ));
    }
    // Each key file has a copy in the database, which every replica takes (see `shared_keys`).
    let folder = &config.data_folder;
    let opaque = shared_keys::shared(&store, folder, keys::OPAQUE_SETUP_FILE, || {
        Ok(keys::load_opaque_server(folder, &seal)?)
    })
    .await?;
    let opaque2 = shared_keys::shared(&store, folder, keys::OPAQUE2_SETUP_FILE, || {
        Ok(keys::load_opaque2_server(folder, &seal)?)
    })
    .await?;
    let opaque2_signing =
        shared_keys::shared(&store, folder, keys::OPAQUE2_SIGNING_KEY_FILE, || {
            Ok(keys::load_opaque2_signing_key(folder, &seal)?)
        })
        .await?;
    let signing_key = shared_keys::shared(&store, folder, keys::SIGNING_KEY_FILE, || {
        Ok(keys::load_signing_key(folder, &seal)?)
    })
    .await?;
    let crypto = {
        use kemlock_app::ports::OpaqueEpochRepo;
        use kemlock_domain::{OpaqueEpoch, OpaqueEpochStatus};
        use std::collections::BTreeMap;

        let stored = store
            .list_opaque_epochs()
            .await
            .map_err(|e| RunError::Store(e.to_string()))?;
        let stored_v2: BTreeMap<u32, Option<Vec<u8>>> = store
            .list_opaque2_epochs()
            .await
            .map_err(|e| RunError::Store(e.to_string()))?
            .into_iter()
            .map(|(m, s2)| (m.epoch, s2))
            .collect();
        if stored.is_empty() {
            let epoch1 = OpaqueEpoch {
                epoch: 1,
                status: OpaqueEpochStatus::Active,
                created_at: time::OffsetDateTime::now_utc(),
                retired_at: None,
            };
            let sealed_setup = crate::adapters::seal_opaque_epoch(&seal, 1, &opaque);
            let sealed_setup2 = crate::adapters::seal_opaque2_epoch(&seal, 1, &opaque2);
            store
                .put_opaque_epoch(&epoch1, &sealed_setup)
                .await
                .map_err(|e| RunError::Store(e.to_string()))?;
            store
                .put_opaque2_epoch(1, &sealed_setup2)
                .await
                .map_err(|e| RunError::Store(e.to_string()))?;
            let mut m1 = BTreeMap::new();
            m1.insert(1, opaque);
            let mut m2 = BTreeMap::new();
            m2.insert(1, opaque2);
            ServerCrypto::with_opaque2_epochs(seal, 1, m1, m2, opaque2_signing)
        } else {
            let mut active_epoch = 1u32;
            let mut map = BTreeMap::new();
            let mut map2 = BTreeMap::new();
            for (meta, sealed_setup) in stored {
                if meta.status == OpaqueEpochStatus::Retired {
                    continue;
                }
                let srv = crate::adapters::open_opaque_epoch(&seal, meta.epoch, &sealed_setup)
                    .map_err(|_| {
                        RunError::Config(format!(
                            "opaque_epochs row {} could not be opened under server.key",
                            meta.epoch
                        ))
                    })?;
                let srv2 = match stored_v2.get(&meta.epoch).and_then(Option::as_deref) {
                    Some(sealed2) => crate::adapters::open_opaque2_epoch(
                        &seal, meta.epoch, sealed2,
                    )
                    .map_err(|_| {
                        RunError::Config(format!(
                            "opaque_epochs opaque2 row {} could not be opened under server.key",
                            meta.epoch
                        ))
                    })?,
                    None => {
                        let fresh2 = if meta.epoch == 1 {
                            kemlock_crypto::opaque2::Opaque2ServerSetup::from_bytes(
                                opaque2.to_bytes().as_slice(),
                            )
                            .map_err(|_| RunError::Config("opaque2 setup invalid".to_owned()))?
                        } else {
                            kemlock_crypto::opaque2::Opaque2ServerSetup::generate(meta.epoch)
                                .map_err(|_| RunError::Config("opaque2 keygen failed".to_owned()))?
                        };
                        let sealed2 =
                            crate::adapters::seal_opaque2_epoch(&seal, meta.epoch, &fresh2);
                        store
                            .put_opaque2_epoch(meta.epoch, &sealed2)
                            .await
                            .map_err(|e| RunError::Store(e.to_string()))?;
                        fresh2
                    }
                };
                if meta.status == OpaqueEpochStatus::Active {
                    active_epoch = meta.epoch;
                }
                map.insert(meta.epoch, srv);
                map2.insert(meta.epoch, srv2);
            }
            if map.is_empty() {
                let mut m1 = BTreeMap::new();
                m1.insert(1, opaque);
                let mut m2 = BTreeMap::new();
                m2.insert(1, opaque2);
                ServerCrypto::with_opaque2_epochs(seal, 1, m1, m2, opaque2_signing)
            } else {
                ServerCrypto::with_opaque2_epochs(seal, active_epoch, map, map2, opaque2_signing)
            }
        }
    };
    // Secrets stored before they were sealed to their accounts are sealed again, bound, and the
    // old form then stops opening: it would let someone who can write the database keep a copy of
    // a secret sealed the old way and paste it into any row. The pass runs once and records it, so
    // it never seals a bare blob that turns up later; a restore of a database from before the pass
    // brings no record, and the pass runs for it. A failure leaves the old form readable and says
    // so.
    match store.bind_secrets(&crypto).await {
        Ok(report) => {
            kemlock_app::sealed::allow_bare_secrets(false);
            if report.sealed_again > 0 || report.unreadable > 0 {
                tracing::info!(
                    sealed_again = report.sealed_again,
                    unreadable = report.unreadable,
                    "stored second-step secrets are sealed to their accounts"
                );
            }
        }
        Err(e) => tracing::warn!(
            error = %e,
            "couldn't seal the stored secrets to their accounts; the old form stays readable"
        ),
    }
    // A space chained before the chain's policies were enforced keeps the settings its route had
    // set: once, the policies each chain signs are written to the table the server enforces.
    match store.project_chain_policies().await {
        Ok(0) => {}
        Ok(spaces) => tracing::info!(spaces, "the policies of chained spaces follow their chains"),
        Err(e) => tracing::warn!(error = %e, "couldn't project the policies of chained spaces"),
    }
    // SSO settings from `KEMLOCK_SSO_*` fill an empty table; a bad value turns SSO off and says why.
    match sso::seed_from_env(&store, &crypto, &|name| std::env::var(name).ok()).await {
        Ok(true) => tracing::info!("single sign-on is set up from the KEMLOCK_SSO_* settings"),
        Ok(false) => {}
        Err(e) => {
            tracing::warn!(error = %e, "single sign-on isn't set up from the KEMLOCK_SSO_* settings")
        }
    }

    // Mail, live sync between replicas and the push relay (`KEMLOCK_SMTP_*`, `KEMLOCK_PUSH_*`).
    let notifications =
        notify::start(config, &|name| std::env::var(name).ok(), &store, &crypto).await?;
    // Emailed codes, from the environment (`KEMLOCK_EMAIL_*`).
    let two_step = two_step::wire(
        &|name| std::env::var(name).ok(),
        notifications.notices.clone(),
    )?;
    // AGPL-3.0 section 13: where the source of this exact build is offered, on `/kem/v1/config`.
    let commit = source::build_commit();
    let api_config = ApiConfig {
        domain: config.domain.clone(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        source_url: source::source_url(config.source_url.as_deref(), commit.as_deref()),
        commit,
        auth: AuthConfig {
            signups_allowed: config.signups_allowed,
            max_devices: config.max_devices_per_account,
            ..AuthConfig::default()
        },
        trusted_proxies: config.trusted_proxies.clone(),
        ip_header: config.ip_header.clone(),
        browser_extension_ids: config.browser_extension_ids.clone(),
    };
    let api = Api::new(
        store.clone(),
        crypto.clone(),
        JwsTokenSigner::new(signing_key),
        notifications.hub.clone(),
        api_config,
        derive_secrets(&server_key),
    )
    .map_err(|e| RunError::Config(format!("KEMLOCK_DOMAIN: {e}")))?;
    // The second steps a sign-in lists are the ones this server can answer.
    api.set_two_step_settings(two_step.settings.clone());

    // What the console saves takes effect: the environment, then the config file, then the saved
    // settings, read now and again when they change (`run` starts the watching).
    let file_settings =
        live::read_file_settings(config.config_file.as_deref()).map_err(RunError::Config)?;
    let layered = Layered::from_config(config, file_settings);
    let settings = SettingsWatch::start(store.clone(), api.crypto.clone(), layered.clone())
        .await
        .map_err(RunError::Store)?;
    live::apply(
        &settings.current(),
        &api.live,
        &api.limits,
        &notifications.mailer,
    );
    notifications.push_follower.follow(&settings.current());
    settings.overlay_retention(&store);
    // The settings the store reads itself follow the config file too.
    settings.overlay_store_settings(&store);
    // An invited address registers with its token while sign-ups are closed.
    api.live.set_invites(Arc::new(AcceptInvite {
        repo: store.clone(),
        env: api.crypto.clone(),
    }));
    let env_bool = |name: &str| {
        std::env::var(name)
            .ok()
            .and_then(|v| match v.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            })
    };
    if let Some(v) = env_bool("KEMLOCK_ALLOW_WEB_VAULT") {
        api.live.set_allow_web_vault(v);
    }

    let (blobs, blob_settings) = files::open_blobs(&config.data_folder)?;

    let sso_runtime =
        sso::runtime(store.clone()).map_err(|e| RunError::Config(format!("SSO: {e}")))?;
    let relying_party = passkeys::relying_party(&config.domain)
        .map_err(|e| RunError::Config(format!("KEMLOCK_DOMAIN (WebAuthn): {e}")))?;
    let erasure_files =
        crate::privacy::server_files(&config.data_folder).map_err(RunError::Config)?;
    let admin_erasure = kemlock_app::privacy::EraseAccount {
        users: store.clone(),
        eraser: store.clone(),
        files: erasure_files.clone(),
        settings: store.clone(),
        log: store.clone(),
        env: api.crypto.clone(),
        notices: api.background_notices(),
    };
    let account_routes = kemlock_api_kem::account_router(api.clone(), store.clone(), erasure_files);
    let gate: Arc<dyn AdminGate> = Arc::new(ApiGate::new(api.clone()));
    federation::share_identity(config, &server_key, &store).await?;
    // The largest file as the console last saved it, else the one the file routes are built with.
    let largest_file = {
        let (live, built) = (api.live.clone(), blob_settings.max_size);
        move || live.max_file_size().unwrap_or(built)
    };
    // A change from another server wakes the devices connected here, as one saved here does.
    let on_arrival = {
        let hub = api.hub.clone();
        move |vault| hub.wake(vault)
    };
    let federated = federation::wire(
        config,
        &server_key,
        &store,
        federation::files_of(blobs.clone()),
        federation::Server {
            largest_file,
            on_arrival,
        },
        gate,
        make,
    )?;
    let (files_router, files) =
        files::wire(&api, &store, blobs, &blob_settings, federated.fetcher())?;
    let (sends_router, spaces_router, send_jobs) =
        sends::wire(&config.data_folder, &api, &store, federated.fetcher())?;
    // The security reports: Have I Been Pwned, the lists and the admin's settings for them.
    let reports = crate::reports::runtime(&store, &two_step, api.crypto.clone(), layered.clone())?;
    let router = Router::new()
        .merge(health::router(HealthState::new(
            store.clone(),
            config.data_folder.clone(),
        )))
        // /LICENSE.txt, /NOTICE.txt and /THIRD-PARTY-NOTICES.txt, ahead of the web vault.
        .merge(source::router(source::third_party_paths()))
        .merge(kemlock_api_kem::router(api.clone(), store.clone()))
        .merge(kemlock_api_kem::push_router(api.clone(), store.clone()))
        .merge(kemlock_api_kem::custom_fields_router(
            api.clone(),
            store.clone(),
        ));
    // The web vault takes the GET addresses the API and the health routes don't.
    #[cfg(feature = "web")]
    let router = router.merge(crate::web::router());
    let router = router
        .merge(kemlock_api_kem::duplicates_router(
            api.clone(),
            store.clone(),
            store.clone(),
        ))
        .merge(spaces_router)
        .merge(kemlock_api_kem::space_recovery_router(
            api.clone(),
            store.clone(),
        ))
        .merge(kemlock_api_kem::sso_router(api.clone(), sso_runtime))
        .merge(kemlock_api_kem::passkeys_router(
            api.clone(),
            passkeys::runtime(store.clone(), relying_party.clone()),
        ))
        .merge(kemlock_api_kem::two_step_router(
            api.clone(),
            two_step.runtime(store.clone()),
        ))
        .merge(kemlock_api_kem::recovery_kit_router(
            api.clone(),
            store.clone(),
        ))
        .merge(kemlock_api_kem::reports_router(api.clone(), reports))
        .merge(account_routes)
        // The profile: name, master password and sign-in address.
        .merge(kemlock_api_kem::profile_router(api.clone(), store.clone()))
        .merge(kemlock_api_kem::resilience_router(
            api.clone(),
            store.clone(),
        ))
        .merge(kemlock_api_kem::rotation_router(api.clone(), store.clone()))
        // /.well-known/security.txt, from the admin settings.
        .merge(crate::security_txt::router(
            kemlock_app::admin::Settings {
                repo: store.clone(),
                seal: crypto,
                env: kemlock_app::admin::FnEnv(|name: &str| std::env::var(name).ok()),
            },
            &config.domain,
        ))
        .merge(kemlock_api_admin::admin_router(
            api.clone(),
            kemlock_api_admin::AdminRuntime::new(
                store.clone(),
                store.clone(),
                store.clone(),
                std::sync::Arc::new(kemlock_identity::DnsTxtResolver::new()),
                notifications.admin_mail.clone(),
                layered,
            )
            .with_passkeys(passkeys::step_up(
                store.clone(),
                relying_party,
                api.crypto.clone(),
            ))
            // "Delete user" takes the whole erasure: Sends, files, the sign-in log, federated peers.
            .with_account_erasure(api.erasing_to_its_end(Arc::new(admin_erasure)))
            .on_settings_saved({
                let settings = settings.clone();
                move || settings.nudge()
            })
            .with_push_relay(notifications.push_relay.clone())
            .with_data_folder(config.data_folder.display().to_string()),
        ))
        .merge(federated.router)
        // Members, roles, policies and keys of a federated space are written at its home only.
        .layer(axum::middleware::from_fn_with_state(
            federated.home_gate.clone(),
            kemlock_api_fed::home_gate::<SqlStore>,
        ))
        // What the Klavidor API reads of federation: a vault's servers, siblings, copied accounts.
        .layer(axum::middleware::from_fn(request_timeout))
        // After the timeout above: the two chain POST routes have a longer one of their own, under
        // the same layers as the routes above.
        .merge(
            kemlock_api_kem::space_chain_router(api.clone(), store.clone())
                .layer(axum::middleware::from_fn_with_state(
                    federated.home_gate.clone(),
                    kemlock_api_fed::home_gate::<SqlStore>,
                ))
                .layer(axum::middleware::from_fn(chain_timeout)),
        )
        // And the file and Send routes (all merged BEFORE attaching `federated.view` so
        // `sends_router` receives `MaybeView` and enforces federated `maxAccess` limits), each
        // bounded by the upload request deadline.
        .merge(with_upload_timeout(files_router, UPLOAD_REQUEST_TIMEOUT))
        .merge(with_upload_timeout(sends_router, UPLOAD_REQUEST_TIMEOUT))
        .layer(axum::Extension(federated.view))
        .layer(TraceLayer::new_for_http().make_span_with(PathOnlySpan))
        // Outermost, so every route (both APIs, the admin console, federation) has its client
        // address settled and every event a request writes carries it.
        .layer(axum::middleware::from_fn_with_state(
            client_addr::ClientAddrSettings::from_config(config),
            client_addr::settle_client_address,
        ))
        // Outside everything, so even a refusal from a layer below carries them.
        .layer(axum::middleware::from_fn_with_state(
            security_headers::SecurityHeaders::for_domain(&config.domain),
            security_headers::add_security_headers,
        ));
    Ok(Built {
        api,
        store,
        router,
        files,
        send_jobs,
        replica: federated.replica,
        replication: federated.replication,
        settings,
        mailer: notifications.mailer,
        notices: notifications.notices,
        admin_mail: notifications.admin_mail,
        push: notifications.push_follower,
    })
}

/// Resolves when the process is asked to stop: Ctrl-C, or SIGTERM on Unix (what `docker stop`
/// sends).
async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            // No signal handler: never resolve on this branch.
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutting down");
}

/// Binds the address, preferring dual-stack `::` and falling back to IPv4 on a host without IPv6.
async fn bind(config: &Config) -> Result<tokio::net::TcpListener, RunError> {
    let attempt = |address: &str| tokio::net::TcpListener::bind((address.to_owned(), config.port));
    match attempt(&config.address).await {
        Ok(listener) => Ok(listener),
        Err(e) if config.address == "::" => {
            tracing::warn!(error = %e, "can't listen on [::]; trying 0.0.0.0");
            attempt("0.0.0.0").await.map_err(|source| RunError::Listen {
                address: format!("0.0.0.0:{}", config.port),
                source,
            })
        }
        Err(source) => Err(RunError::Listen {
            address: format!("{}:{}", config.address, config.port),
            source,
        }),
    }
}

/// Whether `domain` is a plain `http://` address that isn't on this machine. Klavidor serves plain
/// HTTP only, so a public address needs a TLS proxy or tunnel in front; `localhost` and loopback
/// addresses are the development setup and don't count.
fn is_remote_plain_http(domain: &str) -> bool {
    let domain = domain.trim();
    let Some(prefix) = domain.get(.."http://".len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("http://") {
        return false;
    }
    let rest = &domain["http://".len()..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(bracketed) => bracketed.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost" || host.ends_with(".localhost") {
        return false;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !ip.is_loopback(),
        Err(_) => true,
    }
}

/// How long a stopping server waits for the mail it still has to send.
const MAIL_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Runs the server until it is asked to stop.
pub async fn run(config: Config) -> Result<(), RunError> {
    if is_remote_plain_http(&config.domain) {
        tracing::warn!(
            domain = %config.domain,
            "KEMLOCK_DOMAIN is a plain http:// address. Klavidor Server has no TLS of its own: put a TLS \
             proxy or a tunnel in front of it, or sign-ins and vault data cross the network in \
             the clear"
        );
    }
    let old = crate::config::no_longer_read_set(&|name| std::env::var(name).ok());
    if !old.is_empty() {
        let list = old
            .iter()
            .map(|(name, new)| {
                if new.is_empty() {
                    format!("{name} (nothing replaces it)")
                } else {
                    format!("{name} (use {new})")
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        tracing::warn!("these variables are set but no longer read; rename them: {list}");
    }
    if let Some(header) = &config.ip_header_ignored {
        tracing::warn!(
            header = %header,
            "KEMLOCK_IP_HEADER is set but KEMLOCK_TRUSTED_PROXIES is empty, so the header is IGNORED: \
             every client counts as the proxy and shares one rate-limit budget, so a few failed \
             sign-ins can lock everyone out. Set KEMLOCK_TRUSTED_PROXIES to the address of your \
             reverse proxy"
        );
    }
    let Built {
        api,
        store,
        router,
        files,
        send_jobs,
        replication,
        settings,
        mailer,
        admin_mail,
        push,
        ..
    } = build(&config).await?;
    send_jobs.spawn_purge();
    // Peers are visited, nudged and pulled from, and the descriptor refreshed, in the background.
    let replication_tasks = replication.spawn();
    // Settings saved in the console, here or on another replica, reach the running server.
    let settings_apply = settings.spawn_apply({
        let api = api.clone();
        move |snapshot| {
            live::apply(snapshot, &api.live, &api.limits, &mailer);
            push.follow(snapshot);
        }
    });
    let settings_poll = settings.spawn_poll();
    let listener = bind(&config).await?;
    let local = listener
        .local_addr()
        .map_or_else(|_| config.address.clone(), |a| a.to_string());
    tracing::info!(address = %local, domain = %config.domain, "kemlock-server {} listening", env!("CARGO_PKG_VERSION"));

    // With no admin yet, the setup code is the one thing an operator needs from this log, so it
    // is logged as a warning: it shows at any level but `error`.
    match api.start_setup().await {
        Ok(Some(code)) => tracing::warn!(
            "first run: no admin exists. Open {} and enter the setup code {} (it is valid until \
             this server restarts; a restart makes a new one)",
            config.domain,
            code.as_display()
        ),
        Ok(None) => {}
        Err(e) => tracing::error!(error = %e, "couldn't start setup"),
    }

    // The background jobs (old tombstones, emergency-access timer, expired device approvals,
    // orphaned files) each run on one replica at a time, under a lease.
    let background = jobs::spawn_all(&store, &api.crypto, files, &api.hub.notices(), &admin_mail);
    // Retention, backups and accounts whose deletion grace period ended.
    let retention = crate::privacy::spawn_retention(
        store.clone(),
        api.crypto.clone(),
        crate::privacy::server_files(&config.data_folder).map_err(RunError::Config)?,
        api.hub.notices(),
    );
    // A bad backup setting in the environment stops the start; the schedule itself follows the
    // saved settings from here on.
    crate::backups::settings(&config).map_err(RunError::Config)?;
    let layout = crate::backups::layout(&config).map_err(RunError::Config)?;
    let backups = crate::backups::spawn_backups(store.clone(), settings.clone(), layout);
    serve(
        listener,
        router,
        ServeLimits::from_config(&config),
        shutdown_signal(),
    )
    .await;
    // Mail still on its way goes out, and an account erasure under way finishes, before the
    // process ends.
    if tokio::time::timeout(MAIL_DRAIN_TIMEOUT, api.background.drain())
        .await
        .is_err()
    {
        tracing::warn!(
            "the server stopped before its background work was done: some mail may not have been \
             sent, and an account erasure may not have finished"
        );
    }
    background.abort();
    retention.abort();
    settings_poll.abort();
    settings_apply.abort();
    backups.abort();
    for task in replication_tasks {
        task.abort();
    }
    // Let SQLite checkpoint its write-ahead log before the process ends.
    if let Err(e) = store.close().await {
        tracing::warn!(error = %e, "couldn't close the database cleanly");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Mutex;

    /// An unpairing takes back what only the peer holds, which the usual limit would cut off.
    #[test]
    fn an_unpairing_has_longer_than_other_requests() {
        let peer = "/admin/v1/federation/peers/00000000-0000-0000-0000-000000000001";
        assert_eq!(time_limit(&format!("{peer}/unpair")), UNPAIR_TIMEOUT);
        assert_eq!(time_limit(peer), REQUEST_TIMEOUT);
        assert_eq!(time_limit("/kem/v1/items/unpair"), REQUEST_TIMEOUT);
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("buffer").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_plain_http_domain_off_this_machine_is_flagged() {
        for remote in [
            "http://vault.example.com",
            "http://vault.example.com:8080/",
            "HTTP://192.168.1.20:8080",
            "http://[2001:db8::1]:8080",
            "http://user@vault.example.com",
        ] {
            assert!(is_remote_plain_http(remote), "{remote}");
        }
        for fine in [
            "https://vault.example.com",
            "http://localhost:8080",
            "http://app.localhost",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "",
        ] {
            assert!(!is_remote_plain_http(fine), "{fine}");
        }
    }

    #[test]
    fn the_request_span_has_the_path_and_never_the_query() {
        let captured = Captured::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::NEW)
            .with_writer({
                let captured = captured.clone();
                move || captured.clone()
            })
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            let request = axum::http::Request::builder()
                .uri("/kem/v1/live?token=eyJsecret.jwt.value&t=xyz")
                .body(())
                .expect("request");
            let _span = PathOnlySpan.make_span(&request);
        });
        let log = String::from_utf8(captured.0.lock().expect("buffer").clone()).expect("utf-8");
        assert!(log.contains("/kem/v1/live"), "the path is logged: {log}");
        assert!(!log.contains("secret"), "the access token leaked: {log}");
        assert!(!log.contains("token"), "the query leaked: {log}");
        assert!(!log.contains("xyz"), "the query leaked: {log}");
    }

    #[test]
    fn a_failed_fips_check_stops_the_server_and_says_why() {
        assert!(refuse_unless_fips::<&str>(Ok(())).is_ok());
        let refused = refuse_unless_fips(Err("invalid")).expect_err("refused");
        assert!(matches!(&refused, RunError::Fips(why) if why.contains("FIPS module")));
        assert!(refused.to_string().starts_with("the FIPS check failed"));
    }

    #[cfg(feature = "fips")]
    #[test]
    fn a_fips_build_passes_its_own_check() {
        refuse_unless_fips(kemlock_crypto::fips::verify()).expect("the module is in FIPS mode");
    }

    #[tokio::test]
    async fn file_and_send_routes_enforce_the_upload_timeout_independently_of_api_timeout() {
        use axum::body::Body;
        use axum::http::Request;
        use axum::routing::{get, put};
        use tower::ServiceExt as _;

        // A 100 MiB file at 512 kbit/s takes about 27 minutes.
        assert_eq!(UPLOAD_REQUEST_TIMEOUT, Duration::from_secs(30 * 60));

        let api_timeout = Duration::from_millis(30);
        let upload_timeout = Duration::from_millis(250);
        let medium = Duration::from_millis(90);

        let api_router = Router::new()
            .route(
                "/kem/v1/items",
                get(move || async move {
                    tokio::time::sleep(medium).await;
                    StatusCode::OK
                }),
            )
            .layer(TimeoutLayer::with_status_code(
                StatusCode::REQUEST_TIMEOUT,
                api_timeout,
            ));

        async fn stall() -> StatusCode {
            std::future::pending::<StatusCode>().await
        }

        let files_router = Router::new()
            .route(
                "/kem/v1/items/ok/files/1",
                put(move || async move {
                    tokio::time::sleep(medium).await;
                    StatusCode::OK
                }),
            )
            .route("/kem/v1/items/slow/files/1", put(stall));

        let sends_router = Router::new()
            .route(
                "/kem/v1/sends/ok/file",
                put(move || async move {
                    tokio::time::sleep(medium).await;
                    StatusCode::OK
                }),
            )
            .route("/kem/v1/sends/slow/file", put(stall));

        let app = api_router
            .merge(with_upload_timeout(files_router, upload_timeout))
            .merge(with_upload_timeout(sends_router, upload_timeout));

        // Ordinary API route is still governed by the short API timeout.
        let api_slow = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/kem/v1/items")
                    .body(Body::empty())
                    .expect("request"),
            )
            .await
            .expect("response");
        assert_eq!(api_slow.status(), StatusCode::REQUEST_TIMEOUT);

        // File and Send uploads that exceed the short API timeout still succeed within the
        // upload timeout.
        for uri in ["/kem/v1/items/ok/files/1", "/kem/v1/sends/ok/file"] {
            let reply = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(uri)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(reply.status(), StatusCode::OK, "{uri}");
        }

        // Slow-drip or stalled file and Send requests are cut off with 408 Request Timeout.
        for uri in ["/kem/v1/items/slow/files/1", "/kem/v1/sends/slow/file"] {
            let reply = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("PUT")
                        .uri(uri)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response");
            assert_eq!(reply.status(), StatusCode::REQUEST_TIMEOUT, "{uri}");
        }
    }
}
