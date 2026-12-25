//! Wires `kemlock-notify` into the server: mail for the notices the API raises, the live hub
//! and its fan-out between replicas, and push to the phones.
//!
//! Mail is set up by `KEMLOCK_SMTP_HOST`, `KEMLOCK_SMTP_FROM`, `KEMLOCK_SMTP_FROM_NAME`, `KEMLOCK_SMTP_PORT`, `KEMLOCK_SMTP_SECURITY`,
//! `KEMLOCK_SMTP_USERNAME`, `KEMLOCK_SMTP_PASSWORD`, `KEMLOCK_SMTP_TIMEOUT`, `KEMLOCK_SMTP_ACCEPT_INVALID_CERTS` and
//! `KEMLOCK_SMTP_ACCEPT_INVALID_HOSTNAMES`.
//!
//! The server pushes to iPhones itself with an Apple key,
//! `KEMLOCK_APNS_KEY_FILE`, `KEMLOCK_APNS_KEY_ID` and `KEMLOCK_APNS_TEAM_ID` (all three or none),
//! `KEMLOCK_APNS_TOPIC` (default `com.arsslensoft.kemlock`) and `KEMLOCK_APNS_SANDBOX` (default false); to
//! Android phones through UnifiedPush with no setting. A push relay is an optional fallback for
//! iPhones, off unless turned on: `KEMLOCK_PUSH_RELAY_URL` (the relay's address; there is no
//! default) and `KEMLOCK_PUSH_RELAY` (`true` registers this server with it at start when it hasn't
//! yet).

use crate::adapters::ServerCrypto;
use crate::app::RunError;
use crate::config::Config;
use crate::live::{self, Snapshot, SwitchMailer};
use kemlock_api_kem::LiveHub;
use kemlock_app::admin::settings::KEY_PREFIX;
use kemlock_app::admin::{PushRelayControl, SettingsRepo};
use kemlock_app::notices::Notices;
use kemlock_app::ports::StoreError;
use kemlock_app::push::{PushRepo, is_relay_url};
use kemlock_domain::Owner;
use kemlock_notify::Notify;
use kemlock_notify::audience::{Audience, SpaceMembers};
use kemlock_notify::fanout::{Fanout, FanoutOptions, Sink};
use kemlock_notify::mail::{
    AdminMail, Branding, LogMailer, MailOutbox, Mailer, SmtpConfig, SmtpMailer,
};
use kemlock_notify::push::{
    ApnsConfig, ApnsSender, BuiltInPush, DirectSenders, PushDispatcher, PushRelayAdmin,
    RelayClient, UnifiedPushSender, enable_relay, is_retired_relay_url,
};
use kemlock_store_sql::SqlStore;
use std::sync::{Arc, Mutex, PoisonError};

/// What the server needs from the wiring.
pub struct Notifications {
    /// The hub the API is built with: its sockets, its mail and its path to the fan-out.
    pub hub: LiveHub,
    /// The sender mail goes out through (SMTP, or a log line without `KEMLOCK_SMTP_HOST`): the emailed
    /// two-step codes use it too.
    pub notices: Notices,
    /// The switch under `notices`: the settings the console saves point it at another SMTP
    /// server while the server runs.
    pub mailer: SwitchMailer,
    /// The same SMTP server for the admin console's alerts and invitations to the server; says no
    /// mail is set up without `KEMLOCK_SMTP_HOST`.
    pub admin_mail: AdminMail,
    /// Shows push for the admin console and turns the optional relay on and off
    /// (`/admin/v1/push-relay`).
    pub push_relay: Arc<dyn PushRelayControl>,
    /// Applies the saved push settings to the running relays.
    pub push_follower: PushFollower,
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications")
            .field("hub", &self.hub)
            .finish_non_exhaustive()
    }
}

/// Builds the mail senders: SMTP when `KEMLOCK_SMTP_HOST` is set, else a sender that only logs for the
/// notices, while the admin console's says no mail is set up until an SMTP server is in use. The
/// notices sit behind a
/// [`SwitchMailer`], so the SMTP settings saved in the console can replace the server while it runs
/// (see `live`); the admin console's mail goes through the same switch.
fn mail(
    config: &Config,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<(Notices, SwitchMailer, AdminMail), RunError> {
    let smtp = SmtpConfig::from_lookup(env).map_err(|e| RunError::Config(e.to_string()))?;
    let mailer: Arc<dyn Mailer> = match smtp {
        None => Arc::new(LogMailer),
        Some(smtp) => {
            let mailer =
                SmtpMailer::new(&smtp).map_err(|e| RunError::Config(format!("SMTP: {e}")))?;
            tracing::info!(host = %smtp.host, port = smtp.port, "mail goes out over SMTP");
            Arc::new(mailer)
        }
    };
    let switch = SwitchMailer::new(mailer);
    let outbox = MailOutbox::new(
        Arc::new(switch.clone()),
        Branding::new(config.domain.clone()),
    );
    // The console asks the switch whether it sends, so SMTP settings saved later count.
    let admin_mail = AdminMail::new(Some(Arc::new(switch.clone())));
    Ok((outbox.into_notices(), switch, admin_mail))
}

/// Starts the notification machinery over `store`.
pub async fn start(
    config: &Config,
    env: &dyn Fn(&str) -> Option<String>,
    store: &SqlStore,
    crypto: &ServerCrypto,
) -> Result<Notifications, RunError> {
    let (notices, mailer, admin_mail) = mail(config, env)?;

    // The hub every replica's sockets hang off.
    let local = LiveHub::new().with_notices(notices.clone());
    let audience = Arc::new(SpaceMembers(store.clone()));
    let sink = {
        let hub = local.clone();
        let hub_all = local.clone();
        Sink::new(
            move |owner| {
                match owner {
                    Owner::User(_) => hub.nudge(owner),
                    // `/kem/v1/live` sockets are an account's: a space's nudge goes to each of its
                    // confirmed members' sockets.
                    Owner::Space(_) => {
                        let (hub, audience) = (hub.clone(), audience.clone());
                        tokio::spawn(async move {
                            for user in audience.users(owner).await {
                                hub.nudge(Owner::User(user));
                            }
                        });
                    }
                }
            },
            move || {
                hub_all.nudge_all();
            },
        )
    };
    let fanout = Fanout::connect(store, sink, FanoutOptions::default())
        .await
        .map_err(|e| RunError::Store(format!("can't set up live sync between replicas: {e}")))?;
    tracing::info!(transport = ?fanout.transport(), "live sync is set up");

    // The server's own Apple push, when it has a key. A bad setting stops the start.
    let apns = ApnsConfig::from_lookup(env)
        .map_err(|e| RunError::Config(e.to_string()))?
        .map(ApnsSender::new)
        .transpose()
        .map_err(|e| RunError::Config(format!("KEMLOCK_APNS_*: {e}")))?;
    match &apns {
        Some(apns) => tracing::info!(
            sandbox = apns.sandbox(),
            "iPhones are pushed to through Apple"
        ),
        None => tracing::info!("no Apple push key (KEMLOCK_APNS_*): iPhones need the relay"),
    }
    let built_in = BuiltInPush::of(apns.as_ref());
    let direct = DirectSenders {
        apns,
        unified_push: UnifiedPushSender::from_lookup(env).map_err(RunError::Config)?,
    };

    // The optional push relay. It does nothing until the server has registered with it.
    let (relay_url, register_again) = relay_at_start(config, env, store).await?;
    let client = RelayClient::new(&relay_url)
        .map_err(|e| RunError::Config(format!("KEMLOCK_PUSH_RELAY_URL: {e}")))?;
    if register_again {
        register_with_relay(store.clone(), crypto.clone(), client.clone());
    }
    // Registering with the relay when `KEMLOCK_PUSH_RELAY` is on is the follower's job, so a
    // setting saved later counts as much as the environment.
    let push_relay: Arc<dyn PushRelayControl> = Arc::new(PushRelayAdmin::new(
        store.clone(),
        crypto.clone(),
        client.clone(),
        relay_url.clone(),
        built_in,
    ));
    let push = PushDispatcher::start(
        store.clone(),
        SpaceMembers(store.clone()),
        crypto.clone(),
        client.clone(),
        direct,
        kemlock_notify::push::DEFAULT_WINDOW,
    );
    let notify = Notify::new(fanout, Some(push));

    // A commit goes to `notify`, which nudges every replica's sockets (this one's included, by
    // calling back into `local`) and wakes the phones from here only.
    let hub = local.with_outbound(move |owner, nudge| notify.nudge(owner, nudge));

    let push_follower = PushFollower::new(client, store.clone(), crypto.clone());
    Ok(Notifications {
        hub,
        notices,
        mailer,
        admin_mail,
        push_relay,
        push_follower,
    })
}

/// The relay to talk to from the start (empty for none), before anything is sent, and whether to
/// register with it anew. A server that is registered talks to the relay that issued its
/// installation, whatever is set now: the key never goes to another. Otherwise the address that is
/// set counts: the environment, the config file, then what the console saved. There is no default.
///
/// An installation made by an earlier release may have no relay recorded. Such a release started
/// with the environment's address or its default, and took the file's or the console's only while
/// it was not registered. So when one of those names a relay there is no telling which issued the
/// key: it is dropped, and the server registers again with the relay that is set. A registration
/// with the old default, or one of no known relay with none set, is forgotten here and nothing is
/// sent anywhere.
async fn relay_at_start(
    config: &Config,
    env: &dyn Fn(&str) -> Option<String>,
    store: &SqlStore,
) -> Result<(String, bool), RunError> {
    let failed = |e: StoreError| RunError::Store(e.to_string());
    let file = live::read_file_settings(config.config_file.as_deref()).map_err(RunError::Config)?;
    let relay_setting = format!("{KEY_PREFIX}kemlock_push_relay_url");
    let saved = store
        .settings_with_prefix(&relay_setting)
        .await
        .map_err(failed)?
        .into_iter()
        .find(|(key, _)| *key == relay_setting)
        .map(|(_, value)| value);
    let tidy = |url: String| {
        let url = url.trim().trim_end_matches('/').to_owned();
        (!url.is_empty() && !is_retired_relay_url(&url)).then_some(url)
    };
    let from_environment = env("KEMLOCK_PUSH_RELAY_URL").and_then(tidy);
    // An address of the file or the console that is no relay's is passed over, as it was: only
    // the variable stops a start.
    let from_settings = file
        .get("kemlock_push_relay_url")
        .cloned()
        .into_iter()
        .chain(saved)
        .filter_map(tidy)
        .find(|url| {
            let usable = is_relay_url(url);
            if !usable {
                tracing::warn!(relay = %url, "this push relay address is unusable and is ignored");
            }
            usable
        });
    let set = from_environment.clone().or(from_settings);
    if store.installation().await.map_err(failed)?.is_none() {
        return Ok((set.unwrap_or_default(), false));
    }
    match store.installation_relay().await.map_err(failed)? {
        Some(issued_by) if !is_retired_relay_url(&issued_by) => {
            if set.as_ref() != Some(&issued_by) {
                tracing::warn!(
                    relay = %issued_by,
                    "the server is registered with this push relay, so it stays; turn the relay off before changing its address"
                );
            }
            return Ok((issued_by, false));
        }
        None => {
            if let Some(set) = &set {
                if from_environment.is_some() {
                    store.set_installation_relay(set).await.map_err(failed)?;
                    return Ok((set.clone(), false));
                }
                tracing::warn!(
                    relay = %set,
                    "which relay issued this server's push key was not recorded: registering again with the one that is set"
                );
                store.clear_installation().await.map_err(failed)?;
                return Ok((set.clone(), true));
            }
        }
        Some(_) => {}
    }
    tracing::warn!(
        "the server was registered with a push relay that is no longer a default: that registration is forgotten and nothing is sent there"
    );
    store.clear_installation().await.map_err(failed)?;
    Ok((set.unwrap_or_default(), false))
}

/// What the push relay last followed, so a snapshot that changed something else leaves it be.
#[derive(Default)]
struct Followed {
    registered: bool,
    /// Whether the warning for a relay turned on with no address was given.
    unaddressed: bool,
}

/// Makes the push relay follow the saved settings while the server runs: the relay's client is
/// pointed at the relay address now set, and the server registers with that relay the first time
/// `KEMLOCK_PUSH_RELAY` is on with an address.
#[derive(Clone)]
pub struct PushFollower {
    client: RelayClient,
    store: SqlStore,
    crypto: ServerCrypto,
    followed: Arc<Mutex<Followed>>,
}

impl std::fmt::Debug for PushFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushFollower").finish_non_exhaustive()
    }
}

impl PushFollower {
    pub fn new(client: RelayClient, store: SqlStore, crypto: ServerCrypto) -> PushFollower {
        PushFollower {
            client,
            store,
            crypto,
            followed: Arc::new(Mutex::new(Followed::default())),
        }
    }

    /// Applies `snapshot`. Call it from a Tokio runtime: registering is a background task.
    pub fn follow(&self, snapshot: &Snapshot) {
        let mut followed = self.followed.lock().unwrap_or_else(PoisonError::into_inner);
        // Empty for no relay; the retired default counts as none.
        let url = snapshot.kemlock_relay_url.trim().trim_end_matches('/');
        let url = if is_retired_relay_url(url) {
            String::new()
        } else {
            url.to_owned()
        };
        let unaddressed = snapshot.kemlock_relay && url.is_empty();
        if unaddressed && !followed.unaddressed {
            tracing::warn!(
                "KEMLOCK_PUSH_RELAY is on but no relay address is set, so it does nothing: set KEMLOCK_PUSH_RELAY_URL"
            );
        }
        followed.unaddressed = unaddressed;
        let wanted = snapshot.kemlock_relay && !url.is_empty();
        let register = wanted && !followed.registered;
        followed.registered = wanted;
        let move_to = (url != self.client.base()).then_some(url);
        drop(followed);
        if move_to.is_none() && !register {
            return;
        }
        let (store, crypto, client) =
            (self.store.clone(), self.crypto.clone(), self.client.clone());
        tokio::spawn(async move {
            if let Some(url) = move_to {
                // The installation key goes to whatever relay the client talks to, and turning
                // the relay off erases the installation there: another address is taken only by
                // a server that isn't registered, so the key never reaches a relay that didn't
                // issue it. Turn the relay off first.
                match store.installation().await {
                    Ok(None) => {
                        if let Err(error) = client.set_base(&url) {
                            tracing::warn!(%error, "the push relay address is unusable; the old one stays");
                            return;
                        }
                    }
                    Ok(Some(_)) => {
                        tracing::warn!(
                            "the server is registered with the push relay, so its address stays; turn the relay off before changing it"
                        );
                        return;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "couldn't read the push installation; the relay address stays");
                        return;
                    }
                }
            }
            if register {
                register_with_relay(store, crypto, client);
            }
        });
    }
}

/// Registers with the relay in the background when the server hasn't, so start isn't held up by
/// a network call. A failure is logged; the next start tries again.
pub(crate) fn register_with_relay(store: SqlStore, crypto: ServerCrypto, client: RelayClient) {
    tokio::spawn(async move {
        match store.installation().await {
            Ok(Some(_)) => return,
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, "couldn't read the push installation");
                return;
            }
        }
        match enable_relay(&store, &crypto, &client).await {
            Ok(id) => tracing::info!(installation = %id, "registered with the push relay"),
            Err(error) => tracing::warn!(%error, "couldn't register with the push relay"),
        }
    });
}
