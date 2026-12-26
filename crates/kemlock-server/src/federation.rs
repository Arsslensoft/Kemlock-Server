//! Wires federation: this server's identity on disk, the replication engine over the store, the
//! per-peer replication job, the pairing and admin routes, and what the Klavidor API reads of it.
//!
//! The `/fed/v1` routes (the signed descriptor, the peer session and the two public pairing
//! routes) and `/admin/v1/federation` are served from the state built here. The identity key and
//! KEM keys are sealed under `server.key` in the data folder. [`wire`] is generic over the
//! [`Connector`] that opens sessions to peers, so the gate test runs three servers in one process
//! over channels; [`production`] is the WebSocket client.

use crate::app::RunError;
use crate::config::Config;
use crate::jobs::holder_name;
use crate::shared_keys::{self, Settled};
use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{Request, StatusCode, header};
use kemlock_api_fed::identity::{FILE_NAME, SUITES_FILE_NAME};
use kemlock_api_fed::{
    AdminActor, AdminGate, AdminState, FedEvent, FedState, FileRotator, GateRefusal, HomeGate,
    IdentityParams, admin_router, default_suites, load_or_create, pair_router, refresh_due,
};
use kemlock_api_kem::extract::Authed;
use kemlock_api_kem::{Api, JwsTokenSigner, Problem};
use kemlock_app::admin::StepUp;
use kemlock_app::federation_view::{
    BoxFut, CancelOutcome, EarlierRecord, FederationView, PeerHealthView, PeerStatus, Resolution,
    ResumeOutcome, ServerEntry, ServerRole, SharedView, SiblingSet, VaultServers, WaitingChanges,
};
use kemlock_app::notices::SignInHint;
use kemlock_app::ports::{Event, EventLog, ServerInfo, StoreError, Zeroizing};
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::sends::SendId;
use kemlock_domain::{DeviceId, ItemId, Owner, ServerId, UserId};
use kemlock_federation::blobs::{BlobFetcher, BlobFiles, StoreFiles};
use kemlock_federation::home::Policy;
use kemlock_federation::job::PeerBlobFetcher;
use kemlock_federation::message::OfferState;
use kemlock_federation::net::Http;
use kemlock_federation::outbox::Withholding;
use kemlock_federation::ports::{PeerRepo, PeerState, ReplicaStore, VaultRepo};
use kemlock_federation::sendsync::SendSync;
use kemlock_federation::{
    Connector, FedAdminRepo, Federation, HealthConfig, HttpLink, MemberStore, PairingLink,
    Pairings, PeerRunner, Replica, ServerProfile, WsConnector, unix_now,
};
use kemlock_store_sql::SqlStore;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

/// The operator name in the descriptor of a server with no `KEMLOCK_OPERATOR_NAME`. It keeps the
/// product's old name: the name is signed in the descriptor and two servers compare it to tell
/// whether they have the same operator, so a new value would split a pairing with a server that has
/// the old one. The console reads it as "not named".
pub const DEFAULT_OPERATOR: &str = kemlock_federation::descriptor::UNNAMED_OPERATOR;
/// The most bytes of an operator name a descriptor carries (docs/federation.md).
const MAX_OPERATOR_BYTES: usize = 128;

/// The operator name this server's descriptor carries: `KEMLOCK_OPERATOR_NAME`, cut to what a
/// descriptor holds, or [`DEFAULT_OPERATOR`].
fn operator_name(env: &dyn Fn(&str) -> Option<String>) -> String {
    let set = env("KEMLOCK_OPERATOR_NAME").unwrap_or_default();
    let mut end = set.trim().len().min(MAX_OPERATOR_BYTES);
    while !set.trim().is_char_boundary(end) {
        end -= 1;
    }
    match set.trim()[..end].trim_end() {
        "" => DEFAULT_OPERATOR.to_owned(),
        name => name.to_owned(),
    }
}
/// How often the running server checks whether its descriptor is due for a refresh.
const REFRESH_CHECK: Duration = Duration::from_secs(60 * 60);
/// How often the identity files and their database copies are compared: short, so a key the
/// console just rotated is stored before the server can be stopped.
const SHARE_CHECK: Duration = Duration::from_secs(2);
/// How recently an admin must have signed in (not merely refreshed) to count as fresh: a recent
/// sign-in stands in for a step-up check where one is not asked for outright.
const FRESH_SECS: i64 = 300;

/// What the server runs for federation in the background, behind one handle the application and
/// the gate test hold.
pub trait Replication: Send + Sync {
    /// Visits every peer that is due. Returns how many it visited.
    fn tick(&self) -> BoxFut<'_, usize>;
    /// A peer showed it has more: visit it soon.
    fn mark_dirty(&self, peer: ServerId);
    /// Starts the replication loop, the pump of events from the `/fed/v1` routes and the
    /// descriptor refresh. The tasks end when the handles are aborted.
    fn spawn(&self) -> Vec<tokio::task::JoinHandle<()>>;
}

struct Running<C> {
    runner: Arc<PeerRunner<SqlStore, C>>,
    replica: Arc<Replica<SqlStore>>,
    events: Mutex<Option<UnboundedReceiver<FedEvent>>>,
    folder: PathBuf,
    key: Zeroizing<[u8; 32]>,
    params: IdentityParams,
}

impl<C: Connector + 'static> Replication for Running<C> {
    fn tick(&self) -> BoxFut<'_, usize> {
        Box::pin(async move { self.runner.tick(unix_now()).await.len() })
    }

    fn mark_dirty(&self, peer: ServerId) {
        self.runner.mark_dirty(peer);
    }

    fn spawn(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut handles = vec![
            tokio::spawn(self.runner.clone().run()),
            tokio::spawn(self.runner.clone().run_probes()),
        ];
        let events = self
            .events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut events) = events {
            let runner = self.runner.clone();
            handles.push(tokio::spawn(async move {
                while let Some(event) = events.recv().await {
                    if let FedEvent::Nudge { peer, .. } = event {
                        runner.mark_dirty(peer);
                    }
                }
            }));
        }
        handles.push(tokio::spawn(share(
            self.replica.clone(),
            self.folder.clone(),
            self.key.clone(),
            self.params.clone(),
        )));
        let replica = self.replica.clone();
        let folder = self.folder.clone();
        let key = *self.key;
        let params = self.params.clone();
        handles.push(tokio::spawn(async move {
            let mut every = tokio::time::interval(REFRESH_CHECK);
            loop {
                every.tick().await;
                refresh(&replica, &folder, &key, &params);
            }
        }));
        handles
    }
}

/// Before [`wire`]: the federation identity as every replica has it, made by the first one that
/// starts, so peers see one identity key.
pub(crate) async fn share_identity(
    config: &Config,
    server_key: &[u8; 32],
    store: &SqlStore,
) -> Result<(), RunError> {
    let params = IdentityParams {
        address: config.domain.clone(),
        operator: operator_name(&|name| std::env::var(name).ok()),
        suites: default_suites(),
    };
    shared_keys::shared(store, &config.data_folder, FILE_NAME, || {
        load_or_create(
            &config.data_folder,
            &ServerSeal::new(server_key),
            ServerInfo::server_id(store),
            &params,
            unix_now(),
        )
        .map(drop)
        .map_err(|e| RunError::Config(format!("the federation identity: {e}")))
    })
    .await
}

/// Keeps the identity files and their copies in the database the same while the server runs: a key
/// rotated here is stored, and what another replica stored is taken up.
async fn share(
    replica: Arc<Replica<SqlStore>>,
    folder: PathBuf,
    key: Zeroizing<[u8; 32]>,
    params: IdentityParams,
) {
    let mut every = tokio::time::interval(SHARE_CHECK);
    let (mut identity, mut suites) = (None, None);
    loop {
        every.tick().await;
        // Not while an admin's change of the keys is under way: the next tick finds it.
        let Ok(turn) = replica.try_identity_turn() else {
            continue;
        };
        let mut taken = false;
        for (name, last) in [(FILE_NAME, &mut identity), (SUITES_FILE_NAME, &mut suites)] {
            match shared_keys::settle(replica.store(), &folder, name, last).await {
                Ok(settled) => taken |= settled == Settled::Taken,
                Err(error) => tracing::warn!(%error, "couldn't share the federation identity"),
            }
        }
        drop(turn);
        if !taken {
            continue;
        }
        let current = replica.identity();
        match load_or_create(
            &folder,
            &ServerSeal::new(&key),
            current.server,
            &params,
            unix_now(),
        ) {
            Ok(identity) => {
                if let Err(error) = replica.replace_identity(Arc::new(identity)) {
                    tracing::error!(
                        %error,
                        "another replica changed the federation identity key: restart this server"
                    );
                }
            }
            Err(error) => tracing::warn!(%error, "couldn't load the shared federation identity"),
        }
    }
}

/// Signs the descriptor afresh (and rotates the KEM key at 30 days) when it is due.
fn refresh(
    replica: &Replica<SqlStore>,
    folder: &std::path::Path,
    key: &[u8; 32],
    params: &IdentityParams,
) {
    let now = unix_now();
    // An admin's change of the keys is under way: the next check finds what it kept.
    let Ok(_turn) = replica.try_identity_turn() else {
        return;
    };
    let current = replica.identity();
    if !refresh_due(&current, now) {
        return;
    }
    match load_or_create(folder, &ServerSeal::new(key), current.server, params, now) {
        Ok(identity) => match replica.replace_identity(Arc::new(identity)) {
            Ok(()) => tracing::info!("the federation descriptor was signed afresh"),
            Err(e) => tracing::warn!(error = %e, "the refreshed federation identity was refused"),
        },
        Err(e) => tracing::warn!(error = %e, "couldn't refresh the federation descriptor"),
    }
}

/// Everything [`wire`] makes.
pub struct Federated {
    /// The routes: `/fed/v1` (descriptor, session, pairing) and `/admin/v1/federation`.
    pub router: Router,
    /// What the Klavidor API reads: layer it on the router as a request extension.
    pub view: SharedView,
    pub replica: Arc<Replica<SqlStore>>,
    pub replication: Arc<dyn Replication>,
    /// The fence at the Klavidor API: layer it on the merged router (see `kemlock_api_fed::home_gate`).
    pub home_gate: HomeGate<SqlStore>,
    fetcher: Arc<dyn BlobFetcher>,
}

impl std::fmt::Debug for Federated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Federated").finish_non_exhaustive()
    }
}

impl Federated {
    /// Brings a file the bytes of which this server lacks from a peer, for the file routes.
    pub fn fetcher(&self) -> Arc<dyn BlobFetcher> {
        self.fetcher.clone()
    }
}

/// The WebSocket client and the HTTP pairing link: how a running server reaches its peers.
pub fn production(
    replica: &Arc<Replica<SqlStore>>,
) -> Result<(WsConnector<SqlStore>, Arc<dyn PairingLink>), RunError> {
    let connector = WsConnector::new(replica.clone())
        .map_err(|e| RunError::Config(format!("the federation client: {e}")))?;
    let http = Http::new().map_err(|e| RunError::Config(format!("the federation client: {e}")))?;
    Ok((connector, Arc::new(HttpLink(http))))
}

/// What the engine asks the rest of this server, and tells it.
pub struct Server<L, A> {
    /// The largest file this server takes, as it stands now.
    pub largest_file: L,
    /// Told of a vault when changes to it arrived from a peer.
    pub on_arrival: A,
}

impl<L, A> std::fmt::Debug for Server<L, A> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server").finish_non_exhaustive()
    }
}

/// Loads or makes the federation identity and builds everything federation needs. `make` builds
/// the connector and the pairing link from the replica; `gate` decides who may use the admin
/// routes; `files` is this server's file storage, which the engine serves and fills; `server` is
/// the rest of this server.
pub fn wire<C, F>(
    config: &Config,
    server_key: &[u8; 32],
    store: &SqlStore,
    files: Arc<dyn BlobFiles>,
    server: Server<
        impl Fn() -> u64 + Send + Sync + 'static,
        impl Fn(Owner) + Send + Sync + 'static,
    >,
    gate: Arc<dyn AdminGate>,
    make: F,
) -> Result<Federated, RunError>
where
    C: Connector + 'static,
    F: FnOnce(&Arc<Replica<SqlStore>>) -> Result<(C, Arc<dyn PairingLink>), RunError>,
{
    let params = IdentityParams {
        address: config.domain.clone(),
        operator: operator_name(&|name| std::env::var(name).ok()),
        suites: default_suites(),
    };
    let identity = load_or_create(
        &config.data_folder,
        &ServerSeal::new(server_key),
        ServerInfo::server_id(store),
        &params,
        unix_now(),
    )
    .map_err(|e| RunError::Config(format!("the federation identity: {e}")))?;
    let replica = Arc::new(
        Replica::new(store.clone(), Arc::new(identity))
            .with_blob_files(files)
            .with_largest_file(server.largest_file)
            .with_on_arrival(server.on_arrival),
    );
    let (connector, link) = make(&replica)?;
    let runner = Arc::new(
        PeerRunner::new(replica.clone(), connector, holder_name())
            .with_health(HealthConfig::every(config.federation_probe_seconds)),
    );
    let pairings = Arc::new(Pairings::new(replica.clone(), link));
    let facade = Federation::new(replica.clone(), runner.clone(), pairings.clone())
        .with_rotator(Arc::new(FileRotator::new(
            config.data_folder.clone(),
            *server_key,
        )))
        .with_profile(ServerProfile {
            name: None,
            database: database_kind(&config.database_url),
            country: None,
        });
    let (events_tx, events_rx) = tokio::sync::mpsc::unbounded_channel();
    let state = FedState::new(replica.clone()).with_events(events_tx);

    let router = kemlock_api_fed::router(state)
        .merge(pair_router(pairings))
        .merge(admin_router(AdminState {
            federation: facade,
            gate,
        }));
    let view: SharedView = Arc::new(View {
        replica: replica.clone(),
        runner: runner.clone(),
    });
    let for_gate = runner.clone();
    let for_writes = runner.clone();
    let home_gate = HomeGate::new(
        replica.clone(),
        Arc::new(move |peer| for_gate.mark_dirty(peer)),
    )
    .on_write(Arc::new(move || for_writes.note_write()));
    Ok(Federated {
        router,
        view,
        home_gate,
        replica: replica.clone(),
        replication: Arc::new(Running {
            runner: runner.clone(),
            replica,
            events: Mutex::new(Some(events_rx)),
            folder: config.data_folder.clone(),
            key: Zeroizing::new(*server_key),
            params,
        }),
        fetcher: Arc::new(PeerBlobFetcher::new(runner)),
    })
}

/// The kind of database `url` names (`postgres`, `sqlite`, `mysql`): what the console shows beside
/// this server. Nothing of the address, user or password.
fn database_kind(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once(':')?;
    let kind = scheme.split('+').next().unwrap_or(scheme);
    Some(
        if kind == "postgresql" {
            "postgres"
        } else {
            kind
        }
        .to_owned(),
    )
}

/// This server's file storage as the engine reads and writes it.
pub fn files_of<B>(blobs: B) -> Arc<dyn BlobFiles>
where
    B: kemlock_app::files::BlobStore + 'static,
    B::Upload: 'static,
{
    Arc::new(StoreFiles(blobs))
}

// ---- what the Klavidor API reads ----

/// What the view reads of the replication job, without naming the connector it was built with.
/// The peers that answered the offer of `vault` without accepting it, at their last visit.
fn without_a_copy(
    peers: HashMap<ServerId, kemlock_federation::job::PeerStatus>,
    vault: Owner,
) -> Vec<ServerId> {
    peers
        .into_iter()
        .filter(|(_, status)| {
            status.vaults.iter().any(|seen| {
                seen.vault == vault
                    && matches!(seen.offer, Some(OfferState::Pending | OfferState::Declined))
            })
        })
        .map(|(peer, _)| peer)
        .collect()
}

trait RunnerOps: Send + Sync {
    fn health(&self, peer: ServerId) -> PeerHealthView;
    fn reconcile_soon(&self, peer: ServerId, vault: Owner);
    fn not_accepted(&self, vault: Owner) -> Vec<ServerId>;
}

impl<C: Connector + 'static> RunnerOps for PeerRunner<SqlStore, C> {
    fn reconcile_soon(&self, peer: ServerId, vault: Owner) {
        PeerRunner::reconcile_soon(self, peer, vault);
    }

    fn not_accepted(&self, vault: Owner) -> Vec<ServerId> {
        without_a_copy(self.status(), vault)
    }

    fn health(&self, peer: ServerId) -> PeerHealthView {
        let now = unix_now();
        let Some(found) = self.health_of(peer) else {
            return PeerHealthView::unknown();
        };
        let status = found.status(now, self.health_config());
        PeerHealthView {
            status: status.into(),
            last_seen: found.last_seen,
            latency_ms: found.latency_ms,
            last_error: found.last_error.clone(),
            offline_since: found
                .down_since
                .filter(|_| status == kemlock_federation::HealthStatus::Offline),
        }
    }
}

struct View {
    replica: Arc<Replica<SqlStore>>,
    runner: Arc<dyn RunnerOps>,
}

impl FederationView for View {
    fn vault_servers(&self, vault: Owner) -> BoxFut<'_, Result<Option<VaultServers>, StoreError>> {
        Box::pin(async move {
            let store = self.replica.store();
            let me = self.replica.server_id();
            let Some(settings) = VaultRepo::get_vault(store, vault).await? else {
                return Ok(None);
            };
            if settings.policy != Policy::Federated || !settings.holds(me) {
                return Ok(None);
            }
            let identity = self.replica.identity();
            let mut servers = Vec::new();
            for server in settings.order() {
                let (address, identity_key) = if server == me {
                    (
                        identity
                            .descriptor
                            .descriptor
                            .addresses
                            .first()
                            .cloned()
                            .unwrap_or_default(),
                        identity.public.as_bytes().to_vec(),
                    )
                } else {
                    match PeerRepo::get_peer(store, server).await? {
                        // Devices aren't sent to a server this one no longer trusts. The home is
                        // listed all the same: a list without it is one no app takes.
                        Some(peer)
                            if peer.state == PeerState::Paired || server == settings.home =>
                        {
                            (
                                peer.addresses.first().cloned().unwrap_or_default(),
                                peer.identity_key,
                            )
                        }
                        _ => continue,
                    }
                };
                servers.push(ServerEntry {
                    server,
                    address,
                    identity_key,
                    role: if server == settings.home {
                        ServerRole::Home
                    } else {
                        ServerRole::Replica
                    },
                });
            }
            Ok(Some(VaultServers {
                vault,
                epoch: settings.epoch,
                servers,
                promotion: settings.promotion,
            }))
        })
    }

    fn sign_in_hint(&self, user: UserId) -> BoxFut<'_, Result<SignInHint, StoreError>> {
        Box::pin(async move {
            let store = self.replica.store();
            let peers = PeerRepo::list_peers(store).await?;
            if !peers.iter().any(|peer| peer.state == PeerState::Paired) {
                return Ok(SignInHint::Usual);
            }
            // The home of the account's own vault, where this server holds it; else the server a
            // copy came from.
            let home = match VaultRepo::get_vault(store, Owner::User(user)).await? {
                Some(vault) if vault.policy == Policy::Federated => Some(vault.home),
                _ => MemberStore::account_home(store, user).await?,
            };
            Ok(match home {
                Some(home) if home != self.replica.server_id() => SignInHint::HomeElsewhere(
                    peers
                        .iter()
                        .find(|peer| peer.id == home)
                        .and_then(|peer| peer.addresses.first().cloned()),
                ),
                _ => SignInHint::ThisServer,
            })
        })
    }

    fn not_accepted(&self, vault: Owner) -> BoxFut<'_, Result<Vec<ServerId>, StoreError>> {
        Box::pin(async move { Ok(self.runner.not_accepted(vault)) })
    }

    fn earlier_promotions(
        &self,
        vault: Owner,
    ) -> BoxFut<'_, Result<Vec<EarlierRecord>, StoreError>> {
        Box::pin(async move {
            let mut earlier = Vec::new();
            for record in VaultRepo::earlier_promotions(self.replica.store(), vault).await? {
                let (new_home, identity_key) = self
                    .replica
                    .promotion_signer(vault, &record)
                    .await
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                earlier.push(EarlierRecord {
                    record,
                    new_home,
                    identity_key,
                });
            }
            Ok(earlier)
        })
    }

    fn promotion_key<'a>(
        &'a self,
        vault: Owner,
        record: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(async move {
            let (_, key) = self
                .replica
                .promotion_signer(vault, record)
                .await
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            Ok(key)
        })
    }

    fn siblings_of<'a>(
        &'a self,
        owners: &'a [Owner],
    ) -> BoxFut<'a, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async move {
            let versions = FedAdminRepo::siblings_of_owners(self.replica.store(), owners).await?;
            Ok(SiblingSet::group(versions))
        })
    }

    fn siblings(&self, owner: Owner) -> BoxFut<'_, Result<Vec<SiblingSet>, StoreError>> {
        Box::pin(async move {
            let store = self.replica.store();
            let mut sets = Vec::new();
            for item in FedAdminRepo::items_with_siblings(store, owner).await? {
                let siblings = ReplicaStore::siblings(store, owner, item).await?;
                if !siblings.is_empty() {
                    sets.push(SiblingSet { item, siblings });
                }
            }
            Ok(sets)
        })
    }

    fn resolve_siblings(
        &self,
        owner: Owner,
        item: ItemId,
        resolution: Resolution,
    ) -> BoxFut<'_, Result<u64, StoreError>> {
        Box::pin(async move {
            ReplicaStore::resolve_siblings(self.replica.store(), owner, item, &resolution).await
        })
    }

    fn is_replica_account(&self, user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { MemberStore::is_replica_account(self.replica.store(), user).await })
    }

    fn became_home(&self, user: UserId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { MemberStore::became_home(self.replica.store(), user).await })
    }

    fn may_sign_in_by_key<'a>(
        &'a self,
        user: UserId,
        device: DeviceId,
        jkt: &'a str,
    ) -> BoxFut<'a, Result<bool, StoreError>> {
        Box::pin(async move {
            MemberStore::may_sign_in_by_key(self.replica.store(), user, device, jkt).await
        })
    }

    fn peer_health(&self, server: ServerId) -> BoxFut<'_, Result<PeerHealthView, StoreError>> {
        Box::pin(async move { Ok(self.runner.health(server)) })
    }

    fn withheld_from(&self, vault: Owner) -> BoxFut<'_, Result<Vec<ServerId>, StoreError>> {
        Box::pin(async move {
            let me = self.replica.server_id();
            let store = self.replica.store();
            let Some(settings) = VaultRepo::get_vault(store, vault).await? else {
                return Ok(Vec::new());
            };
            let mut out = Vec::new();
            for server in settings.order() {
                if server != me && Withholding::withheld(store, server, vault).await?.is_some() {
                    out.push(server);
                }
            }
            Ok(out)
        })
    }

    fn resume_waiting(
        &self,
        vault: Owner,
        peer: ServerId,
        by: UserId,
    ) -> BoxFut<'_, Result<ResumeOutcome, StoreError>> {
        Box::pin(async move {
            let me = self.replica.server_id();
            let store = self.replica.store();
            let federated = VaultRepo::get_vault(store, vault)
                .await?
                .is_some_and(|v| v.policy == Policy::Federated && v.holds(me) && v.holds(peer));
            if !federated || peer == me {
                return Ok(ResumeOutcome::Unknown);
            }
            let lifted = self
                .replica
                .resume_waiting(peer, vault)
                .await
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if !lifted {
                return Ok(ResumeOutcome::NothingHeld);
            }
            self.runner.reconcile_soon(peer, vault);
            store
                .record(Event {
                    actor: Some(by),
                    device: None,
                    action: "federation.waiting_resumed",
                    target: Some(format!("vault:{vault} peer:{peer}")),
                    at: time::OffsetDateTime::now_utc(),
                })
                .await?;
            Ok(ResumeOutcome::Resumed)
        })
    }

    fn send_home(&self, owner: UserId) -> BoxFut<'_, Result<Option<String>, StoreError>> {
        Box::pin(async move {
            let store = self.replica.store();
            let me = self.replica.server_id();
            let Some(settings) = VaultRepo::get_vault(store, Owner::User(owner)).await? else {
                return Ok(None);
            };
            if settings.policy != Policy::Federated || !settings.holds(me) || settings.home == me {
                return Ok(None);
            }
            // A home with no address is still the home: its id names it.
            let address = PeerRepo::get_peer(store, settings.home)
                .await?
                .and_then(|home| home.addresses.first().cloned());
            Ok(Some(address.unwrap_or_else(|| settings.home.to_string())))
        })
    }

    fn is_send_copy(&self, send: SendId) -> BoxFut<'_, Result<bool, StoreError>> {
        Box::pin(async move { SendSync::is_replicated_send(self.replica.store(), send).await })
    }

    fn waiting_changes(&self, vault: Owner) -> BoxFut<'_, Result<Vec<WaitingChanges>, StoreError>> {
        Box::pin(async move {
            let me = self.replica.server_id();
            let Some(settings) = VaultRepo::get_vault(self.replica.store(), vault).await? else {
                return Ok(Vec::new());
            };
            if settings.policy != Policy::Federated || !settings.holds(me) {
                return Ok(Vec::new());
            }
            let mut out = Vec::new();
            for server in settings.order() {
                if server == me {
                    continue;
                }
                let waiting = self
                    .replica
                    .waiting_for(server, vault)
                    .await
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                if waiting.changes > 0 {
                    out.push(WaitingChanges {
                        peer: server,
                        changes: waiting.changes,
                        at_least: waiting.at_least,
                        oldest_at: waiting.oldest_at,
                    });
                }
            }
            Ok(out)
        })
    }

    fn cancel_waiting(
        &self,
        vault: Owner,
        peer: ServerId,
        by: UserId,
    ) -> BoxFut<'_, Result<CancelOutcome, StoreError>> {
        Box::pin(async move {
            let me = self.replica.server_id();
            let store = self.replica.store();
            let federated = VaultRepo::get_vault(store, vault)
                .await?
                .is_some_and(|v| v.policy == Policy::Federated && v.holds(me) && v.holds(peer));
            if !federated || peer == me {
                return Ok(CancelOutcome::Unknown);
            }
            // Only changes queued for a server that is down may be dropped: for one that answers
            // they are on their way.
            if self.runner.health(peer).status != PeerStatus::Offline {
                return Ok(CancelOutcome::NotOffline);
            }
            let cancelled = self
                .replica
                .cancel_waiting(peer, vault, unix_now())
                .await
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let Some(cancelled) = cancelled else {
                return Ok(CancelOutcome::NothingWaiting);
            };
            // For the account's record, and the operator's: which vault, which server, how many.
            store
                .record(Event {
                    actor: Some(by),
                    device: None,
                    action: "federation.waiting_cancelled",
                    target: Some(format!(
                        "vault:{vault} peer:{peer} dropped:{}{}",
                        cancelled.dropped,
                        if cancelled.at_least { "+" } else { "" }
                    )),
                    at: time::OffsetDateTime::now_utc(),
                })
                .await?;
            Ok(CancelOutcome::Cancelled {
                dropped: cancelled.dropped,
            })
        })
    }
}

// ---- who may use the admin routes ----

/// The admin gate: a Klavidor API access token (with its DPoP proof) of an effective admin. An
/// admin is "fresh" when the sign-in the session began with was in the last five minutes: a refresh
/// renews the token, not that time.
#[derive(Debug)]
pub struct ApiGate<S, P> {
    api: Api<S, P, JwsTokenSigner>,
}

impl<S, P> ApiGate<S, P> {
    pub fn new(api: Api<S, P, JwsTokenSigner>) -> ApiGate<S, P> {
        ApiGate { api }
    }
}

/// A copy of the request's head the extractor can take by `&mut`: method, URI, headers and the
/// peer address.
fn copy_head(parts: &Parts) -> Result<Parts, GateRefusal> {
    let mut request = Request::builder()
        .method(parts.method.clone())
        .uri(parts.uri.clone())
        .version(parts.version)
        .body(())
        .map_err(|_| GateRefusal {
            status: StatusCode::BAD_REQUEST,
            detail: "the request can't be read",
        })?;
    *request.headers_mut() = parts.headers.clone();
    if let Some(info) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
        request.extensions_mut().insert(*info);
    }
    Ok(request.into_parts().0)
}

/// The gate's answer to a request the Klavidor API's extractor turned away. A refused access token
/// stays marked as one, so the client renews it and asks again.
fn refusal_of(problem: &Problem) -> GateRefusal {
    let refused_token = problem.headers.iter().any(|(name, value)| {
        *name == header::WWW_AUTHENTICATE
            && value
                .to_str()
                .is_ok_and(|value| value.contains(r#"error="invalid_token""#))
    });
    if refused_token {
        GateRefusal::INVALID_TOKEN
    } else {
        GateRefusal {
            status: problem.status,
            detail: "sign in as an admin",
        }
    }
}

impl<S, P> AdminGate for ApiGate<S, P>
where
    S: kemlock_api_kem::Store,
    P: kemlock_api_kem::Crypto,
{
    fn authorize<'a>(&'a self, parts: &'a Parts) -> BoxFut<'a, Result<AdminActor, GateRefusal>> {
        Box::pin(async move {
            let mut head = copy_head(parts)?;
            let authed = Authed::from_request_parts(&mut head, &self.api)
                .await
                .map_err(|problem| refusal_of(&problem))?;
            if !authed.actor.admin {
                return Err(GateRefusal {
                    status: StatusCode::FORBIDDEN,
                    detail: "only an admin may do this",
                });
            }
            let now = self.api.crypto.now().unix_timestamp();
            // A step-up token in the header counts: the same token the rest of /admin/v1 takes for
            // a write, made for this account and this device in the last few minutes.
            let step_up = parts
                .headers
                .get("step-up-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|token| {
                    StepUp {
                        users: self.api.store.clone(),
                        two_factor: self.api.store.clone(),
                        auth: self.api.crypto.clone(),
                        seal: self.api.crypto.clone(),
                        totp: self.api.crypto.clone(),
                        env: self.api.crypto.clone(),
                    }
                    .check(&authed.actor, token)
                    .is_ok()
                });
            Ok(AdminActor {
                user: authed.actor.user,
                fresh: now - authed.auth_time <= FRESH_SECS,
                step_up,
            })
        })
    }

    fn audit<'a>(
        &'a self,
        actor: &'a AdminActor,
        action: &'static str,
        target: Option<String>,
    ) -> BoxFut<'a, ()> {
        Box::pin(async move {
            let event = Event {
                actor: Some(actor.user),
                device: None,
                action,
                target,
                at: self.api.crypto.now(),
            };
            // The audit log failing must not undo what the admin asked for, but it is said.
            if let Err(e) = self.api.store.record(event).await {
                tracing::warn!(error = %e, action, "a federation admin write could not be logged");
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_descriptor_carries_the_configured_operator_name() {
        let named = |value: &str| {
            let value = value.to_owned();
            operator_name(&move |name| (name == "KEMLOCK_OPERATOR_NAME").then(|| value.clone()))
        };
        assert_eq!(named(" Example GmbH "), "Example GmbH");
        assert_eq!(named("  "), DEFAULT_OPERATOR);
        assert_eq!(operator_name(&|_| None), DEFAULT_OPERATOR);
        // 128 bytes at most, never half a letter.
        assert_eq!(named(&"é".repeat(100)), "é".repeat(64));
    }

    #[test]
    fn a_peer_has_no_copy_while_its_offer_is_waiting_or_declined() {
        let vault = Owner::User(UserId::random());
        use kemlock_federation::job::VaultStatus;
        let answered = |of: Owner, offer: Option<OfferState>| kemlock_federation::job::PeerStatus {
            vaults: vec![VaultStatus {
                vault: of,
                at: 1,
                offer,
                pulled: Default::default(),
                home_applied: 0,
                home_quarantined: 0,
                behind: false,
                files_fetched: 0,
                files_deferred: 0,
                sends_copied: 0,
                events_pulled: 0,
                tags_pulled: 0,
                unverified: 0,
                in_step: None,
                note: None,
                active: true,
            }],
            ..Default::default()
        };
        let [waits, declined, accepted, silent, other] = [(); 5].map(|()| ServerId::random());
        let mut found = without_a_copy(
            HashMap::from([
                (waits, answered(vault, Some(OfferState::Pending))),
                (declined, answered(vault, Some(OfferState::Declined))),
                (accepted, answered(vault, Some(OfferState::Accepted))),
                (silent, answered(vault, None)),
                (
                    other,
                    answered(Owner::User(UserId::random()), Some(OfferState::Pending)),
                ),
            ]),
            vault,
        );
        found.sort();
        let mut expected = vec![waits, declined];
        expected.sort();
        assert_eq!(found, expected);
    }

    struct NoRunner;

    impl RunnerOps for NoRunner {
        fn health(&self, _peer: ServerId) -> PeerHealthView {
            PeerHealthView::unknown()
        }
        fn reconcile_soon(&self, _peer: ServerId, _vault: Owner) {}
        fn not_accepted(&self, _vault: Owner) -> Vec<ServerId> {
            Vec::new()
        }
    }

    #[tokio::test]
    async fn the_sign_in_hint_names_the_server_an_account_lives_on() {
        use kemlock_federation::Suite;
        use kemlock_federation::home::VaultFederation;
        use kemlock_federation::testing::identity;
        let now = unix_now();
        let store = SqlStore::connect("sqlite::memory:").await.expect("a store");
        let me = identity(1, now, &Suite::IMPLEMENTED);
        let them = identity(2, now, &Suite::IMPLEMENTED);
        let replica = Arc::new(Replica::new(store, Arc::new(me)));
        let view = View {
            replica: replica.clone(),
            runner: Arc::new(NoRunner),
        };
        let (mine, theirs) = (replica.server_id(), them.server);
        let (here, away) = (UserId::random(), UserId::random());
        for (user, home, other) in [(here, mine, theirs), (away, theirs, mine)] {
            VaultRepo::put_vault(
                replica.store(),
                &VaultFederation::federated(Owner::User(user), home, vec![other]),
            )
            .await
            .expect("settings");
        }

        // A server with no paired peer has nothing to say.
        assert_eq!(view.sign_in_hint(away).await, Ok(SignInHint::Usual));
        replica
            .pin_peer(&them.descriptor, now)
            .await
            .expect("paired");
        let address = PeerRepo::get_peer(replica.store(), theirs)
            .await
            .expect("read")
            .and_then(|peer| peer.addresses.first().cloned());

        assert_eq!(
            view.sign_in_hint(away).await,
            Ok(SignInHint::HomeElsewhere(address))
        );
        assert_eq!(view.sign_in_hint(here).await, Ok(SignInHint::ThisServer));
        assert_eq!(
            view.sign_in_hint(UserId::random()).await,
            Ok(SignInHint::ThisServer)
        );
    }

    #[test]
    fn a_refused_access_token_stays_marked_as_one() {
        let unauthorized = |challenge: &str| {
            Problem::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "Authentication is required",
            )
            .header(header::WWW_AUTHENTICATE, challenge)
        };
        assert_eq!(
            refusal_of(&unauthorized(r#"DPoP error="invalid_token""#)),
            GateRefusal::INVALID_TOKEN
        );
        assert_eq!(
            refusal_of(&unauthorized(r#"DPoP algs="ES256 EdDSA""#)),
            GateRefusal {
                status: StatusCode::UNAUTHORIZED,
                detail: "sign in as an admin",
            }
        );
    }
}
