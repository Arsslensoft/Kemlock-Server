//! The federation gate: three servers in one process, driven through their own code.
//!
//! The servers are built by `kemlock_server::build_with`, each with its own database and data
//! folder, and reach each other through a [`Fabric`] instead of sockets: a peer session is the
//! real handshake and sealed frames over channels (`kemlock_api_fed::serve_session` on the far
//! end, `kemlock_federation::SecureChannel` on the near end), and pairing messages are handed to
//! the other server's `Pairings`. The phone is a DPoP key and the servers' own routers.
//!
//! The script: pairing with a code and a fingerprint (a wrong code fails and burns the code);
//! federating a vault, its consent and replication to two replicas (items, the member's account
//! without an OPAQUE record, the device registration); the phone signs in on a replica with its
//! device key; the home goes down and items keep syncing through the replicas, two of them
//! editing one item apart (siblings, and the resolve path); a replica is promoted, the other
//! replica follows, and when the old home returns it is fenced: it takes the promotion, its
//! stale home-only write is quarantined, and it can no longer make home records.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use kemlock_api_fed::{Duplex, FedState, serve_session};
use kemlock_api_kem::testing::{DpopSigner, ProofClaims};
use kemlock_app::admin::{AdminUserRepo, Allowed};
use kemlock_app::b64url;
use kemlock_app::dedup::TagStore;
use kemlock_app::federation_view::BoxFut;
use kemlock_app::policies::PolicyRepo;
use kemlock_app::ports::{DeviceRepo, Event, EventLog, ItemStore, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_app::register::WRAPPED_ROOT_KEY_LEN;
use kemlock_app::sends::SendRepo;
use kemlock_app::spaces::{SpaceChanges, SpaceFacts, SpaceRepo};
use kemlock_app::sso::MembershipFacts;
use kemlock_crypto::sig1;
use kemlock_domain::policies::SpacePolicies;
use kemlock_domain::sends::{SendId, SendKind, SendRecord};
use kemlock_domain::spaces::{
    Collection, CollectionGrant, CollectionId, CollectionPermission, CustomPermissions, Grantee,
    KeyCopy, Member, MemberState, Space, SpaceRole,
};
use kemlock_domain::{
    DedupTag, Device, DeviceId, DeviceKind, Email, ItemId, KdfParams, Owner, Revision, Role,
    ServerId, SpaceId, TagSet, User, UserId, VersionVector,
};
use kemlock_federation::descriptor::VALIDITY_SECS;
use kemlock_federation::extra::{AccountStanding, Acknowledgement, MemberApply, MemberStore};
use kemlock_federation::home::Policy;
use kemlock_federation::hub::Confirmation;
use kemlock_federation::job::RunOutcome;
use kemlock_federation::keyrecs::{IdentityRotator, Rotation, rotation_record};
use kemlock_federation::members::{HEIR_KIND, Inherited, MemberAccount};
use kemlock_federation::message::OfferState;
use kemlock_federation::ports::{
    HomeStatus, LogSwitches, Peer, PeerRepo, PeerState, ReplicaStore, VaultRepo,
};
use kemlock_federation::relay::OriginKeys;
use kemlock_federation::testing::{draft, draft_with};
use kemlock_federation::{
    Connector, DescriptorParams, FedError, Federation, KemPair, LocalIdentity, PairingLink,
    Pairings, PeerRunner, Replica, SecureChannel, Transport, unix_now,
};
use kemlock_server::{Built, Config, RunError};
use kemlock_store_sql::SqlStore;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tower::ServiceExt;
use uuid::Uuid;

// ---- the network between the servers ----

/// What one server offers the others: its session endpoint and its pairing endpoint.
#[derive(Clone)]
struct Target {
    state: FedState<SqlStore>,
    pairings: Arc<Pairings<SqlStore>>,
}

/// Who can reach whom. A server that is down can't be reached; one that is up can.
#[derive(Default)]
struct Fabric {
    nodes: Mutex<HashMap<ServerId, Target>>,
    addresses: Mutex<HashMap<String, ServerId>>,
    down: Mutex<HashSet<ServerId>>,
}

impl Fabric {
    fn register(&self, id: ServerId, address: &str, target: Target) {
        self.nodes.lock().expect("lock").insert(id, target);
        self.addresses
            .lock()
            .expect("lock")
            .insert(address.to_owned(), id);
    }

    fn set_down(&self, id: ServerId, down: bool) {
        let mut set = self.down.lock().expect("lock");
        if down {
            set.insert(id);
        } else {
            set.remove(&id);
        }
    }

    fn reach(&self, id: ServerId) -> Option<Target> {
        if self.down.lock().expect("lock").contains(&id) {
            return None;
        }
        self.nodes.lock().expect("lock").get(&id).cloned()
    }

    fn reach_address(&self, address: &str) -> Option<Target> {
        let id = *self.addresses.lock().expect("lock").get(address)?;
        self.reach(id)
    }
}

/// The client end of a session over two channels.
struct ChanTransport {
    tx: UnboundedSender<Vec<u8>>,
    rx: UnboundedReceiver<Vec<u8>>,
}

impl Transport for ChanTransport {
    async fn exchange(&mut self, message: Vec<u8>) -> Result<Vec<u8>, FedError> {
        self.tx
            .send(message)
            .map_err(|_| FedError::Frame("the session was closed"))?;
        self.rx
            .recv()
            .await
            .ok_or(FedError::Frame("the session was closed"))
    }
}

/// The server end of a session over the same two channels.
struct ChanDuplex {
    rx: UnboundedReceiver<Vec<u8>>,
    tx: UnboundedSender<Vec<u8>>,
}

impl Duplex for ChanDuplex {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    async fn send(&mut self, message: Vec<u8>) -> bool {
        self.tx.send(message).is_ok()
    }
}

/// Opens sessions to the other servers of the fabric.
#[derive(Clone)]
struct Net {
    fabric: Arc<Fabric>,
    replica: Arc<Replica<SqlStore>>,
}

impl Connector for Net {
    type Chan = SecureChannel<ChanTransport>;

    async fn connect(&self, peer: &Peer) -> Result<Self::Chan, FedError> {
        let target = self
            .fabric
            .reach(peer.id)
            .ok_or_else(|| FedError::Remote("the peer can't be reached".to_owned()))?;
        let (to_server, from_client) = unbounded_channel();
        let (to_client, from_server) = unbounded_channel();
        let state = target.state.clone();
        tokio::spawn(async move {
            let mut io = ChanDuplex {
                rx: from_client,
                tx: to_client,
            };
            let _ = serve_session(&state, &mut io, unix_now).await;
        });
        let descriptor = target.state.replica().identity().descriptor.clone();
        self.replica
            .connect(
                peer.id,
                &descriptor,
                ChanTransport {
                    tx: to_server,
                    rx: from_server,
                },
                unix_now(),
            )
            .await
    }

    async fn close(&self, channel: Self::Chan) -> Result<(), FedError> {
        channel.close().await
    }

    async fn send_key_record(&self, peer: &Peer, record: Vec<u8>) -> Result<(), FedError> {
        let target = self
            .fabric
            .reach(peer.id)
            .ok_or_else(|| FedError::Remote("the peer can't be reached".to_owned()))?;
        target
            .state
            .replica()
            .accept_key_record(&record, unix_now())
            .await
            .map(|_| ())
    }
}

/// Hands pairing messages to the other server's `Pairings`.
struct FabricLink {
    fabric: Arc<Fabric>,
}

impl PairingLink for FabricLink {
    fn start(&self, address: &str, message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>, FedError>> {
        let target = self.fabric.reach_address(address);
        Box::pin(async move {
            target
                .ok_or_else(|| FedError::Remote("the server can't be reached".to_owned()))?
                .pairings
                .respond(&message, unix_now())
        })
    }

    fn finish(
        &self,
        address: &str,
        initiator: ServerId,
        message: Vec<u8>,
    ) -> BoxFut<'_, Result<(), FedError>> {
        let target = self.fabric.reach_address(address);
        Box::pin(async move {
            target
                .ok_or_else(|| FedError::Remote("the server can't be reached".to_owned()))?
                .pairings
                .finish(initiator, &message, unix_now())
        })
    }
}

// ---- a server ----

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let path = std::env::temp_dir().join(format!(
            "kemlock-server-fed-{}-{name}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("a temp dir");
        TempDir(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(data: &Path, domain: &str) -> Config {
    let data = data.display().to_string();
    let domain = domain.to_owned();
    Config::from_sources(
        &|name| match name {
            "KEMLOCK_DATA_FOLDER" => Some(data.clone()),
            "KEMLOCK_DOMAIN" => Some(domain.clone()),
            _ => None,
        },
        None,
    )
    .expect("a valid configuration")
}

struct Node {
    id: ServerId,
    domain: String,
    built: Built,
    runner: Arc<PeerRunner<SqlStore, Net>>,
    facade: Federation<SqlStore, Net>,
    pairings: Arc<Pairings<SqlStore>>,
    _dir: TempDir,
}

impl Node {
    async fn new(name: &str, fabric: &Arc<Fabric>) -> Node {
        let dir = TempDir::new(name);
        let domain = format!("https://{name}.test");
        let for_build = fabric.clone();
        let built = kemlock_server::app::build_with(&config(&dir.0, &domain), move |replica| {
            let net = Net {
                fabric: for_build.clone(),
                replica: replica.clone(),
            };
            let link: Arc<dyn PairingLink> = Arc::new(FabricLink { fabric: for_build });
            Ok::<_, RunError>((net, link))
        })
        .await
        .expect("a server");
        let replica = built.replica.clone();
        let id = replica.server_id();
        // The test drives the engine itself, so it holds its own job, pairing hub and facade over
        // the server's replica and store.
        let runner = Arc::new(PeerRunner::new(
            replica.clone(),
            Net {
                fabric: fabric.clone(),
                replica: replica.clone(),
            },
            format!("gate-{name}"),
        ));
        let pairings = Arc::new(Pairings::new(
            replica.clone(),
            Arc::new(FabricLink {
                fabric: fabric.clone(),
            }),
        ));
        let facade = Federation::new(replica.clone(), runner.clone(), pairings.clone())
            .with_rotator(Arc::new(TestRotator));
        fabric.register(
            id,
            &domain,
            Target {
                state: FedState::new(replica),
                pairings: pairings.clone(),
            },
        );
        Node {
            id,
            domain,
            built,
            runner,
            facade,
            pairings,
            _dir: dir,
        }
    }

    fn store(&self) -> &SqlStore {
        &self.built.store
    }

    /// One run of this server's job for `peer`.
    async fn visit(&self, peer: &Node) -> RunOutcome {
        self.runner
            .run_peer(peer.id, unix_now())
            .await
            .expect("a run")
    }

    /// The items this server holds of `owner` as a device would sync them.
    async fn items(&self, owner: Owner) -> Vec<kemlock_domain::Item> {
        ItemStore::changes_since(self.store(), &[owner], &VersionVector::new(), 500)
            .await
            .expect("changes")
            .items
    }
}

// ---- the phone ----

struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "a JSON body, got {e}: {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }
}

/// A phone talking to one server: the shared DPoP key, that server's nonce and router.
struct Phone {
    router: Router,
    domain: String,
    key: Arc<DpopSigner>,
    nonce: Mutex<Option<String>>,
    jti: AtomicU64,
}

impl Phone {
    fn new(node: &Node, key: &Arc<DpopSigner>) -> Phone {
        Phone {
            router: node.built.router.clone(),
            domain: node.domain.clone(),
            key: key.clone(),
            nonce: Mutex::new(None),
            jti: AtomicU64::new(1),
        }
    }

    async fn once(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<&Value>,
    ) -> Reply {
        let path = uri.split('?').next().unwrap_or(uri);
        let nonce = self.nonce.lock().expect("lock").clone();
        let jti = format!("jti-{}", self.jti.fetch_add(1, Ordering::Relaxed));
        let htu = format!("{}{path}", self.domain);
        let proof = self.key.proof(&ProofClaims {
            method,
            htu: &htu,
            iat: i64::try_from(unix_now()).unwrap_or(0),
            jti: &jti,
            access_token: token,
            nonce: nonce.as_deref(),
        });
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("dpop", proof);
        if let Some(token) = token {
            builder = builder.header("authorization", format!("DPoP {token}"));
        }
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = match body {
            Some(json) => builder
                .header("content-type", "application/json")
                .body(Body::from(json.to_string())),
            None => builder.body(Body::empty()),
        }
        .expect("a valid request");
        let response = self
            .router
            .clone()
            .oneshot(request)
            .await
            .expect("the router never fails");
        let (parts, body) = response.into_parts();
        if let Some(fresh) = parts
            .headers
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
        {
            *self.nonce.lock().expect("lock") = Some(fresh.to_owned());
        }
        Reply {
            status: parts.status,
            body: axum::body::to_bytes(body, usize::MAX)
                .await
                .expect("a readable body")
                .to_vec(),
        }
    }

    /// One request with a proof, retried once when the server asks for a nonce.
    async fn send(
        &self,
        method: &str,
        uri: &str,
        token: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<Value>,
    ) -> Reply {
        let first = self.once(method, uri, token, extra, body.as_ref()).await;
        if first.status == StatusCode::UNAUTHORIZED
            && first.json()["type"] == "urn:kemlock:problem:use-dpop-nonce"
        {
            return self.once(method, uri, token, extra, body.as_ref()).await;
        }
        first
    }

    /// Signs in with the device key (no password) and returns the access token.
    async fn sign_in(&self, device: DeviceId) -> String {
        let challenge = self
            .send(
                "POST",
                "/kem/v1/auth/device-key/challenge",
                None,
                &[],
                Some(json!({"deviceId": device.0})),
            )
            .await;
        assert_eq!(challenge.status, StatusCode::OK, "{:?}", challenge.json());
        let challenge = challenge.json()["challenge"]
            .as_str()
            .expect("a challenge")
            .to_owned();
        let verified = self
            .send(
                "POST",
                "/kem/v1/auth/device-key/verify",
                None,
                &[],
                Some(json!({"challenge": challenge})),
            )
            .await;
        assert_eq!(verified.status, StatusCode::OK, "{:?}", verified.json());
        verified.json()["accessToken"]
            .as_str()
            .expect("an access token")
            .to_owned()
    }

    /// Writes one revision of an item as the phone's device would.
    async fn put(&self, token: &str, owner: Owner, id: ItemId, revision: u64, fill: u8) -> Reply {
        let body = json!({
            "id": id.0,
            "owner": format!("user:{}", owner_user(owner).0),
            "kind": "login",
            "format": "kem1",
            "revision": revision,
            "keyVersion": 1,
            "ciphertext": b64url::encode(&[fill; 40]),
            "itemKey": b64url::encode(&[9u8; 60]),
        });
        let (name, value) = if revision == 1 {
            ("if-none-match", "*".to_owned())
        } else {
            ("if-match", (revision - 1).to_string())
        };
        self.send(
            "PUT",
            &format!("/kem/v1/items/{}", id.0),
            Some(token),
            &[(name, value.as_str())],
            Some(body),
        )
        .await
    }

    async fn sync(&self, token: &str) -> Value {
        let reply = self
            .send("GET", "/kem/v1/sync", Some(token), &[], None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{:?}", reply.json());
        reply.json()
    }
}

fn owner_user(owner: Owner) -> UserId {
    match owner {
        Owner::User(user) => user,
        Owner::Space(_) => panic!("a personal vault"),
    }
}

fn item_ids(sync: &Value) -> HashSet<String> {
    sync["items"]
        .as_array()
        .expect("items")
        .iter()
        .map(|i| i["id"].as_str().expect("an id").to_owned())
        .collect()
}

// ---- the script ----

fn ack() -> Acknowledgement {
    Acknowledgement {
        metadata: true,
        deletion: true,
        cross_border: true,
        by: "the admin".to_owned(),
        at: unix_now(),
    }
}

/// Two admins pair their servers: `shower` shows a code, `typer` types it, both compare the six
/// words and confirm.
async fn pair(shower: &Node, typer: &Node) {
    let now = unix_now();
    let (code, _) = shower.pairings.new_code(now);
    let awaiting = typer
        .pairings
        .start(&shower.domain, &code, now)
        .await
        .expect("the code opens the exchange");
    let there = shower.pairings.awaiting(now);
    assert_eq!(there.len(), 1);
    assert_eq!(
        awaiting.words(),
        there[0].words(),
        "both admins read the same six words"
    );
    assert_eq!(awaiting.words().len(), 6);
    for (node, other) in [(shower, typer), (typer, shower)] {
        node.pairings
            .confirm(
                other.id,
                Confirmation {
                    fingerprint_matches: true,
                    acknowledgement: Some(ack()),
                },
                now,
            )
            .await
            .expect("the pairing is confirmed");
    }
}

#[tokio::test]
async fn three_servers_pair_replicate_fail_over_promote_and_fence() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("a", &fabric).await;
    let b = Node::new("b", &fabric).await;
    let c = Node::new("c", &fabric).await;

    // ---- pairing ----
    // A wrong code is a refusal that tells the typing side nothing, and burns the code.
    let now = unix_now();
    let (code, _) = a.pairings.new_code(now);
    let wrong = if code.starts_with('0') {
        code.replacen('0', "1", 1)
    } else {
        code.replacen(&code[..1], "0", 1)
    };
    assert!(b.pairings.start(&a.domain, &wrong, now).await.is_err());
    assert!(
        b.pairings.start(&a.domain, &code, now).await.is_err(),
        "the code was good for one attempt"
    );
    assert!(a.pairings.awaiting(now).is_empty());

    pair(&a, &b).await;
    pair(&a, &c).await;
    pair(&b, &c).await;
    let peers = a.facade.peers().await.expect("peers");
    assert_eq!(peers.len(), 2);
    assert!(peers.iter().all(|p| p.fingerprint.split('-').count() == 6));
    assert!(
        peers.iter().all(|p| p
            .acknowledgement
            .as_ref()
            .is_some_and(Acknowledgement::complete)),
        "the admin's acknowledgements are kept"
    );

    // ---- a vault at A, with a member, a device and three items ----
    let phone_key = Arc::new(DpopSigner::es256());
    let user = User {
        id: UserId::random(),
        email: Email::parse("ada@example.org").expect("an email"),
        name: Some("Ada".to_owned()),
        role: Role::User,
        kdf: KdfParams::new_account([1; 16]),
        opaque_record: Some(vec![7; 96]),
        wrapped_root_key: vec![1; 80],
        public_bundle: signed_bundle().0,
        bundle_signature: signed_bundle().1,
        sealed_private_keys: vec![4; 120],
        key_version: 1,
        security_stamp: Uuid::new_v4(),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    };
    let owner = Owner::User(user.id);
    UserRepo::insert(a.store(), &user).await.expect("a user");
    let device = Device {
        id: DeviceId::random(),
        user: user.id,
        name: "Phone".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(phone_key.thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    };
    DeviceRepo::upsert(a.store(), &device)
        .await
        .expect("a device");
    let ids: Vec<ItemId> = (0..3).map(|_| ItemId::random()).collect();
    for (n, id) in ids.iter().enumerate() {
        ItemStore::put(a.store(), draft(*id, owner, None, 1, 1_000 + n as u64))
            .await
            .expect("an item");
    }
    let shared = ids[0];

    // ---- federating it: the replicas must accept ----
    // A vault is Local by default, and only its home changes that.
    assert!(
        b.facade
            .set_policy(owner, Policy::Federated, vec![a.id])
            .await
            .is_err(),
        "B holds no such vault"
    );
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id, c.id])
        .await
        .expect("the home federates its vault");
    for replica in [&b, &c] {
        let RunOutcome::Done(statuses) = a.visit(replica).await else {
            panic!("a run");
        };
        assert_eq!(statuses[0].offer, Some(OfferState::Pending));
        let offers = replica.facade.offers().await.expect("offers");
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].state, OfferState::Pending);
        // Nothing is copied before the admin accepts.
        assert!(replica.items(owner).await.is_empty());
        replica
            .facade
            .accept_offer(owner)
            .await
            .expect("the admin accepts");
    }

    // ---- replication ----
    for replica in [&b, &c] {
        let RunOutcome::Done(statuses) = a.visit(replica).await else {
            panic!("a run");
        };
        assert_eq!(statuses[0].offer, Some(OfferState::Accepted));
        let RunOutcome::Done(statuses) = replica.visit(&a).await else {
            panic!("a run");
        };
        assert_eq!(statuses[0].pulled.applied, 3, "{:?}", statuses[0]);
        assert_eq!(replica.items(owner).await.len(), 3);
        // The member's account is there without the OPAQUE record, and so is the device.
        let copy = UserRepo::by_id(replica.store(), user.id)
            .await
            .expect("a read")
            .expect("the account was copied");
        assert_eq!(copy.email, user.email);
        assert_eq!(copy.opaque_record, None);
        assert_eq!(copy.role, Role::User);
        assert_eq!(copy.wrapped_root_key, user.wrapped_root_key);
        let devices = DeviceRepo::list(replica.store(), user.id)
            .await
            .expect("devices");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].dpop_jkt, device.dpop_jkt);
    }
    // The replicas also hold each other's changes, and agree.
    b.visit(&c).await;
    c.visit(&b).await;

    // ---- the phone, on a replica ----
    let phone_b = Phone::new(&b, &phone_key);
    let token_b = phone_b.sign_in(device.id).await;
    let synced = phone_b.sync(&token_b).await;
    assert_eq!(item_ids(&synced).len(), 3);
    assert_eq!(synced["siblings"].as_array().expect("siblings").len(), 0);
    // The vault's servers are the home first, then the replicas in order.
    let config = phone_b
        .send(
            "GET",
            &format!("/kem/v1/config?vault=user:{}", user.id.0),
            None,
            &[],
            None,
        )
        .await;
    assert_eq!(config.status, StatusCode::OK);
    let vaults = config.json()["vaults"].clone();
    let servers = vaults[0]["servers"].as_array().expect("servers");
    assert_eq!(servers.len(), 3);
    assert_eq!(servers[0]["role"], "home");
    assert_eq!(servers[0]["address"], a.domain.as_str());
    assert_eq!(servers[1]["address"], b.domain.as_str());
    assert_eq!(servers[2]["address"], c.domain.as_str());
    assert_eq!(vaults[0]["epoch"], 1);
    // A server that is no longer trusted is not one to send the phone to.
    PeerRepo::set_peer_state(b.store(), c.id, PeerState::Contested)
        .await
        .expect("contested");
    let without = phone_b
        .send(
            "GET",
            &format!("/kem/v1/config?vault=user:{}", user.id.0),
            None,
            &[],
            None,
        )
        .await;
    let listed = without.json()["vaults"][0]["servers"].clone();
    assert_eq!(listed.as_array().expect("servers").len(), 2);
    PeerRepo::set_peer_state(b.store(), c.id, PeerState::Paired)
        .await
        .expect("trusted");
    // A device that was never registered here signs in with nothing it could present.
    let stranger = Phone::new(&b, &Arc::new(DpopSigner::es256()));
    let refused = stranger
        .send(
            "POST",
            "/kem/v1/auth/device-key/challenge",
            None,
            &[],
            Some(json!({"deviceId": device.id.0})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);

    // ---- the home goes down: items keep syncing through the replicas ----
    fabric.set_down(a.id, true);
    assert!(b.runner.run_peer(a.id, unix_now()).await.is_err());
    let down = b.runner.status_of(a.id).expect("a status");
    assert!(down.down_since.is_some() && down.last_error.is_some());

    let fresh = ItemId::random();
    let created = phone_b.put(&token_b, owner, fresh, 1, 0xB1).await;
    assert_eq!(created.status, StatusCode::CREATED, "{:?}", created.json());
    b.visit(&c).await;
    c.visit(&b).await;
    let phone_c = Phone::new(&c, &phone_key);
    let token_c = phone_c.sign_in(device.id).await;
    let synced_c = phone_c.sync(&token_c).await;
    assert!(
        item_ids(&synced_c).contains(&fresh.0.to_string()),
        "an item written on one replica syncs from the other while the home is away"
    );

    // Two replicas edit one item apart: both versions are kept, the sync lists the one that
    // isn't the head, and a merged write plus a resolve call settles it.
    let edited = phone_b.put(&token_b, owner, shared, 2, 0xB2).await;
    assert_eq!(edited.status, StatusCode::OK, "{:?}", edited.json());
    ItemStore::put(
        c.store(),
        draft_with(shared, owner, Some(1), 2, 5_000, 0xC2),
    )
    .await
    .expect("an edit at C");
    b.visit(&c).await;
    c.visit(&b).await;
    let conflicted = phone_b.sync(&token_b).await;
    let sets = conflicted["siblings"].as_array().expect("siblings");
    assert_eq!(sets.len(), 1, "{conflicted}");
    assert_eq!(sets[0]["itemId"], shared.0.to_string());
    assert_eq!(sets[0]["versions"].as_array().expect("versions").len(), 1);
    let head_revision = conflicted["items"]
        .as_array()
        .expect("items")
        .iter()
        .find(|i| i["id"] == shared.0.to_string())
        .expect("the item")["revision"]
        .as_u64()
        .expect("a revision");
    let merged = phone_b
        .put(&token_b, owner, shared, head_revision + 1, 0xD3)
        .await;
    assert_eq!(merged.status, StatusCode::OK, "{:?}", merged.json());
    let resolved = phone_b
        .send(
            "POST",
            &format!("/kem/v1/items/{}/siblings/resolve", shared.0),
            Some(&token_b),
            &[],
            None,
        )
        .await;
    assert_eq!(resolved.status, StatusCode::OK, "{:?}", resolved.json());
    assert_eq!(resolved.json()["resolved"], 1);
    let settled = phone_b.sync(&token_b).await;
    assert_eq!(settled["siblings"].as_array().expect("siblings").len(), 0);
    b.visit(&c).await;
    c.visit(&b).await;
    assert!(
        ReplicaStore::siblings(c.store(), owner, shared)
            .await
            .expect("siblings")
            .is_empty(),
        "the merged version supersedes both, so the other replica drops them too"
    );

    // ---- promotion: B becomes the home ----
    // The admin did a fresh check (the HTTP route enforces it); the facade signs the record.
    let record = b
        .facade
        .promote(owner, unix_now())
        .await
        .expect("B is a replica of the vault");
    assert!(!record.is_empty());
    let after = VaultRepo::get_vault(b.store(), owner)
        .await
        .expect("a read")
        .expect("the vault");
    assert_eq!((after.home, after.epoch), (b.id, 2));
    assert_eq!(after.replicas, vec![c.id, a.id], "the old home goes last");
    // C holds the promotion for its own admin, as every replica does by default (an admin can
    // set `federation_promotion` to `auto`); it applies it when the admin accepts.
    b.visit(&c).await;
    let at_c = VaultRepo::get_vault(c.store(), owner)
        .await
        .expect("a read")
        .expect("the vault");
    assert_eq!((at_c.home, at_c.epoch), (a.id, 1), "C waits for its admin");
    assert!(!at_c.held_demotion.is_empty(), "C holds the promotion");
    let at_c = c
        .facade
        .accept_demotion(owner)
        .await
        .expect("C's admin accepts");
    assert_eq!((at_c.home, at_c.epoch), (b.id, 2));

    // The old home, cut off and unaware, makes a home-only write under epoch 1.
    let mut renamed = UserRepo::by_id(a.store(), user.id)
        .await
        .expect("a read")
        .expect("the user");
    renamed.name = Some("Ada Lovelace".to_owned());
    renamed.updated_at = OffsetDateTime::now_utc();
    UserRepo::update(a.store(), &renamed)
        .await
        .expect("an update");
    assert_eq!(
        a.built
            .replica
            .publish_members(owner)
            .await
            .expect("a record"),
        1,
        "A still believes it is the home"
    );

    // ---- the old home returns and is fenced ----
    fabric.set_down(a.id, false);
    // First visit: B tells A of the promotion. A is the home it takes the vault from, so A holds
    // the promotion for its own admin instead of applying it: a replica can't take a vault over.
    b.visit(&a).await;
    let at_a = VaultRepo::get_vault(a.store(), owner)
        .await
        .expect("a read")
        .expect("the vault");
    assert_eq!((at_a.home, at_a.epoch), (a.id, 1), "A waits for its admin");
    assert!(!at_a.held_demotion.is_empty(), "A holds the promotion");
    // Saving the policy keeps the request: a new order of the same replicas leaves it, and a
    // change that would lose it is refused.
    let saved = a
        .facade
        .set_policy(owner, Policy::Federated, vec![c.id, b.id])
        .await
        .expect("a new order");
    assert_eq!(saved.held_demotion, at_a.held_demotion);
    assert!(
        a.facade
            .set_policy(owner, Policy::Local, Vec::new())
            .await
            .is_err()
    );
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id, c.id])
        .await
        .expect("the order it had");
    // A's admin accepts it (the HTTP route asks for a fresh check).
    let at_a = a
        .facade
        .accept_demotion(owner)
        .await
        .expect("A's admin accepts");
    assert_eq!((at_a.home, at_a.epoch), (b.id, 2), "A took the promotion");
    assert!(at_a.held_demotion.is_empty());
    assert_eq!(at_a.replicas, vec![c.id, a.id]);
    // Second visit: B pulls what A wrote while it was cut off. The home-only write is of an older
    // epoch, so it is kept for the admins and applied nowhere.
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].home_quarantined, 1, "{:?}", statuses[0]);
    let quarantined = b.facade.quarantined(owner).await.expect("quarantine");
    assert_eq!(quarantined.len(), 1);
    assert_eq!(quarantined[0].status, HomeStatus::Quarantined);
    assert_eq!(quarantined[0].record.epoch, 1);
    assert_eq!(quarantined[0].record.signer, a.id);
    let at_b = UserRepo::by_id(b.store(), user.id)
        .await
        .expect("a read")
        .expect("the copy");
    assert_eq!(
        at_b.name,
        Some("Ada".to_owned()),
        "the stale rename was not applied"
    );
    // A can no longer make home records, and it catches up on the items written while it was away.
    assert_eq!(
        a.built
            .replica
            .publish_members(owner)
            .await
            .expect("no record"),
        0
    );
    a.visit(&b).await;
    let held = a.items(owner).await;
    assert!(
        held.iter().any(|i| i.id == fresh),
        "A has the item written while it was away"
    );
    assert_eq!(held.len(), 4);
    // The vault's servers now start with the new home, with the promotion record to check.
    let phone_a = Phone::new(&a, &phone_key);
    let config = phone_a
        .send(
            "GET",
            &format!("/kem/v1/config?vault=user:{}", user.id.0),
            None,
            &[],
            None,
        )
        .await;
    let vaults = config.json()["vaults"].clone();
    assert_eq!(vaults[0]["epoch"], 2);
    let servers = vaults[0]["servers"].as_array().expect("servers");
    assert_eq!(servers[0]["address"], b.domain.as_str());
    assert_eq!(servers[0]["role"], "home");
    assert!(vaults[0]["promotion"].is_string());
}

// ---- a space: roles, keys and policies are home-only ----

/// A public-key bundle and its signature by its own key: a federated copy of an account is kept
/// only when the bundle verifies.
fn signed_bundle() -> (Vec<u8>, Vec<u8>) {
    use kemlock_crypto::bundle::Bundle;
    use kemlock_crypto::{kx1, sig1};
    let key = sig1::SigningKey::from_bytes(&[5; 64]);
    let bundle = Bundle {
        account_id: [1; 16],
        key_version: 1,
        kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a key"),
        sig_public: key.public_key().expect("a public key").into(),
    };
    let signature = bundle.sign(&key).expect("a signature");
    (bundle.to_bytes(), signature)
}

fn new_user(email: &str) -> User {
    User {
        id: UserId::random(),
        email: Email::parse(email).expect("an email"),
        name: None,
        role: Role::User,
        kdf: KdfParams::new_account([1; 16]),
        opaque_record: Some(vec![7; 96]),
        wrapped_root_key: vec![1; 80],
        public_bundle: signed_bundle().0,
        bundle_signature: signed_bundle().1,
        sealed_private_keys: vec![4; 120],
        key_version: 1,
        security_stamp: Uuid::new_v4(),
        created_at: OffsetDateTime::now_utc(),
        updated_at: OffsetDateTime::now_utc(),
    }
}

fn vault_space(vault: Owner) -> SpaceId {
    match vault {
        Owner::Space(space) => space,
        Owner::User(_) => panic!("a space"),
    }
}

#[tokio::test]
async fn a_space_follows_its_home_in_roles_keys_and_policies_and_stale_writes_are_kept() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("space-a", &fabric).await;
    let b = Node::new("space-b", &fabric).await;
    pair(&a, &b).await;

    // A space at A: its owner (an account at A), a collection, the collection key sealed to the
    // owner, and a policy.
    let owner_account = new_user("grace@example.org");
    UserRepo::insert(a.store(), &owner_account)
        .await
        .expect("an account");
    let space = SpaceId::random();
    let vault = Owner::Space(space);
    let now = OffsetDateTime::now_utc();
    let collection = Collection {
        id: CollectionId::random(),
        space,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: now,
    };
    SpaceRepo::create(
        a.store(),
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: now,
                updated_at: now,
            }),
            members: vec![Member {
                space,
                user: owner_account.id,
                role: SpaceRole::Owner,
                custom: CustomPermissions::NONE,
                state: MemberState::Confirmed,
                invited_by: owner_account.id,
                invited_at: now,
                accepted_at: Some(now),
                sealed_space_key: Some(vec![5; 64]),
                sealed_by: None,
                key_version: Some(1),
                confirmation: None,
                revoked_at: None,
            }],
            collections: vec![collection.clone()],
            grants: vec![CollectionGrant {
                collection: collection.id,
                grantee: Grantee::Member(owner_account.id),
                permission: CollectionPermission::Manage,
            }],
            key_copies: vec![KeyCopy {
                collection: collection.id,
                user: owner_account.id,
                key_version: 1,
                sealed: vec![9; 80],
                sealed_by: None,
            }],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    PolicyRepo::put_space_policies(
        a.store(),
        space,
        &SpacePolicies {
            require_sso: true,
            ..SpacePolicies::default()
        },
        owner_account.id,
        now,
    )
    .await
    .expect("policies");

    // Federate it; B accepts; B takes what the home published.
    a.facade
        .set_policy(vault, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the space");
    a.visit(&b).await;
    b.facade.accept_offer(vault).await.expect("B accepts");
    a.visit(&b).await;
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert!(statuses[0].home_applied >= 6, "{:?}", statuses[0]);
    let held = SpaceRepo::load(b.store(), vault_space(vault))
        .await
        .expect("a read")
        .expect("the space was copied");
    assert_eq!(held.members.len(), 1);
    assert_eq!(held.members[0].role, SpaceRole::Owner);
    assert_eq!(held.collections.len(), 1);
    assert_eq!(held.grants.len(), 1);
    assert_eq!(
        SpaceRepo::key_copies(b.store(), space, owner_account.id)
            .await
            .expect("keys")
            .len(),
        1,
        "the collection key sealed to the owner arrived"
    );
    assert!(
        PolicyRepo::space_policies(b.store(), space)
            .await
            .expect("policies")
            .policies
            .require_sso
    );

    // A policy changes at the home and follows at the next visit.
    PolicyRepo::put_space_policies(
        a.store(),
        space,
        &SpacePolicies {
            require_sso: true,
            two_step: true,
            ..SpacePolicies::default()
        },
        owner_account.id,
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("policies");
    a.visit(&b).await;
    b.visit(&a).await;
    assert!(
        PolicyRepo::space_policies(b.store(), space)
            .await
            .expect("policies")
            .policies
            .two_step
    );

    // A replica refuses a home-only write and names the home.
    let phone = Phone::new(&b, &Arc::new(DpopSigner::es256()));
    let refused = phone
        .once(
            "POST",
            &format!("/kem/v1/spaces/{}/members", space.0),
            None,
            &[],
            Some(&json!({})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.json());
    assert_eq!(refused.json()["type"], "urn:kemlock:problem:home-only");
    assert_eq!(refused.json()["home"]["address"], a.domain.as_str());

    // B is promoted. A, unaware, changes a policy under epoch 1: B keeps it for the admins.
    b.facade
        .promote(vault, unix_now())
        .await
        .expect("B is a replica of the space");
    PolicyRepo::put_space_policies(
        a.store(),
        space,
        &SpacePolicies {
            require_sso: true,
            two_step: true,
            single_space: true,
            ..SpacePolicies::default()
        },
        owner_account.id,
        OffsetDateTime::now_utc(),
    )
    .await
    .expect("policies");
    assert_eq!(
        a.built
            .replica
            .publish_space_state(vault)
            .await
            .expect("a record"),
        1,
        "A still believes it is the home"
    );
    // B tells A of the promotion; A holds it until its admin accepts it.
    b.visit(&a).await;
    a.facade
        .accept_demotion(vault)
        .await
        .expect("A's admin accepts");
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].home_quarantined, 1, "{:?}", statuses[0]);
    let kept = b.facade.quarantined(vault).await.expect("quarantine");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].record.kind, "space-policies");
    assert_eq!(kept[0].record.epoch, 1);
    assert!(
        !PolicyRepo::space_policies(b.store(), space)
            .await
            .expect("policies")
            .policies
            .single_space,
        "the stale policy was not applied"
    );
    // The old home is fenced now: it makes no more records, and refuses the write itself.
    assert_eq!(
        a.built
            .replica
            .publish_space_state(vault)
            .await
            .expect("no record"),
        0
    );
    let phone_a = Phone::new(&a, &Arc::new(DpopSigner::es256()));
    let refused = phone_a
        .once(
            "POST",
            &format!("/kem/v1/spaces/{}/grants", space.0),
            None,
            &[],
            Some(&json!({})),
        )
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{:?}", refused.json());
    assert_eq!(refused.json()["home"]["address"], b.domain.as_str());
}

// ---- a space homed at another server binds nobody here ----

/// A space at `home` with `members` (the first an owner) and one collection, as the tests below
/// build it.
async fn make_space(home: &Node, members: &[&User], require_sso: bool) -> (SpaceId, CollectionId) {
    let space = SpaceId::random();
    let now = OffsetDateTime::now_utc();
    let collection = Collection {
        id: CollectionId::random(),
        space,
        parent: None,
        name: vec![2; 40],
        key_version: 1,
        stale_since: None,
        created_at: now,
    };
    let rows: Vec<Member> = members
        .iter()
        .enumerate()
        .map(|(n, user)| Member {
            space,
            user: user.id,
            role: if n == 0 {
                SpaceRole::Owner
            } else {
                SpaceRole::Member
            },
            custom: CustomPermissions::NONE,
            state: MemberState::Confirmed,
            invited_by: members[0].id,
            invited_at: now,
            accepted_at: Some(now),
            sealed_space_key: Some(vec![5; 64]),
            sealed_by: None,
            key_version: Some(1),
            confirmation: None,
            revoked_at: None,
        })
        .collect();
    SpaceRepo::create(
        home.store(),
        SpaceChanges {
            space: Some(Space {
                id: space,
                name: vec![1; 40],
                key_version: 1,
                keys_pending_since: None,
                created_at: now,
                updated_at: now,
            }),
            members: rows,
            collections: vec![collection.clone()],
            grants: members
                .iter()
                .map(|user| CollectionGrant {
                    collection: collection.id,
                    grantee: Grantee::Member(user.id),
                    permission: CollectionPermission::Manage,
                })
                .collect(),
            key_copies: members
                .iter()
                .map(|user| KeyCopy {
                    collection: collection.id,
                    user: user.id,
                    key_version: 1,
                    sealed: vec![9; 80],
                    sealed_by: None,
                })
                .collect(),
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a space");
    if require_sso {
        PolicyRepo::put_space_policies(
            home.store(),
            space,
            &SpacePolicies {
                require_sso: true,
                single_space: true,
                ..SpacePolicies::default()
            },
            members[0].id,
            now,
        )
        .await
        .expect("policies");
    }
    (space, collection.id)
}

/// Federates `space` from `home` to `replica` and brings it across.
async fn replicate_space(home: &Node, replica: &Node, space: SpaceId) {
    let vault = Owner::Space(space);
    home.facade
        .set_policy(vault, Policy::Federated, vec![replica.id])
        .await
        .expect("the home federates the space");
    home.visit(replica).await;
    replica
        .facade
        .accept_offer(vault)
        .await
        .expect("the replica accepts");
    home.visit(replica).await;
    replica.visit(home).await;
    replica.visit(home).await;
}

#[tokio::test]
async fn a_space_planted_with_require_sso_does_not_bind_an_account_that_lives_here() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("n3-a", &fabric).await;
    let b = Node::new("n3-b", &fabric).await;
    pair(&a, &b).await;

    // The victim's account is at B. A never had it, but names the same id (read from a space they
    // share) in a space of its own that requires SSO and allows one space.
    let victim = new_user("victim@example.org");
    UserRepo::insert(b.store(), &victim).await.expect("a user");
    let mut shadow = new_user("shadow@example.org");
    shadow.id = victim.id;
    UserRepo::insert(a.store(), &shadow).await.expect("a user");
    let owner = new_user("grace@example.org");
    UserRepo::insert(a.store(), &owner)
        .await
        .expect("an account");
    let (space, _) = make_space(&a, &[&owner, &shadow], true).await;
    replicate_space(&a, &b, space).await;

    // KS-2: A foreign home's attempt to enroll an un-federated local account is rejected at
    // ingestion: no membership row, grant, or key copy is persisted for `victim` at B.
    let held = SpaceRepo::memberships(b.store(), victim.id)
        .await
        .expect("memberships");
    assert!(
        held.is_empty(),
        "a foreign home cannot enroll an un-federated local account"
    );
    // And the membership facts of a sign-in: foreign spaces bind nothing here.
    assert!(
        MembershipFacts::spaces_of(b.store(), victim.id)
            .await
            .expect("facts")
            .is_empty(),
        "a foreign home's space is not a space of this server's account"
    );
    assert!(
        SpaceFacts {
            spaces: b.store().clone()
        }
        .spaces_of(victim.id)
        .await
        .expect("facts")
        .is_empty()
    );
    assert!(
        SpaceRepo::spaces_binding_here(b.store(), &[space])
            .await
            .expect("binding")
            .is_empty()
    );
    // At the home it is its own space, and it does bind its members.
    assert_eq!(
        SpaceRepo::spaces_binding_here(a.store(), &[space])
            .await
            .expect("binding"),
        vec![space]
    );
    let on_b = UserRepo::by_id(b.store(), victim.id)
        .await
        .expect("a read")
        .expect("the victim's account");
    assert_eq!(
        on_b.email, victim.email,
        "the victim's own account is as it was"
    );
}

#[tokio::test]
async fn an_account_of_one_server_is_a_member_of_a_space_at_another_and_its_space_syncs() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("xm-a", &fabric).await;
    let b = Node::new("xm-b", &fabric).await;
    pair(&a, &b).await;

    // X lives on B and its vault federates to A; X is confirmed in a space S homed at A, and B
    // holds S as a replica.
    let x = new_user("x@example.org");
    UserRepo::insert(b.store(), &x).await.expect("X at B");
    let owner = new_user("owner@example.org");
    UserRepo::insert(a.store(), &owner).await.expect("an owner");
    b.facade
        .set_policy(Owner::User(x.id), Policy::Federated, vec![a.id])
        .await
        .expect("X's vault federates to A");
    b.visit(&a).await;
    a.facade
        .accept_offer(Owner::User(x.id))
        .await
        .expect("A accepts X's vault");
    b.visit(&a).await;
    a.visit(&b).await;
    // A now holds a copy of X; X can be a member of a space there.
    let x_at_a = UserRepo::by_id(a.store(), x.id)
        .await
        .expect("a read")
        .expect("a copy of X at A");
    let (space, collection) = make_space(&a, &[&owner, &x_at_a], false).await;
    replicate_space(&a, &b, space).await;

    // The row applies at B, where X's account lives, with its grant and its key copy.
    let held = SpaceRepo::load(b.store(), space)
        .await
        .expect("a read")
        .expect("the space was copied");
    assert!(held.members.iter().any(|m| m.user == x.id));
    assert_eq!(
        SpaceRepo::key_copies(b.store(), space, x.id)
            .await
            .expect("keys")
            .len(),
        1
    );
    // An item written into the space at A reaches B, where X is a member.
    let item = ItemId::random();
    SpaceRepo::put_items(
        a.store(),
        owner.id,
        vec![(
            draft(item, Owner::Space(space), None, 1, 1_000),
            Some(collection),
        )],
    )
    .await
    .expect("a write into the space");
    a.visit(&b).await;
    b.visit(&a).await;
    assert!(
        b.items(Owner::Space(space))
            .await
            .iter()
            .any(|i| i.id == item),
        "the write applied at B"
    );
}

#[tokio::test]
async fn after_a_failover_the_old_homes_own_members_keep_their_space() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("fo-a", &fabric).await;
    let b = Node::new("fo-b", &fabric).await;
    pair(&a, &b).await;

    // S is homed at A, with two members who live there.
    let owner = new_user("owner@example.org");
    let member = new_user("member@example.org");
    UserRepo::insert(a.store(), &owner).await.expect("an owner");
    UserRepo::insert(a.store(), &member)
        .await
        .expect("a member");
    let (space, collection) = make_space(&a, &[&owner, &member], false).await;
    let vault = Owner::Space(space);
    replicate_space(&a, &b, space).await;

    // B is promoted, A takes it, and B (now the home) replaces the space key.
    b.facade.promote(vault, unix_now()).await.expect("promoted");
    b.visit(&a).await;
    a.facade
        .accept_demotion(vault)
        .await
        .expect("A's admin accepts");
    let mut state = SpaceRepo::load(b.store(), space)
        .await
        .expect("a read")
        .expect("the space at B");
    state.space.key_version = 2;
    state.space.updated_at = OffsetDateTime::now_utc();
    SpaceRepo::apply(
        b.store(),
        SpaceChanges {
            space: Some(state.space.clone()),
            key_copies: vec![KeyCopy {
                collection,
                user: owner.id,
                key_version: 2,
                sealed: vec![7; 80],
                sealed_by: None,
            }],
            ..SpaceChanges::new(space)
        },
    )
    .await
    .expect("a key replacement at the new home");
    b.visit(&a).await;
    a.visit(&b).await;
    b.visit(&a).await;

    // A's own users still belong to the space, and A holds the new key version.
    let at_a = SpaceRepo::load(a.store(), space)
        .await
        .expect("a read")
        .expect("the space at A");
    for user in [&owner, &member] {
        assert!(
            at_a.members
                .iter()
                .any(|m| m.user == user.id && m.state == MemberState::Confirmed),
            "{} kept their membership at A after the failover",
            user.email.as_str()
        );
    }
    assert_eq!(at_a.space.key_version, 2);
    assert!(
        !SpaceRepo::key_copies(a.store(), space, owner.id)
            .await
            .expect("keys")
            .is_empty()
    );
}

/// Whether the server of `phone` refuses the device-key sign-in of `device` outright.
async fn refuses_device(phone: &Phone, device: DeviceId) -> bool {
    phone
        .send(
            "POST",
            "/kem/v1/auth/device-key/challenge",
            None,
            &[],
            Some(json!({"deviceId": device.0})),
        )
        .await
        .status
        == StatusCode::UNAUTHORIZED
}

/// A space member whose own vault isn't federated is carried on by each new home of the space,
/// to a replica added after a promotion and through a second promotion, and a device signed out
/// at the new home is refused at every replica that holds a copy of the account.
#[tokio::test]
async fn a_promoted_space_home_carries_its_members_on_and_signs_out_their_devices() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("heir-a", &fabric).await;
    let b = Node::new("heir-b", &fabric).await;
    let c = Node::new("heir-c", &fabric).await;
    let d = Node::new("heir-d", &fabric).await;
    for (one, other) in [(&a, &b), (&a, &c), (&a, &d), (&b, &c), (&b, &d), (&c, &d)] {
        pair(one, other).await;
    }

    // The member lives at A, with a phone and a laptop; only the space is federated.
    let owner = new_user("owner@example.org");
    let member = new_user("member@example.org");
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let phone_key = Arc::new(DpopSigner::es256());
    let laptop_key = Arc::new(DpopSigner::es256());
    let [phone, laptop] = [&phone_key, &laptop_key].map(|key| Device {
        id: DeviceId::random(),
        user: member.id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(key.thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    });
    for device in [&phone, &laptop] {
        DeviceRepo::upsert(a.store(), device)
            .await
            .expect("a device");
    }
    let (space, _) = make_space(&a, &[&owner, &member], false).await;
    let vault = Owner::Space(space);
    a.facade
        .set_policy(vault, Policy::Federated, vec![b.id, d.id])
        .await
        .expect("the home federates the space");
    for replica in [&b, &d] {
        a.visit(replica).await;
        replica
            .facade
            .accept_offer(vault)
            .await
            .expect("the replica accepts");
        a.visit(replica).await;
        replica.visit(&a).await;
    }

    // A is lost. B takes the space over and then adds C as a replica.
    fabric.set_down(a.id, true);
    b.facade.promote(vault, unix_now()).await.expect("promoted");
    b.visit(&d).await;
    d.facade
        .accept_demotion(vault)
        .await
        .expect("D's admin accepts");
    b.facade
        .set_policy(vault, Policy::Federated, vec![c.id, d.id, a.id])
        .await
        .expect("a new replica");
    b.visit(&d).await;
    d.facade
        .accept_offer(vault)
        .await
        .expect("D accepts the new server");
    b.visit(&d).await;
    b.visit(&c).await;
    c.facade.accept_offer(vault).await.expect("C accepts");
    b.visit(&c).await;
    c.visit(&b).await;
    b.visit(&c).await;
    assert!(
        UserRepo::by_id(c.store(), member.id)
            .await
            .expect("a read")
            .is_some(),
        "the new replica holds the member's account"
    );
    // A replica that stored B's records before it knew them applies what they bring.
    let mut stale = UserRepo::by_id(c.store(), member.id)
        .await
        .expect("a read")
        .expect("the copy");
    stale.name = Some("Not applied yet".to_owned());
    UserRepo::update(c.store(), &stale).await.expect("updated");
    c.built
        .replica
        .replay_member_records()
        .await
        .expect("applied");
    let applied = UserRepo::by_id(c.store(), member.id)
        .await
        .expect("a read")
        .expect("the copy");
    assert_eq!(applied.name, member.name, "the stored account was applied");

    // B is lost too and C takes over: the member signs in there.
    fabric.set_down(b.id, true);
    // One phone for each server: a server takes a proof id only once.
    let [at_b, at_c, at_d] = [&b, &c, &d].map(|node| Phone::new(node, &phone_key));
    c.facade.promote(vault, unix_now()).await.expect("promoted");
    c.visit(&d).await;
    d.facade
        .accept_demotion(vault)
        .await
        .expect("D's admin accepts C");
    at_c.sign_in(phone.id).await;
    fabric.set_down(b.id, false);
    c.visit(&b).await;
    b.facade
        .accept_demotion(vault)
        .await
        .expect("B's admin accepts C");
    c.visit(&b).await;
    c.visit(&d).await;
    for server in [&at_b, &at_c, &at_d] {
        server.sign_in(phone.id).await;
    }

    // The phone is stolen, and the member signs it out at C.
    DeviceRepo::remove_signed_out(c.store(), phone.id)
        .await
        .expect("signed out");
    // The home makes the record at its visit; each replica pulls it at its own.
    c.visit(&b).await;
    b.visit(&c).await;
    d.visit(&c).await;
    for server in [&at_b, &at_c, &at_d] {
        assert!(
            refuses_device(server, phone.id).await,
            "{} still takes the signed-out phone",
            server.domain
        );
    }
    for node in [&b, &c, &d] {
        Phone::new(node, &laptop_key).sign_in(laptop.id).await;
    }

    // A server that was updated after it stored these records still holds what they take away:
    // it applies them once when it starts.
    DeviceRepo::upsert(d.store(), &phone)
        .await
        .expect("still listed");
    d.built
        .replica
        .replay_member_records()
        .await
        .expect("applied");
    assert!(
        refuses_device(&at_d, phone.id).await,
        "the stored sign-out was applied"
    );
}

/// A device a member added at the first new home stays when a replica that never heard of it
/// takes the space over: it was never signed out.
#[tokio::test]
async fn a_device_added_at_one_new_home_survives_the_next_promotion_elsewhere() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("add-a", &fabric).await;
    let b = Node::new("add-b", &fabric).await;
    let c = Node::new("add-c", &fabric).await;
    let d = Node::new("add-d", &fabric).await;
    for (one, other) in [(&a, &b), (&a, &c), (&a, &d), (&b, &c), (&b, &d), (&c, &d)] {
        pair(one, other).await;
    }
    let owner = new_user("owner@example.org");
    let member = new_user("member@example.org");
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let (old_key, new_key) = (Arc::new(DpopSigner::es256()), Arc::new(DpopSigner::es256()));
    let [old, new] = [&old_key, &new_key].map(|key| Device {
        id: DeviceId::random(),
        user: member.id,
        name: "A phone".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(key.thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    });
    DeviceRepo::upsert(a.store(), &old).await.expect("a device");
    let (space, _) = make_space(&a, &[&owner, &member], false).await;
    let vault = Owner::Space(space);
    a.facade
        .set_policy(vault, Policy::Federated, vec![b.id, d.id])
        .await
        .expect("the home federates the space");
    for replica in [&b, &d] {
        a.visit(replica).await;
        replica
            .facade
            .accept_offer(vault)
            .await
            .expect("the replica accepts");
        a.visit(replica).await;
        replica.visit(&a).await;
    }

    // A is lost, B takes over, the member adds a phone there, and B adds C.
    fabric.set_down(a.id, true);
    b.facade.promote(vault, unix_now()).await.expect("promoted");
    b.visit(&d).await;
    d.facade
        .accept_demotion(vault)
        .await
        .expect("D's admin accepts");
    DeviceRepo::upsert(b.store(), &new)
        .await
        .expect("a new phone");
    b.facade
        .set_policy(vault, Policy::Federated, vec![c.id, d.id, a.id])
        .await
        .expect("a new replica");
    b.visit(&d).await;
    d.facade
        .accept_offer(vault)
        .await
        .expect("D accepts the new server");
    b.visit(&d).await;
    b.visit(&c).await;
    c.facade.accept_offer(vault).await.expect("C accepts");
    b.visit(&c).await;
    c.visit(&b).await;
    b.visit(&c).await;
    // D holds B's records, the one that lists the new phone among them, and applies none of
    // the account: its copy follows A.
    d.visit(&b).await;

    // B is lost and D, whose copy still follows A, takes over.
    fabric.set_down(b.id, true);
    d.facade.promote(vault, unix_now()).await.expect("promoted");
    d.visit(&c).await;
    c.facade
        .accept_demotion(vault)
        .await
        .expect("C's admin accepts D");
    fabric.set_down(b.id, false);
    d.visit(&b).await;
    b.facade
        .accept_demotion(vault)
        .await
        .expect("B's admin accepts D");
    d.visit(&b).await;
    d.visit(&c).await;
    b.visit(&d).await;
    c.visit(&d).await;

    for node in [&b, &c] {
        Phone::new(node, &new_key).sign_in(new.id).await;
    }
    for node in [&b, &c, &d] {
        Phone::new(node, &old_key).sign_in(old.id).await;
    }
}

/// An admin of a replica who erased a member's copy gets it back by accepting that person's own
/// vault again, which its home offers anew. Once the owner has erased the account at home it
/// stays erased, whatever is accepted here.
#[tokio::test]
async fn an_erased_copy_returns_only_while_its_owner_has_the_account() {
    // What the console's Erase does.
    async fn admin_erases(node: &Node, user: UserId) {
        let copy = UserRepo::by_id(node.store(), user)
            .await
            .expect("a read")
            .expect("the copy");
        let rows = AccountEraser::erase_user(node.store(), &copy)
            .await
            .expect("erased");
        node.store()
            .erased_by_admin(user, rows.vault_held)
            .await
            .expect("noted");
    }

    let fabric = Arc::new(Fabric::default());
    let a = Node::new("back-a", &fabric).await;
    let b = Node::new("back-b", &fabric).await;
    pair(&a, &b).await;
    let user = new_user("member@example.org");
    UserRepo::insert(a.store(), &user)
        .await
        .expect("an account");
    let owner = Owner::User(user.id);
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the vault");
    a.visit(&b).await;
    b.facade.accept_offer(owner).await.expect("B accepts");
    a.visit(&b).await;
    b.visit(&a).await;
    let account = MemberStore::member_account(a.store(), user.id)
        .await
        .expect("a read")
        .expect("the account");

    admin_erases(&b, user.id).await;
    // The offer B had answered went with the copy: A's next one is put to the admin.
    a.visit(&b).await;
    let offers = b.facade.offers().await.expect("offers");
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].state, OfferState::Pending);
    b.facade.accept_offer(owner).await.expect("B accepts again");
    a.visit(&b).await;
    b.visit(&a).await;
    assert!(
        UserRepo::by_id(b.store(), user.id)
            .await
            .expect("a read")
            .is_some(),
        "the copy came back"
    );

    // Erased here again, and then by the owner at A while the new offer waits.
    admin_erases(&b, user.id).await;
    a.visit(&b).await;
    let own = UserRepo::by_id(a.store(), user.id)
        .await
        .expect("a read")
        .expect("the account");
    AccountEraser::erase_user(a.store(), &own)
        .await
        .expect("the owner erases it");
    a.visit(&b).await;
    b.facade
        .accept_offer(owner)
        .await
        .expect("the offer that waited is accepted all the same");
    assert_eq!(
        MemberStore::apply_member_account(b.store(), owner, a.id, &account).await,
        Ok(MemberApply::Unchanged)
    );
}

/// Two spaces of one server, and one moves home. The account then changes at the old server,
/// which the other space carries to a replica: nothing the space that moved still holds of the
/// account is put back over it.
#[tokio::test]
async fn an_old_account_record_is_not_put_back_over_a_newer_copy() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("old-a", &fabric).await;
    let b = Node::new("old-b", &fabric).await;
    let d = Node::new("old-d", &fabric).await;
    for (one, other) in [(&a, &b), (&a, &d), (&b, &d)] {
        pair(one, other).await;
    }
    let owner = new_user("owner@example.org");
    // With keys of its own: a replica keeps no past bundle that isn't the account's.
    let member = account_with_keys(
        "member@example.org",
        &sig1::SigningKey::from_bytes(&[5; 64]),
    );
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let [phone, laptop] = [(), ()].map(|()| Device {
        id: DeviceId::random(),
        user: member.id,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(DpopSigner::es256().thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    });
    for device in [&phone, &laptop] {
        DeviceRepo::upsert(a.store(), device)
            .await
            .expect("a device");
    }
    let (moved, _) = make_space(&a, &[&owner, &member], false).await;
    let (stays, _) = make_space(&a, &[&owner, &member], false).await;
    let (moved_vault, stays_vault) = (Owner::Space(moved), Owner::Space(stays));
    a.facade
        .set_policy(moved_vault, Policy::Federated, vec![b.id, d.id])
        .await
        .expect("a space federated");
    a.facade
        .set_policy(stays_vault, Policy::Federated, vec![d.id])
        .await
        .expect("a space federated");
    a.visit(&b).await;
    b.facade.accept_offer(moved_vault).await.expect("B accepts");
    a.visit(&d).await;
    for vault in [moved_vault, stays_vault] {
        d.facade.accept_offer(vault).await.expect("D accepts");
    }
    for replica in [&b, &d] {
        a.visit(replica).await;
        replica.visit(&a).await;
    }

    // A sign-out while A is home of both.
    DeviceRepo::remove_signed_out(a.store(), laptop.id)
        .await
        .expect("signed out");
    for replica in [&b, &d] {
        a.visit(replica).await;
        replica.visit(&a).await;
    }

    // The member loses the phone, signs it out at A and replaces the account keys there.
    let mut rotated = UserRepo::by_id(a.store(), member.id)
        .await
        .expect("a read")
        .expect("the account");
    let key = sig1::SigningKey::from_bytes(&[6; 64]);
    (rotated.public_bundle, rotated.bundle_signature) = bundle_of(member.id, 2, &key);
    rotated.key_version = 2;
    rotated.wrapped_root_key = vec![2; 80];
    rotated.sealed_private_keys = vec![8; 120];
    rotated.updated_at = OffsetDateTime::now_utc();
    UserRepo::update(a.store(), &rotated)
        .await
        .expect("the keys are replaced");
    DeviceRepo::remove_signed_out(a.store(), phone.id)
        .await
        .expect("signed out");
    // B has the new account (as the other space would bring it) before it takes the space over,
    // so it publishes no record of its own for the member.
    let account = MemberStore::member_account(a.store(), member.id)
        .await
        .expect("a read")
        .expect("the account");
    assert_eq!(
        MemberStore::apply_member_account(b.store(), stays_vault, a.id, &account).await,
        Ok(MemberApply::Applied)
    );
    b.facade
        .promote(moved_vault, unix_now())
        .await
        .expect("promoted");
    b.visit(&d).await;
    d.facade
        .accept_demotion(moved_vault)
        .await
        .expect("D's admin accepts");

    async fn assert_current(node: &Node, member: UserId, gone: &[DeviceId], stage: &str) {
        let copy = UserRepo::by_id(node.store(), member)
            .await
            .expect("a read")
            .expect("the copy");
        assert_eq!(
            copy.sealed_private_keys,
            vec![8; 120],
            "the new keys, {stage}"
        );
        let held = DeviceRepo::list(node.store(), member)
            .await
            .expect("devices");
        assert!(
            held.iter().all(|d| !gone.contains(&d.id)),
            "signed out, {stage}"
        );
    }
    let gone = [phone.id, laptop.id];
    a.visit(&d).await;
    d.visit(&a).await;
    assert_current(&d, member.id, &gone, "from the old home").await;

    // B, now the space's home, publishes its records, and D applies them.
    b.visit(&d).await;
    d.visit(&b).await;
    assert_current(&d, member.id, &gone, "from the new home").await;

    // And once more as a server does after an update.
    d.built
        .replica
        .replay_member_records()
        .await
        .expect("applied");
    assert_current(&d, member.id, &gone, "after an update").await;
}

/// A former home can't make the next home publish an account it holds from somewhere else.
#[tokio::test]
async fn a_former_home_cannot_have_another_spaces_member_published() {
    let fabric = Arc::new(Fabric::default());
    let x = Node::new("leak-x", &fabric).await;
    let b = Node::new("leak-b", &fabric).await;
    let c = Node::new("leak-c", &fabric).await;
    let d = Node::new("leak-d", &fabric).await;
    for (one, other) in [(&x, &c), (&b, &c), (&b, &d), (&c, &d)] {
        pair(one, other).await;
    }

    // C holds the member through a space of X, their own server.
    let member = new_user("member@example.org");
    UserRepo::insert(x.store(), &member)
        .await
        .expect("an account");
    let (theirs, _) = make_space(&x, &[&member], false).await;
    replicate_space(&x, &c, theirs).await;

    // B, which only knows the member's id, lists them in a space of its own that C replicates.
    let owner = new_user("owner@example.org");
    let mut fake = new_user("fake@example.org");
    fake.id = member.id;
    fake.sealed_private_keys = vec![8; 120];
    for user in [&owner, &fake] {
        UserRepo::insert(b.store(), user).await.expect("an account");
    }
    let (space, _) = make_space(&b, &[&owner, &fake], false).await;
    let vault = Owner::Space(space);
    replicate_space(&b, &c, space).await;
    let claim = Inherited {
        origin: x.id,
        account: MemberAccount {
            id: fake.id,
            email: fake.email.as_str().to_owned(),
            name: None,
            kdf: fake.kdf.clone(),
            wrapped_root_key: fake.wrapped_root_key.clone(),
            public_bundle: fake.public_bundle.clone(),
            bundle_signature: fake.bundle_signature.clone(),
            sealed_private_keys: fake.sealed_private_keys.clone(),
            key_version: fake.key_version,
            created_at: 0,
            updated_at: 0,
            devices: Vec::new(),
            past_bundles: Vec::new(),
        },
    };
    b.built
        .replica
        .publish_home_record(vault, HEIR_KIND, claim.to_payload())
        .await
        .expect("published");
    b.visit(&c).await;
    c.visit(&b).await;

    // C takes the space over and adds D: the member's account from X goes nowhere.
    fabric.set_down(b.id, true);
    c.facade.promote(vault, unix_now()).await.expect("promoted");
    c.facade
        .set_policy(vault, Policy::Federated, vec![d.id, b.id])
        .await
        .expect("a new replica");
    c.visit(&d).await;
    d.facade.accept_offer(vault).await.expect("D accepts");
    c.visit(&d).await;
    d.visit(&c).await;
    c.visit(&d).await;
    assert!(
        UserRepo::by_id(d.store(), owner.id)
            .await
            .expect("a read")
            .is_some(),
        "the account of B's own member is carried on"
    );
    assert!(
        UserRepo::by_id(d.store(), member.id)
            .await
            .expect("a read")
            .is_none(),
        "C published what it holds of another server's account"
    );
}

// ---- the event logs: only when the sender's Send and the receiver's Pull are both on ----

#[tokio::test]
async fn event_logs_flow_only_when_both_switches_are_on() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("log-a", &fabric).await;
    let b = Node::new("log-b", &fabric).await;
    pair(&a, &b).await;

    let member = new_user("lena@example.org");
    UserRepo::insert(a.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the vault");
    a.visit(&b).await;
    b.facade.accept_offer(owner).await.expect("B accepts");
    a.visit(&b).await;
    b.visit(&a).await;

    async fn log(node: &Node, actor: UserId, action: &'static str) {
        EventLog::record(
            node.store(),
            Event {
                actor: Some(actor),
                device: None,
                action,
                target: None,
                at: OffsetDateTime::now_utc(),
            },
        )
        .await
        .expect("an event");
        // Event ids are UUID v7, which sort by the millisecond they are made in.
        tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    }
    log(&a, member.id, "login").await;
    log(&a, member.id, "item.create").await;

    async fn set(node: &Node, peer: &Node, send: bool, pull: bool) {
        node.facade
            .set_log_switches(peer.id, LogSwitches { send, pull })
            .await
            .expect("switches");
    }
    async fn pulled(b: &Node, a: &Node) -> usize {
        let RunOutcome::Done(statuses) = b.visit(a).await else {
            panic!("a run");
        };
        statuses[0].events_pulled
    }

    // Both switches are off until an admin turns them on.
    assert_eq!(pulled(&b, &a).await, 0);
    // The sender's Send alone is not enough.
    set(&a, &b, true, false).await;
    assert_eq!(pulled(&b, &a).await, 0);
    // Nor is the receiver's Pull alone.
    set(&a, &b, false, false).await;
    set(&b, &a, false, true).await;
    assert_eq!(pulled(&b, &a).await, 0);
    assert!(
        b.facade
            .peer_events(owner, 50)
            .await
            .expect("events")
            .is_empty()
    );

    // Both on: the vault's events move, once.
    set(&a, &b, true, false).await;
    assert_eq!(pulled(&b, &a).await, 2);
    let held = b.facade.peer_events(owner, 50).await.expect("events");
    let actions: Vec<&str> = held.iter().map(|e| e.entry.action.as_str()).collect();
    assert_eq!(actions, ["item.create", "login"], "newest first");
    assert!(held.iter().all(|e| e.from == a.id));
    assert_eq!(pulled(&b, &a).await, 0);
    log(&a, member.id, "logout").await;
    assert_eq!(pulled(&b, &a).await, 1);

    // Turning Pull off stops it again.
    set(&b, &a, false, false).await;
    log(&a, member.id, "login").await;
    assert_eq!(pulled(&b, &a).await, 0);
    assert_eq!(
        b.facade.peer_events(owner, 50).await.expect("events").len(),
        3
    );
}

// ---- unpairing: the peer is asked to delete what it holds ----

#[tokio::test]
async fn unpairing_first_takes_back_what_only_the_other_server_holds() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("takeback-a", &fabric).await;
    let b = Node::new("takeback-b", &fabric).await;
    pair(&a, &b).await;

    let member = new_user("kim@example.org");
    UserRepo::insert(a.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the vault");
    a.visit(&b).await;
    b.facade.accept_offer(owner).await.expect("accepts");
    a.visit(&b).await;
    b.visit(&a).await;

    // Saved and sent at B, which A has not heard of.
    let saved = ItemId::random();
    ItemStore::put(b.store(), draft(saved, owner, None, 1, 2_000))
        .await
        .expect("an item");
    let made = time::OffsetDateTime::now_utc();
    let send = SendRecord {
        id: SendId::random(),
        owner: member.id,
        kind: SendKind::Text,
        meta: vec![1; 40],
        sealed_key: vec![2; 64],
        payload: vec![3; 60],
        file: None,
        password: None,
        max_access: None,
        access_count: 0,
        hide_email: false,
        disabled: false,
        expires_at: None,
        deletion_at: made + time::Duration::days(7),
        created_at: made,
        revised_at: made,
    };
    SendRepo::add_send(b.store(), &send).await.expect("a Send");

    // The item comes back. The Send can't, so nothing is deleted or unpaired.
    let held_back = a.facade.unpair(b.id, false).await;
    assert!(
        matches!(
            &held_back,
            Err(FedError::WouldLose { vaults, unreachable: false }) if *vaults == [owner]
        ),
        "{held_back:?}"
    );
    assert_eq!(a.items(owner).await.len(), 1);
    assert_eq!(b.items(owner).await.len(), 1);
    assert_eq!(a.facade.peers().await.expect("peers").len(), 1);

    SendRepo::remove_send(b.store(), send.id)
        .await
        .expect("removed");
    let report = a.facade.unpair(b.id, false).await.expect("unpaired");
    assert!(report.asked, "{:?}", report.detail);
    assert_eq!(a.items(owner).await.len(), 1);
    assert!(b.items(owner).await.is_empty());
}

#[tokio::test]
async fn unpairing_asks_the_peer_to_delete_and_a_peer_that_is_down_keeps_what_it_has() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("unpair-a", &fabric).await;
    let b = Node::new("unpair-b", &fabric).await;
    let c = Node::new("unpair-c", &fabric).await;
    pair(&a, &b).await;
    pair(&a, &c).await;

    let member = new_user("sam@example.org");
    UserRepo::insert(a.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    for n in 0..2 {
        ItemStore::put(
            a.store(),
            draft(ItemId::random(), owner, None, 1, 1_000 + n),
        )
        .await
        .expect("an item");
    }
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id, c.id])
        .await
        .expect("the home federates the vault");
    for replica in [&b, &c] {
        a.visit(replica).await;
        replica.facade.accept_offer(owner).await.expect("accepts");
        a.visit(replica).await;
        replica.visit(&a).await;
        assert_eq!(replica.items(owner).await.len(), 2);
        assert!(
            UserRepo::by_id(replica.store(), member.id)
                .await
                .expect("a read")
                .is_some(),
            "the account was copied"
        );
    }

    // C is down: nothing can be brought back from it first, so it takes a second ask. It can't
    // be asked to delete either, and keeps what it has.
    fabric.set_down(c.id, true);
    let held_back = a.facade.unpair(c.id, false).await;
    assert!(
        matches!(
            &held_back,
            Err(FedError::WouldLose { vaults, unreachable: true }) if *vaults == [owner]
        ),
        "{held_back:?}"
    );
    assert_eq!(a.facade.peers().await.expect("peers").len(), 2);
    let report = a.facade.unpair(c.id, true).await.expect("unpaired");
    assert!(!report.asked);
    assert!(report.detail.is_some());
    assert!(
        report.notice.contains("can't be forced"),
        "the console says the peer can't be forced to delete"
    );
    assert_eq!(c.items(owner).await.len(), 2);
    let vault = VaultRepo::get_vault(a.store(), owner)
        .await
        .expect("a read")
        .expect("the vault");
    assert_eq!(vault.replicas, vec![b.id], "C is out of the replica order");

    // B is asked, and deletes what it holds of A's vault and the people in it.
    let report = a.facade.unpair(b.id, false).await.expect("unpaired");
    assert!(report.asked, "{:?}", report.detail);
    let said = report.peer_report.expect("what B says it deleted");
    assert_eq!((said.vaults, said.items, said.accounts), (1, 2, 1));
    assert!(b.items(owner).await.is_empty());
    assert!(
        UserRepo::by_id(b.store(), member.id)
            .await
            .expect("a read")
            .is_none(),
        "the account copy went"
    );
    assert!(
        VaultRepo::get_vault(b.store(), owner)
            .await
            .expect("a read")
            .is_none()
    );
    assert!(
        PeerRepo::get_peer(b.store(), a.id)
            .await
            .expect("a read")
            .is_none(),
        "B forgot A"
    );

    // A stopped copying: its vault is Local again, its own items are intact, and it has no peers.
    let vault = VaultRepo::get_vault(a.store(), owner)
        .await
        .expect("a read")
        .expect("the vault");
    assert_eq!(vault.policy, Policy::Local);
    assert!(vault.replicas.is_empty());
    assert_eq!(a.items(owner).await.len(), 2);
    assert!(a.facade.peers().await.expect("peers").is_empty());
}

// ---- identity keys: a rotation signed by the old key, and a revocation ----

/// Makes the next identity in memory, as the server's file rotator does on disk.
struct TestRotator;

impl IdentityRotator for TestRotator {
    fn rotate(&self, current: &LocalIdentity, now: u64) -> Result<Rotation, FedError> {
        let d = &current.descriptor.descriptor;
        let next = LocalIdentity::new(
            current.server,
            sig1::SigningKey::generate(),
            vec![KemPair::generate()?],
            DescriptorParams {
                suites: current.suites(),
                addresses: d.addresses.clone(),
                operator: d.operator.clone(),
                not_before: now,
                not_after: now + VALIDITY_SECS,
            },
        )?;
        Ok(Rotation::new(next, || Ok(())))
    }
}

#[tokio::test]
async fn a_new_identity_key_is_accepted_through_a_rotation_and_a_revocation_stops_trust() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("keys-a", &fabric).await;
    let b = Node::new("keys-b", &fabric).await;
    pair(&a, &b).await;
    assert!(matches!(b.visit(&a).await, RunOutcome::Done(_)));
    let old = a.built.replica.identity();

    // A rotates its key. Until B has the record, the key A offers is not the pinned one.
    let change = a.facade.rotate_identity(unix_now()).await.expect("rotated");
    assert_eq!((change.kind, change.peers), ("rotation", 1));
    let new = a.built.replica.identity();
    assert_ne!(new.public, old.public);
    assert_eq!(new.server, old.server);
    let refused = b.runner.run_peer(a.id, unix_now()).await;
    assert!(
        matches!(refused, Err(FedError::KeyMismatch { .. })),
        "a key that isn't the pinned one is the alert, not a rotation: {refused:?}"
    );
    assert!(
        b.runner
            .status_of(a.id)
            .expect("a status")
            .key_mismatch
            .is_some()
    );

    // A's next visit delivers the record before it opens the session. B holds it for its admin:
    // the old key is still the one pinned, and the session under the new key can't open yet.
    let _ = a.runner.run_peer(b.id, unix_now()).await;
    let held = b.facade.held_rotations().await.expect("held rotations");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].server, a.id);
    let waiting = PeerRepo::get_peer(b.store(), a.id)
        .await
        .expect("a read")
        .expect("the peer");
    assert_eq!(waiting.identity_key, old.public.as_bytes().to_vec());

    // B's admin confirms the new key is A's own, so B pins it and the sessions open again.
    b.facade
        .accept_held_rotation(a.id, None, unix_now())
        .await
        .expect("confirmed");
    assert!(matches!(a.visit(&b).await, RunOutcome::Done(_)));
    let pinned = PeerRepo::get_peer(b.store(), a.id)
        .await
        .expect("a read")
        .expect("the peer");
    assert_eq!(pinned.identity_key, new.public.as_bytes().to_vec());
    assert_eq!(pinned.state, PeerState::Paired);
    assert!(matches!(b.visit(&a).await, RunOutcome::Done(_)));

    // A record signed by a key B never pinned for A is not a rotation.
    let thief = TestRotator
        .rotate(&old, unix_now())
        .expect("an identity")
        .identity;
    let (_, forged) = rotation_record(&thief, &thief, unix_now()).expect("a record");
    assert!(
        b.built
            .replica
            .accept_key_record(&forged.encode(), unix_now())
            .await
            .is_err()
    );

    // A says its key is stolen: the revocation goes to B, which stops trusting it.
    let change = a.facade.revoke_identity(unix_now()).await.expect("revoked");
    assert_eq!((change.kind, change.peers), ("revocation", 1));
    let _ = a.runner.run_peer(b.id, unix_now()).await;
    let held = PeerRepo::get_peer(b.store(), a.id)
        .await
        .expect("a read")
        .expect("the peer");
    assert_eq!(held.state, PeerState::Revoked);
    assert!(matches!(
        b.runner.run_peer(a.id, unix_now()).await,
        Ok(RunOutcome::NotPaired)
    ));
}

// ---- a chain of pairings: A - B - C, with no pairing between A and C ----

#[tokio::test]
async fn changes_relay_across_a_chain_of_pairings_with_no_pairing_between_the_ends() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("chain-a", &fabric).await;
    let b = Node::new("chain-b", &fabric).await;
    let c = Node::new("chain-c", &fabric).await;
    pair(&a, &b).await;
    pair(&b, &c).await;
    assert_eq!(a.facade.peers().await.expect("peers").len(), 1);
    assert_eq!(c.facade.peers().await.expect("peers").len(), 1);

    // B is the home of a vault; A and C are its replicas and are paired only with B.
    let member = new_user("ida@example.org");
    UserRepo::insert(b.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    b.facade
        .set_policy(owner, Policy::Federated, vec![a.id, c.id])
        .await
        .expect("the home federates the vault");
    for replica in [&a, &c] {
        b.visit(replica).await;
        replica.facade.accept_offer(owner).await.expect("accepts");
        b.visit(replica).await;
        replica.visit(&b).await;
    }

    // A change made at A reaches C through B, signed by A, though C never paired with A.
    let from_a = ItemId::random();
    ItemStore::put(a.store(), draft(from_a, owner, None, 1, 1_000))
        .await
        .expect("a write at A");
    a.visit(&b).await;
    b.visit(&a).await;
    assert!(b.items(owner).await.iter().any(|i| i.id == from_a));
    let RunOutcome::Done(statuses) = c.visit(&b).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].pulled.applied, 1, "{:?}", statuses[0]);
    let at_c = c.items(owner).await;
    let relayed = at_c.iter().find(|i| i.id == from_a).expect("A's item at C");
    assert_eq!(relayed.change.origin, a.id, "the change is still A's");
    let learned = OriginKeys::learned_keys(c.store()).await.expect("keys");
    assert_eq!(learned.len(), 1);
    assert_eq!(learned[0].server, a.id);
    assert_eq!(learned[0].via, b.id);
    assert_eq!(
        c.facade.peers().await.expect("peers").len(),
        1,
        "learning a key is not a pairing"
    );

    // And the other way: C's change reaches A.
    let from_c = ItemId::random();
    ItemStore::put(c.store(), draft(from_c, owner, None, 1, 2_000))
        .await
        .expect("a write at C");
    c.visit(&b).await;
    b.visit(&c).await;
    a.visit(&b).await;
    assert!(a.items(owner).await.iter().any(|i| i.id == from_c));

    // A says its key is stolen. B stops trusting it and passes the record on, so C drops the key it
    // learned for A.
    a.facade.revoke_identity(unix_now()).await.expect("revoked");
    let _ = a.runner.run_peer(b.id, unix_now()).await;
    b.visit(&c).await;
    assert!(
        OriginKeys::learned_keys(c.store())
            .await
            .expect("keys")
            .is_empty(),
        "the revocation reached a server A was never paired with"
    );
}

// ---- duplicate tags: they follow their item revision, where server matching is on ----

#[tokio::test]
async fn duplicate_tags_follow_their_revision_where_matching_is_on() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("tags-a", &fabric).await;
    let b = Node::new("tags-b", &fabric).await;
    pair(&a, &b).await;

    let member = new_user("tess@example.org");
    UserRepo::insert(a.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    let (one, two, three) = (ItemId::random(), ItemId::random(), ItemId::random());
    for (n, id) in [one, two, three].into_iter().enumerate() {
        ItemStore::put(a.store(), draft(id, owner, None, 1, 1_000 + n as u64))
            .await
            .expect("an item");
    }
    // A person turns server matching on for their vault, at each server that holds it.
    let now = OffsetDateTime::now_utc();
    TagStore::set_matching(a.store(), owner, true, member.id, now)
        .await
        .expect("matching on at A");
    TagStore::set_matching(b.store(), owner, true, member.id, now)
        .await
        .expect("matching on at B");
    let set =
        |bytes: &[u8]| TagSet::new(1, bytes.iter().map(|b| DedupTag([*b; 32]))).expect("a tag set");
    for (id, tags) in [(one, set(&[1, 2])), (two, set(&[2])), (three, set(&[3]))] {
        assert!(
            TagStore::put_tags(a.store(), owner, id, Revision(1), &tags)
                .await
                .expect("tags")
        );
    }

    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the vault");
    a.visit(&b).await;
    b.facade.accept_offer(owner).await.expect("B accepts");
    a.visit(&b).await;
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].pulled.applied, 3, "{:?}", statuses[0]);
    assert_eq!(statuses[0].tags_pulled, 3, "{:?}", statuses[0]);
    let groups = TagStore::groups(b.store(), owner, 1).await.expect("groups");
    assert_eq!(groups.len(), 1, "the replica finds the duplicates too");
    let mut expected = vec![one, two];
    expected.sort();
    assert_eq!(groups[0].items, expected);

    // A new revision of an item: its old tags are not valid for it anywhere.
    ItemStore::put(a.store(), draft(one, owner, Some(1), 2, 9_000))
        .await
        .expect("a new revision");
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].pulled.applied, 1, "{:?}", statuses[0]);
    assert!(
        TagStore::groups(b.store(), owner, 1)
            .await
            .expect("groups")
            .is_empty(),
        "a tag made for revision 1 does nothing for revision 2"
    );
    // The device uploads the tags of the new revision at A, and they follow it to B.
    assert!(
        TagStore::put_tags(a.store(), owner, one, Revision(2), &set(&[2]))
            .await
            .expect("tags")
    );
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].tags_pulled, 1, "{:?}", statuses[0]);
    assert_eq!(
        TagStore::groups(b.store(), owner, 1)
            .await
            .expect("groups")
            .len(),
        1
    );

    // Matching off at the replica: nothing is asked, and it holds no tag.
    TagStore::set_matching(b.store(), owner, false, member.id, now)
        .await
        .expect("matching off at B");
    let RunOutcome::Done(statuses) = b.visit(&a).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].tags_pulled, 0, "{:?}", statuses[0]);
    assert!(
        TagStore::groups(b.store(), owner, 1)
            .await
            .expect("groups")
            .is_empty()
    );
}

// ---- signed item writes: a replica can't delete or roll back what an account signed ----

/// The public-key bundle of `user` at `key_version`, signed by its own `key`.
fn bundle_of(user: UserId, key_version: u32, key: &sig1::SigningKey) -> (Vec<u8>, Vec<u8>) {
    use kemlock_crypto::bundle::Bundle;
    use kemlock_crypto::kx1;
    let bundle = Bundle {
        account_id: *user.as_bytes(),
        key_version,
        kx1_public: kx1::PublicKey::from_bytes(&[1; 1600]).expect("a key"),
        sig_public: key.public_key().expect("a public key").into(),
    };
    let signature = bundle.sign(key).expect("a signature");
    (bundle.to_bytes(), signature)
}

/// An account whose bundle names its own id and the key `key`, as a registered account's does.
fn account_with_keys(email: &str, key: &sig1::SigningKey) -> User {
    let mut user = new_user(email);
    (user.public_bundle, user.bundle_signature) = bundle_of(user.id, 1, key);
    user
}

/// `draft` signed by `writer` with `key`, as a device would have signed the write.
fn signed(
    mut draft: kemlock_domain::ItemDraft,
    writer: UserId,
    key: &sig1::SigningKey,
) -> kemlock_domain::ItemDraft {
    use kemlock_crypto::{item_write, owner::Owner as CryptoOwner};
    let signature = {
        let sealed = match (&draft.ciphertext, &draft.item_key) {
            (Some(c), Some(k)) => Some((c.as_slice(), k.as_slice())),
            _ => None,
        };
        item_write::Statement {
            owner: CryptoOwner::from_bytes(&draft.owner.to_bytes()).expect("an owner"),
            item_id: *draft.id.as_bytes(),
            kind: draft.kind.as_str(),
            revision: draft.revision.0,
            deleted: draft.deleted_at.is_some(),
            envelope: item_write::envelope_hash(draft.key_version, sealed).expect("a hash"),
            writer: *writer.as_bytes(),
            writer_key_version: 1,
            collection: None,
        }
        .sign(key)
        .expect("a signature")
    };
    draft.signature = Some(kemlock_domain::WriteSignature {
        writer,
        key_version: 1,
        signature,
    });
    draft
}

#[tokio::test]
async fn a_replica_cannot_delete_or_replay_what_the_account_signed() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("signed-a", &fabric).await;
    let b = Node::new("signed-b", &fabric).await;
    pair(&a, &b).await;

    let key = sig1::SigningKey::from_bytes(&[5; 64]);
    let member = account_with_keys("sigrid@example.org", &key);
    UserRepo::insert(a.store(), &member)
        .await
        .expect("an account");
    let owner = Owner::User(member.id);
    // The owner asked for signed writes only, so an unsigned change is never taken in for it.
    ItemStore::require_signed_writes(a.store(), owner, OffsetDateTime::now_utc())
        .await
        .expect("signed writes only");
    let (one, two) = (ItemId::random(), ItemId::random());
    for (n, id) in [one, two].into_iter().enumerate() {
        ItemStore::put(
            a.store(),
            signed(draft(id, owner, None, 1, 1_000 + n as u64), member.id, &key),
        )
        .await
        .expect("a signed item");
    }
    a.facade
        .set_policy(owner, Policy::Federated, vec![b.id])
        .await
        .expect("the home federates the vault");
    a.visit(&b).await;
    b.facade.accept_offer(owner).await.expect("B accepts");
    a.visit(&b).await;
    // The first visit may reach the items before the account's keys: those changes are left out,
    // and the comparison that follows the home records fetches them. A second visit settles it.
    b.visit(&a).await;
    b.visit(&a).await;
    assert_eq!(b.items(owner).await.len(), 2);

    // B's server turns hostile. It signs, as a server, a tombstone for an item no device deleted.
    let now = OffsetDateTime::now_utc();
    ItemStore::put(
        b.store(),
        kemlock_domain::ItemDraft {
            ciphertext: None,
            item_key: None,
            deleted_at: Some(now),
            ..draft(one, owner, Some(1), 2, 5_000)
        },
    )
    .await
    .expect("a hostile tombstone");
    let RunOutcome::Done(statuses) = a.visit(&b).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].pulled.applied, 0, "{:?}", statuses[0]);
    assert!(statuses[0].pulled.refused >= 1, "{:?}", statuses[0]);
    let held = ItemStore::get(a.store(), one)
        .await
        .expect("a read")
        .expect("the item");
    assert!(
        !held.is_tombstone(),
        "the replica could not delete the item"
    );
    assert_eq!(held.revision, Revision(1));

    // It replays an old signed ciphertext as a new change: not applied either.
    ItemStore::put(b.store(), draft_with(two, owner, Some(1), 2, 6_000, 0x77))
        .await
        .expect("a hostile revision");
    let RunOutcome::Done(statuses) = a.visit(&b).await else {
        panic!("a run");
    };
    assert_eq!(statuses[0].pulled.applied, 0, "{:?}", statuses[0]);
    assert_eq!(
        ItemStore::get(a.store(), two)
            .await
            .expect("a read")
            .expect("the item")
            .revision,
        Revision(1)
    );
}

/// KS-5: `sends_router` in `kemlock-server` must receive `Extension(federated.view)` so that a
/// federated replica refuses `maxAccess`-limited Klavidor Sends with `503 send-home-unavailable`.
#[tokio::test]
async fn replica_refuses_view_limited_kemlock_send_with_503_through_server_router() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use kemlock_app::sends::{SendRepo, access_id};
    use kemlock_domain::sends::{NewSend, SendId, SendKind, SendLimits, SendOptions, SendRecord};
    use tower::ServiceExt;

    let fabric = Arc::new(Fabric::default());
    let a = Node::new("ks5-home", &fabric).await;
    let b = Node::new("ks5-replica", &fabric).await;
    pair(&a, &b).await;

    let alice = new_user("alice-ks5@example.org");
    UserRepo::insert(a.store(), &alice).await.expect("alice");
    a.facade
        .set_policy(Owner::User(alice.id), Policy::Federated, vec![b.id])
        .await
        .expect("federate");
    a.visit(&b).await;
    b.facade
        .accept_offer(Owner::User(alice.id))
        .await
        .expect("accept");
    a.visit(&b).await;
    b.visit(&a).await;

    let now = OffsetDateTime::now_utc();
    let send = SendRecord::create(
        NewSend {
            id: SendId::random(),
            kind: SendKind::Text,
            payload: vec![1, 2, 3, 4],
            sealed_key: vec![5, 6, 7, 8],
            meta: vec![9, 10, 11, 12],
            file: None,
            options: SendOptions {
                max_access: Some(1),
                expires_at: None,
                deletion_at: now + time::Duration::days(7),
                disabled: false,
                hide_email: false,
            },
        },
        alice.id,
        None,
        None,
        SendLimits::default(),
        now,
    )
    .expect("valid send");
    let access_id = access_id(send.id);
    // Insert the replicated Send on both home and replica (simulating replication).
    SendRepo::add_send(a.store(), &send)
        .await
        .expect("insert on home");
    SendRepo::add_send(b.store(), &send)
        .await
        .expect("insert on replica");

    // Replica's full server router must refuse the maxAccess=1 Send with 503 send-home-unavailable.
    let resp = b
        .built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/kem/v1/send-access/{access_id}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(resp.into_body(), 64 * 1024)
        .await
        .expect("bytes");
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert!(
        json["type"]
            .as_str()
            .is_some_and(|t| t.ends_with("send-home-unavailable")),
        "expected send-home-unavailable problem, got {json}"
    );

    // Home server opens the Send normally (200 OK).
    let home_resp = a
        .built
        .router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/kem/v1/send-access/{access_id}"))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("req"),
        )
        .await
        .expect("response");
    assert_eq!(home_resp.status(), StatusCode::OK);
}

/// Sets a first password with the account's own keys, as the web vault does, and returns what the
/// server answered to the last request.
async fn first_password(phone: &Phone, token: &str, key: &sig1::SigningKey) -> StatusCode {
    use kemlock_crypto::first_password::{self, FirstPassword};
    use kemlock_crypto::opaque;
    use kemlock_crypto::sig::SignerKey as _;

    let master = [6u8; 32];
    let (state, request) = opaque::client_registration_start(&master).expect("start");
    let started = phone
        .send(
            "POST",
            "/kem/v1/account/password/first/start",
            Some(token),
            &[],
            Some(json!({"request": b64url::encode(&request)})),
        )
        .await;
    if started.status != StatusCode::OK {
        return started.status;
    }
    let started = started.json();
    let part = |name: &str| b64url::decode(started[name].as_str().expect(name)).expect(name);
    let (upload, _) =
        opaque::client_registration_finish(state, &master, &part("response")).expect("finish");
    let ticket = part("ticket");
    let wrapped = [2u8; WRAPPED_ROOT_KEY_LEN];
    let message = first_password::message(&FirstPassword {
        ticket: &ticket,
        upload: &upload,
        wrapped_root_key: &wrapped,
        salt: &[8; 16],
        memory_kib: 65536,
        iterations: 3,
        parallelism: 4,
        secret_key_version: 0,
        auth_protocol_version: 1,
    });
    let signature = key
        .sign_sig(sig1::context::FIRST_PASSWORD, &message)
        .expect("signs");
    let body = json!({
        "upload": b64url::encode(&upload),
        "kdf": {"memoryKib": 65536, "iterations": 3, "parallelism": 4, "salt": b64url::encode(&[8; 16])},
        "wrappedRootKey": b64url::encode(&wrapped),
        "ticket": b64url::encode(&ticket),
        "keyProof": b64url::encode(&signature),
    });
    phone
        .send(
            "POST",
            "/kem/v1/account/password/first",
            Some(token),
            &[],
            Some(body),
        )
        .await
        .status
}

/// An account kept because something was saved here is this server's: no server takes it over by
/// sharing it again, and it gets a password here once an admin allows it.
#[tokio::test]
async fn a_kept_account_stays_kept_and_takes_a_password_once_an_admin_allows_it() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("kept-a", &fabric).await;
    let b = Node::new("kept-b", &fabric).await;
    pair(&a, &b).await;

    let key = sig1::SigningKey::generate();
    let member = account_with_keys("kim@example.org", &key);
    let owner = new_user("owner@example.org");
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let device_key = Arc::new(DpopSigner::es256());
    let device = Device {
        id: DeviceId::random(),
        user: member.id,
        name: "A phone".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(device_key.thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    };
    DeviceRepo::upsert(a.store(), &device)
        .await
        .expect("a device");
    let (space, _) = make_space(&a, &[&owner, &member], false).await;
    let vault = Owner::Space(space);
    replicate_space(&a, &b, space).await;

    // Saved in a vault of their own at B, which A never had.
    let saved = ItemId::random();
    ItemStore::put(
        b.store(),
        draft(saved, Owner::User(member.id), None, 1, 2_000),
    )
    .await
    .expect("an item");

    let share = async || {
        a.facade
            .set_policy(vault, Policy::Federated, vec![b.id])
            .await
            .expect("shared");
        a.visit(&b).await;
        b.facade.accept_offer(vault).await.expect("accepted");
        a.visit(&b).await;
        b.visit(&a).await;
    };
    let unshare = async || {
        a.facade
            .set_policy(vault, Policy::Local, Vec::new())
            .await
            .expect("no longer shared");
        a.visit(&b).await;
        assert!(
            SpaceRepo::load(b.store(), space)
                .await
                .expect("a read")
                .is_none(),
            "B deleted the space"
        );
    };
    let standing = async || {
        MemberStore::account_standing(b.store(), member.id)
            .await
            .expect("a read")
    };
    let member_of_space = async || {
        SpaceRepo::load(b.store(), space)
            .await
            .expect("a read")
            .expect("the space")
            .members
            .iter()
            .any(|m| m.user == member.id)
    };

    // No longer shared: the account is kept here. Shared again, it stays kept: A speaks for it
    // no more, and the space comes without it.
    unshare().await;
    assert_eq!(standing().await, AccountStanding::Local);
    share().await;
    assert_eq!(standing().await, AccountStanding::Local);
    assert!(!member_of_space().await);

    // Their device still signs in, but gets no password until an admin of B allows it.
    let phone = Phone::new(&b, &device_key);
    let token = phone.sign_in(device.id).await;
    let profile = async || {
        phone
            .send("GET", "/kem/v1/account/profile", Some(&token), &[], None)
            .await
            .json()
    };
    let waiting = profile().await;
    assert_eq!(waiting["awaitsAdmin"], true);
    assert_eq!(waiting["canSetFirstPassword"], false);
    assert_eq!(
        first_password(&phone, &token, &key).await,
        StatusCode::FORBIDDEN
    );
    let passkey = phone
        .send(
            "POST",
            "/kem/v1/account/passkeys/options",
            Some(&token),
            &[],
            None,
        )
        .await;
    assert_eq!(passkey.status, StatusCode::FORBIDDEN);

    assert_eq!(
        AdminUserRepo::allow_kept(b.store(), member.id).await,
        Ok(Allowed::Done)
    );
    assert_eq!(profile().await["canSetFirstPassword"], true);
    assert_eq!(
        first_password(&phone, &token, &key).await,
        StatusCode::NO_CONTENT
    );
    let held = UserRepo::by_id(b.store(), member.id)
        .await
        .expect("a read")
        .expect("the account");
    assert!(held.opaque_record.is_some(), "the password stays");
    assert!(
        ItemStore::get(b.store(), saved)
            .await
            .expect("a read")
            .is_some()
    );
}

/// A registration of `user` with the key `key`, made now.
fn keyed_device(user: UserId, key: &DpopSigner) -> Device {
    Device {
        id: DeviceId::random(),
        user,
        name: "A device".to_owned(),
        kind: DeviceKind::KemlockAndroid,
        dpop_jkt: Some(key.thumbprint()),
        created_at: OffsetDateTime::now_utc(),
        last_seen_at: OffsetDateTime::now_utc(),
    }
}

/// Homes `space` on `a`, copies it to `b`, has its member save something of their own at `b`, and
/// stops and starts the copy again: `b` keeps the account, which the space now comes without.
async fn keep_at_the_replica(a: &Node, b: &Node, space: SpaceId, member: UserId) {
    let vault = Owner::Space(space);
    replicate_space(a, b, space).await;
    ItemStore::put(
        b.store(),
        draft(ItemId::random(), Owner::User(member), None, 1, 2_000),
    )
    .await
    .expect("an item");
    a.facade
        .set_policy(vault, Policy::Local, Vec::new())
        .await
        .expect("no longer shared");
    a.visit(b).await;
    replicate_space(a, b, space).await;
    assert_eq!(
        MemberStore::account_standing(b.store(), member)
            .await
            .expect("a read"),
        AccountStanding::Local,
        "kept"
    );
}

/// The server a kept account came from says nothing this one takes, but for one thing: a device
/// it no longer lists is signed out here too, by the account record it sends.
#[tokio::test]
async fn an_account_record_from_the_server_a_kept_account_came_from_signs_devices_out() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("gone-a", &fabric).await;
    let b = Node::new("gone-b", &fabric).await;
    pair(&a, &b).await;
    let owner = new_user("owner@example.org");
    let mut member = new_user("kim@example.org");
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let [phone_key, tablet_key, laptop_key, new_key] =
        [(); 4].map(|()| Arc::new(DpopSigner::es256()));
    let phone = keyed_device(member.id, &phone_key);
    let tablet = keyed_device(member.id, &tablet_key);
    for device in [&phone, &tablet] {
        DeviceRepo::upsert(a.store(), device)
            .await
            .expect("a device");
    }
    let (space, _) = make_space(&a, &[&owner, &member], false).await;
    keep_at_the_replica(&a, &b, space, member.id).await;
    // Registered at B itself while it waits: A never listed it.
    let laptop = keyed_device(member.id, &laptop_key);
    DeviceRepo::register(b.store(), &laptop)
        .await
        .expect("registered");
    let user = member.id;
    let at_b = async || {
        let mut ids: Vec<DeviceId> = DeviceRepo::list(b.store(), user)
            .await
            .expect("devices")
            .iter()
            .map(|d| d.id)
            .collect();
        ids.sort();
        ids
    };
    let sorted = |mut ids: Vec<DeviceId>| {
        ids.sort();
        ids
    };
    assert_eq!(at_b().await, sorted(vec![phone.id, tablet.id, laptop.id]));

    // At A the tablet is signed out, a device is added and the name changes.
    DeviceRepo::remove_signed_out(a.store(), tablet.id)
        .await
        .expect("signed out");
    let added = keyed_device(member.id, &new_key);
    DeviceRepo::upsert(a.store(), &added)
        .await
        .expect("a device");
    member.name = Some("Said by A".to_owned());
    member.updated_at = OffsetDateTime::now_utc();
    UserRepo::update(a.store(), &member).await.expect("renamed");
    a.visit(&b).await;
    b.visit(&a).await;

    assert_eq!(at_b().await, sorted(vec![phone.id, laptop.id]));
    assert!(refuses_device(&Phone::new(&b, &tablet_key), tablet.id).await);
    Phone::new(&b, &phone_key).sign_in(phone.id).await;
    let held = UserRepo::by_id(b.store(), member.id)
        .await
        .expect("a read")
        .expect("the account");
    assert_ne!(held.name, member.name, "nothing else is taken");

    // Once an admin allowed the account, A has no say in it at all.
    assert_eq!(
        AdminUserRepo::allow_kept(b.store(), member.id).await,
        Ok(Allowed::Done)
    );
    DeviceRepo::remove_signed_out(a.store(), phone.id)
        .await
        .expect("signed out");
    a.visit(&b).await;
    b.visit(&a).await;
    assert_eq!(at_b().await, sorted(vec![phone.id, laptop.id]));
}

/// Given back, an account takes what its server said while it was kept, without that server
/// changing anything again.
#[tokio::test]
async fn a_given_back_account_takes_what_its_server_said_while_it_was_kept() {
    let fabric = Arc::new(Fabric::default());
    let a = Node::new("back-a", &fabric).await;
    let b = Node::new("back-b", &fabric).await;
    pair(&a, &b).await;
    let owner = new_user("owner@example.org");
    let mut member = new_user("kim@example.org");
    for user in [&owner, &member] {
        UserRepo::insert(a.store(), user).await.expect("an account");
    }
    let phone_key = Arc::new(DpopSigner::es256());
    let phone = keyed_device(member.id, &phone_key);
    DeviceRepo::upsert(a.store(), &phone)
        .await
        .expect("a device");
    let (space, _) = make_space(&a, &[&owner, &member], false).await;
    keep_at_the_replica(&a, &b, space, member.id).await;

    let tablet_key = Arc::new(DpopSigner::es256());
    let tablet = keyed_device(member.id, &tablet_key);
    DeviceRepo::upsert(a.store(), &tablet)
        .await
        .expect("a device");
    member.name = Some("Said by A".to_owned());
    member.updated_at = OffsetDateTime::now_utc();
    UserRepo::update(a.store(), &member).await.expect("renamed");
    a.visit(&b).await;
    b.visit(&a).await;
    // An admin of B signs the account out, which marks it changed after what A said.
    let later = OffsetDateTime::now_utc() + time::Duration::hours(1);
    UserRepo::set_security_stamp(b.store(), member.id, Uuid::new_v4(), later)
        .await
        .expect("signed out");

    assert_eq!(
        AdminUserRepo::give_back_kept(b.store(), member.id).await,
        Ok(true)
    );
    b.visit(&a).await;

    let held = UserRepo::by_id(b.store(), member.id)
        .await
        .expect("a read")
        .expect("the account");
    assert_eq!(held.name, member.name);
    assert!(
        DeviceRepo::get(b.store(), tablet.id)
            .await
            .expect("a read")
            .is_some()
    );
    let in_space = SpaceRepo::load(b.store(), space)
        .await
        .expect("a read")
        .expect("the space")
        .members
        .iter()
        .any(|m| m.user == member.id);
    assert!(in_space, "back in the space");
    Phone::new(&b, &tablet_key).sign_in(tablet.id).await;
}
