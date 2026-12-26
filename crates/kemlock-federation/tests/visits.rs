//! How the replication job runs its visits: each due peer is its own task, so one slow peer doesn't
//! delay another, and a visit that runs out of time is a partial success, not a failure.

use kemlock_app::federation_view::BoxFut;
use kemlock_domain::{DeviceId, DeviceKind, KdfParams, Owner, ServerId, UserId};
use kemlock_federation::health::HealthConfig;
use kemlock_federation::home::Policy;
use kemlock_federation::job::RunOutcome;
use kemlock_federation::members::{MemberAccount, MemberDevice};
use kemlock_federation::memory::MemoryStore;
use kemlock_federation::message::{Request, Response};
use kemlock_federation::ports::{Peer, PeerRepo as _, ReplicaStore as _, VaultRepo as _};
use kemlock_federation::replicate::Channel;
use kemlock_federation::testing::identity;
use kemlock_federation::{
    Connector, FedError, Federation, PairingLink, Pairings, PeerRunner, Replica, Suite,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const NOW: u64 = 1_800_000_000;

/// A session whose every call takes a minute.
struct Slow;

impl Channel for Slow {
    async fn call(&mut self, _request: &Request) -> Result<Response, FedError> {
        tokio::time::sleep(Duration::from_secs(60)).await;
        Err(FedError::Remote("too late".to_owned()))
    }
}

/// Opens a session that hangs to `slow_peer`, and fails at once to every other peer.
#[derive(Clone)]
struct Mixed {
    slow_peer: ServerId,
    /// Whether the slow peer's connection itself hangs (otherwise the session opens and hangs).
    hang_on_connect: bool,
}

impl Connector for Mixed {
    type Chan = Slow;

    async fn connect(&self, peer: &Peer) -> Result<Slow, FedError> {
        if peer.id == self.slow_peer {
            if self.hang_on_connect {
                tokio::time::sleep(Duration::from_secs(60)).await;
            }
            Ok(Slow)
        } else {
            Err(FedError::Remote("refused at once".to_owned()))
        }
    }

    async fn close(&self, _channel: Slow) -> Result<(), FedError> {
        Ok(())
    }
}

struct World {
    runner: Arc<PeerRunner<MemoryStore, Mixed>>,
    slow: ServerId,
    fast: ServerId,
    replica: Arc<Replica<MemoryStore>>,
}

async fn world(hang_on_connect: bool, deadline: Duration) -> World {
    let (me, slow, fast) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
        identity(3, NOW, &Suite::IMPLEMENTED),
    );
    let replica = Arc::new(Replica::new(MemoryStore::new(me.server), Arc::new(me)));
    replica.pin_peer(&slow.descriptor, NOW).await.expect("pin");
    replica.pin_peer(&fast.descriptor, NOW).await.expect("pin");
    let runner = Arc::new(
        PeerRunner::new(
            replica.clone(),
            Mixed {
                slow_peer: slow.server,
                hang_on_connect,
            },
            "test".to_owned(),
        )
        .with_health(HealthConfig::every(0))
        .with_visit_deadline(deadline),
    );
    World {
        runner,
        slow: slow.server,
        fast: fast.server,
        replica,
    }
}

#[tokio::test]
async fn a_slow_peer_does_not_delay_the_visit_to_another_and_is_not_started_twice() {
    let w = world(true, Duration::from_secs(120)).await;
    let started = w.runner.tick(NOW).await;
    // Both were started, and tick did not wait for the slow one.
    assert_eq!(started.len(), 2);
    assert!(started.contains(&w.slow) && started.contains(&w.fast));

    // The fast peer's run ended (and failed) while the slow one's is still going.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let fast = w
        .runner
        .status_of(w.fast)
        .expect("the fast peer was visited");
    assert_eq!(fast.consecutive_failures, 1);
    let slow = w
        .runner
        .status_of(w.slow)
        .expect("the slow peer was started");
    assert_eq!(slow.consecutive_failures, 0);
    assert!(slow.last_success.is_none());

    // The next tick starts neither: one is running, the other is backing off.
    assert!(w.runner.tick(NOW).await.is_empty());
    // And a direct run for the slow peer finds it already running.
    assert_eq!(
        w.runner.run_peer(w.slow, NOW).await.expect("a run"),
        RunOutcome::Leased
    );
}

#[tokio::test]
async fn a_visit_that_runs_out_of_time_is_a_partial_success_with_a_note() {
    let w = world(false, Duration::from_millis(150)).await;
    // A vault the slow peer is a replica of, so the visit has a call to make that never answers.
    let vault = Owner::User(UserId::random());
    w.replica
        .federate(vault, vec![w.slow])
        .await
        .expect("federate");

    let outcome = w.runner.run_peer(w.slow, NOW).await.expect("not a failure");
    let RunOutcome::Done(statuses) = outcome else {
        panic!("a partial run is a Done");
    };
    assert_eq!(statuses.len(), 1);
    assert!(
        statuses[0].note.is_some(),
        "the vault says it wasn't reached"
    );

    let status = w.runner.status_of(w.slow).expect("a status");
    assert_eq!(status.consecutive_failures, 0);
    assert!(status.down_since.is_none() && status.last_error.is_none());
    assert_eq!(status.last_success, Some(NOW));
}

/// A session served by another replica in this process.
#[derive(Clone)]
struct Served {
    remote: Arc<Replica<MemoryStore>>,
    caller: ServerId,
}

impl Channel for Served {
    async fn call(&mut self, request: &Request) -> Result<Response, FedError> {
        Ok(self.remote.serve(self.caller, request, NOW).await.response)
    }
}

impl Connector for Served {
    type Chan = Served;

    async fn connect(&self, _peer: &Peer) -> Result<Served, FedError> {
        Ok(self.clone())
    }

    async fn close(&self, _channel: Served) -> Result<(), FedError> {
        Ok(())
    }
}

#[tokio::test]
async fn an_offer_nobody_has_answered_does_not_make_the_home_visit_at_every_tick() {
    let (a, b) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
    );
    let home = Arc::new(Replica::new(
        MemoryStore::new(a.server),
        Arc::new(a.clone()),
    ));
    let other = Arc::new(Replica::new(
        MemoryStore::new(b.server),
        Arc::new(b.clone()),
    ));
    home.pin_peer(&b.descriptor, NOW).await.expect("pin");
    other.pin_peer(&a.descriptor, NOW).await.expect("pin");
    home.federate(Owner::User(UserId::random()), vec![b.server])
        .await
        .expect("federate");
    let runner = Arc::new(PeerRunner::new(
        home,
        Served {
            remote: other,
            caller: a.server,
        },
        "test".to_owned(),
    ));

    let outcome = runner.run_peer(b.server, NOW).await.expect("a visit");
    let RunOutcome::Done(statuses) = outcome else {
        panic!("the visit ran");
    };
    assert!(!statuses[0].active, "the offer waits for the other admin");
    assert!(runner.tick(NOW + 5).await.is_empty());
    // Only a visit tells that the offer was accepted, so there is one a minute until then.
    assert_eq!(runner.tick(NOW + 60).await, [b.server]);
}

/// An account with `devices` signed in, as the home's store holds it.
fn account(id: UserId, devices: &[DeviceId]) -> MemberAccount {
    MemberAccount {
        id,
        email: "ada@example.org".to_owned(),
        name: None,
        kdf: KdfParams::new_account([3; 16]),
        wrapped_root_key: vec![1; 80],
        public_bundle: Vec::new(),
        bundle_signature: Vec::new(),
        sealed_private_keys: vec![4; 200],
        key_version: 1,
        created_at: 1_700_000_000,
        updated_at: 1_700_000_100,
        past_bundles: Vec::new(),
        devices: devices
            .iter()
            .map(|id| MemberDevice {
                id: *id,
                name: "Pixel".to_owned(),
                kind: DeviceKind::KemlockAndroid,
                dpop_jkt: Some("thumbprint".to_owned()),
                created_at: 1_700_000_050,
            })
            .collect(),
    }
}

/// A device added at the home moves no item, so no vector: the home makes the record at the next
/// tick and visits the replica then, not at the five-minute visit.
#[tokio::test]
async fn a_device_added_at_the_home_reaches_the_replica_at_the_next_tick() {
    let (a, b) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
    );
    let home = Arc::new(Replica::new(
        MemoryStore::new(a.server),
        Arc::new(a.clone()),
    ));
    let other = Arc::new(Replica::new(
        MemoryStore::new(b.server),
        Arc::new(b.clone()),
    ));
    home.pin_peer(&b.descriptor, NOW).await.expect("pin");
    other.pin_peer(&a.descriptor, NOW).await.expect("pin");
    let user = UserId::random();
    let vault = Owner::User(user);
    let phone = DeviceId::random();
    home.store().set_members(vault, vec![user]);
    home.store().set_member_account(account(user, &[phone]));
    home.federate(vault, vec![b.server])
        .await
        .expect("federate");
    other
        .accept_vault(vault, a.server, vec![b.server])
        .await
        .expect("accept");
    let runner = Arc::new(PeerRunner::new(
        home.clone(),
        Served {
            remote: other.clone(),
            caller: a.server,
        },
        "test".to_owned(),
    ));
    runner.run_peer(b.server, NOW).await.expect("a visit");
    // Something was written that changes no record: nothing to tell.
    runner.note_write();
    assert!(runner.tick(NOW + 5).await.is_empty());

    home.store()
        .set_member_account(account(user, &[phone, DeviceId::random()]));
    assert!(runner.tick(NOW + 10).await.is_empty(), "nobody said so");
    runner.note_write();
    assert_eq!(runner.tick(NOW + 15).await, [b.server]);

    // And the home's nudge makes the replica come for it, though no item changed.
    let latest = home.store().latest(vault).await.expect("latest");
    let nudged = other
        .serve(a.server, &Request::Nudge { vault, latest }, NOW + 15)
        .await;
    assert_eq!(nudged.pull, Some(vault));
}

/// The offer is asked about once a minute while it waits, but the replica's first request of the
/// vault says its admin accepted: the home visits at its next tick.
#[tokio::test]
async fn an_accepted_offer_is_acted_on_at_once() {
    let (a, b) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
    );
    let home = Arc::new(Replica::new(
        MemoryStore::new(a.server),
        Arc::new(a.clone()),
    ));
    let other = Arc::new(Replica::new(
        MemoryStore::new(b.server),
        Arc::new(b.clone()),
    ));
    home.pin_peer(&b.descriptor, NOW).await.expect("pin");
    other.pin_peer(&a.descriptor, NOW).await.expect("pin");
    let vault = Owner::User(UserId::random());
    home.federate(vault, vec![b.server])
        .await
        .expect("federate");
    let runner = Arc::new(PeerRunner::new(
        home.clone(),
        Served {
            remote: other.clone(),
            caller: a.server,
        },
        "test".to_owned(),
    ));
    runner.run_peer(b.server, NOW).await.expect("a visit");

    other
        .accept_vault(vault, a.server, vec![b.server])
        .await
        .expect("accept");
    let request = Request::HomeRecords {
        vault,
        after: 0,
        limit: 1,
    };
    let served = home.serve(b.server, &request, NOW + 5).await;
    assert_eq!(served.pull, Some(vault));
    // Once: the next request of the vault is an ordinary one.
    let served = home.serve(b.server, &request, NOW + 5).await;
    assert_eq!(served.pull, None);
}

/// A served session that notes which vault each request is about, in order.
#[derive(Clone)]
struct Noted {
    to: Served,
    about: Arc<Mutex<Vec<Owner>>>,
}

impl Channel for Noted {
    async fn call(&mut self, request: &Request) -> Result<Response, FedError> {
        if let Some(vault) = request.vault() {
            self.about.lock().expect("log").push(vault);
        }
        self.to.call(request).await
    }
}

impl Connector for Noted {
    type Chan = Noted;

    async fn connect(&self, _peer: &Peer) -> Result<Noted, FedError> {
        Ok(self.clone())
    }

    async fn close(&self, _channel: Noted) -> Result<(), FedError> {
        Ok(())
    }
}

/// Taking a copy back can be long: what is still shared goes first.
#[tokio::test]
async fn a_copy_being_removed_waits_until_the_shared_vaults_have_their_items() {
    let (a, b) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
    );
    let home = Arc::new(Replica::new(
        MemoryStore::new(a.server),
        Arc::new(a.clone()),
    ));
    let other = Arc::new(Replica::new(
        MemoryStore::new(b.server),
        Arc::new(b.clone()),
    ));
    home.pin_peer(&b.descriptor, NOW).await.expect("pin");
    other.pin_peer(&a.descriptor, NOW).await.expect("pin");
    let (kept, dropped) = (Owner::User(UserId::random()), Owner::User(UserId::random()));
    for vault in [kept, dropped] {
        home.federate(vault, vec![b.server])
            .await
            .expect("federate");
        other
            .accept_vault(vault, a.server, vec![b.server])
            .await
            .expect("accept");
    }
    let held = home.store().get_vault(dropped).await.expect("read");
    let mut next = held.clone().expect("held");
    next.replicas.clear();
    next.policy = Policy::Local;
    assert!(
        home.store()
            .replace_vault(held.as_ref(), &next)
            .await
            .expect("saved")
    );
    let about = Arc::new(Mutex::new(Vec::new()));
    let runner = PeerRunner::new(
        home,
        Noted {
            to: Served {
                remote: other,
                caller: a.server,
            },
            about: about.clone(),
        },
        "test".to_owned(),
    );

    runner.run_peer(b.server, NOW).await.expect("a visit");

    let about = about.lock().expect("log").clone();
    let first_taken_back = about.iter().position(|v| *v == dropped).expect("asked");
    assert!(
        about[..first_taken_back].contains(&kept),
        "the shared vault was not synced first"
    );
}

/// A server that never answers a connection.
struct Silent;

impl Connector for Silent {
    type Chan = Slow;

    async fn connect(&self, _peer: &Peer) -> Result<Slow, FedError> {
        std::future::pending().await
    }

    async fn close(&self, _channel: Slow) -> Result<(), FedError> {
        Ok(())
    }
}

struct NoLink;

impl PairingLink for NoLink {
    fn start(&self, _address: &str, _message: Vec<u8>) -> BoxFut<'_, Result<Vec<u8>, FedError>> {
        Box::pin(async { Err(FedError::Remote("nobody there".to_owned())) })
    }

    fn finish(
        &self,
        _address: &str,
        _initiator: ServerId,
        _message: Vec<u8>,
    ) -> BoxFut<'_, Result<(), FedError>> {
        Box::pin(async { Err(FedError::Remote("nobody there".to_owned())) })
    }
}

/// `anyway` is the way out from a server that is slow or hostile: it doesn't wait to take
/// anything back, and a second click doesn't run beside the first.
#[tokio::test(start_paused = true)]
async fn unpairing_anyway_does_not_wait_for_a_server_that_never_answers() {
    let (me, them) = (
        identity(1, NOW, &Suite::IMPLEMENTED),
        identity(2, NOW, &Suite::IMPLEMENTED),
    );
    let replica = Arc::new(Replica::new(MemoryStore::new(me.server), Arc::new(me)));
    replica.pin_peer(&them.descriptor, NOW).await.expect("pin");
    replica
        .federate(Owner::User(UserId::random()), vec![them.server])
        .await
        .expect("federate");
    let runner = Arc::new(PeerRunner::new(replica.clone(), Silent, "test".to_owned()));
    let pairings = Arc::new(Pairings::new(replica.clone(), Arc::new(NoLink)));
    let federation = Federation::new(replica.clone(), runner, pairings);

    let both = async {
        tokio::join!(
            federation.unpair(them.server, true),
            federation.unpair(them.server, true)
        )
    };
    let (first, second) = tokio::time::timeout(Duration::from_secs(30), both)
        .await
        .expect("it doesn't wait on the server");

    let report = first.expect("unpaired");
    assert!(!report.asked);
    assert!(report.detail.is_some());
    assert!(matches!(second, Err(FedError::Refused(_))), "{second:?}");
    let held = replica.store().get_peer(them.server).await.expect("read");
    assert!(held.is_none(), "{held:?}");
}
