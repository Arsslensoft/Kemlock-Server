//! The daily retention job over a real store: what has outlived its period goes, an account whose
//! deletion grace period ended is erased, and only one replica runs it at a time.

use kemlock_app::admin::AccountErasure;
use kemlock_app::notices::{Notice, Notices};
use kemlock_app::ports::{Event, UserRepo};
use kemlock_app::privacy::{AccountEraser, EraseAccount, PrivacyLog};
use kemlock_blob::ObjectBlobStore;
use kemlock_crypto::opaque::OpaqueServer;
use kemlock_crypto::seal::ServerSeal;
use kemlock_domain::{Email, KdfParams, Role, User, UserId};
use kemlock_notify::mail::{Branding, Mail, MailError, MailOutbox, Mailer};
use kemlock_server::adapters::ServerCrypto;
use kemlock_server::privacy::{RETENTION_LEASE, ServerFiles, retention_once};
use kemlock_store_sql::SqlStore;
use std::sync::{Arc, Mutex};
use time::macros::datetime;
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

fn account(email: &str) -> User {
    User {
        id: UserId::random(),
        email: Email::parse(email).expect("a valid email"),
        name: Some("Ada".to_owned()),
        role: Role::User,
        kdf: KdfParams::new_account([3; 16]),
        opaque_record: Some(vec![1; 192]),
        wrapped_root_key: vec![2; 100],
        public_bundle: vec![3; 500],
        bundle_signature: vec![4; 340],
        sealed_private_keys: vec![5; 800],
        key_version: 1,
        security_stamp: Uuid::new_v4(),
        created_at: datetime!(2026-01-02 03:04:05 UTC),
        updated_at: datetime!(2026-01-02 03:04:05 UTC),
    }
}

fn event(actor: UserId, at: OffsetDateTime) -> Event {
    Event {
        actor: Some(actor),
        device: None,
        action: "test.action",
        target: None,
        at,
    }
}

struct Rig {
    store: SqlStore,
    crypto: ServerCrypto,
    files: ServerFiles,
    _dir: tempfile::TempDir,
}

async fn rig() -> Rig {
    let dir = tempfile::tempdir().expect("a temp dir");
    Rig {
        store: SqlStore::connect("sqlite::memory:").await.expect("a store"),
        crypto: ServerCrypto::new(ServerSeal::new(&[7u8; 32]), OpaqueServer::generate()),
        files: ServerFiles::new(ObjectBlobStore::memory(), dir.path()),
        _dir: dir,
    }
}

#[tokio::test]
async fn old_events_go_and_an_account_past_its_grace_period_is_erased() {
    let rig = rig().await;
    let now = OffsetDateTime::now_utc();
    let ada = account("ada@example.org");
    let bob = account("bob@example.org");
    UserRepo::insert(&rig.store, &ada).await.expect("account");
    UserRepo::insert(&rig.store, &bob).await.expect("account");
    PrivacyLog::record_event(&rig.store, event(bob.id, now - Duration::days(400)), None)
        .await
        .expect("an old event");
    PrivacyLog::record_event(&rig.store, event(bob.id, now - Duration::days(10)), None)
        .await
        .expect("a recent event");
    // Ada asked to delete her account a week ago and the grace period ended yesterday; Bob's has
    // days to go.
    AccountEraser::schedule_erasure(
        &rig.store,
        ada.id,
        now - Duration::days(8),
        now - Duration::days(1),
    )
    .await
    .expect("scheduled");
    AccountEraser::schedule_erasure(
        &rig.store,
        bob.id,
        now - Duration::days(1),
        now + Duration::days(6),
    )
    .await
    .expect("scheduled");

    let report = retention_once(
        &rig.store,
        &rig.crypto,
        &rig.files,
        "me",
        &kemlock_app::notices::Notices::logging(),
    )
    .await
    .expect("the job runs")
    .expect("the lease was free");

    assert_eq!(report.events, 1, "{report:?}");
    assert_eq!(UserRepo::by_id(&rig.store, ada.id).await, Ok(None));
    assert!(
        UserRepo::by_id(&rig.store, bob.id)
            .await
            .expect("a read")
            .is_some(),
        "Bob's grace period isn't over"
    );
    let events = PrivacyLog::events_of(&rig.store, bob.id)
        .await
        .expect("events");
    assert_eq!(events.len(), 1, "only the recent one is left");
}

#[tokio::test]
async fn only_the_replica_holding_the_lease_runs_the_job() {
    let rig = rig().await;
    assert_eq!(
        rig.store
            .try_lease(RETENTION_LEASE, "another replica", time::Duration::hours(1))
            .await,
        Ok(true)
    );

    let skipped = retention_once(
        &rig.store,
        &rig.crypto,
        &rig.files,
        "me",
        &kemlock_app::notices::Notices::logging(),
    )
    .await
    .expect("no error");
    assert!(skipped.is_none());

    rig.store
        .release_lease(RETENTION_LEASE, "another replica")
        .await
        .expect("released");
    assert!(
        retention_once(
            &rig.store,
            &rig.crypto,
            &rig.files,
            "me",
            &kemlock_app::notices::Notices::logging()
        )
        .await
        .expect("no error")
        .is_some()
    );
    // And it gave the lease back.
    assert_eq!(
        rig.store
            .try_lease(RETENTION_LEASE, "next", time::Duration::hours(1))
            .await,
        Ok(true)
    );
}

#[tokio::test]
async fn the_job_keeps_events_for_as_long_as_the_console_says_and_follows_a_change() {
    use kemlock_app::admin::{Change, NoEnv, Settings};
    use kemlock_server::live::{Layered, SettingsWatch};
    use std::collections::BTreeMap;

    let rig = rig().await;
    let now = OffsetDateTime::now_utc();
    let ada = account("ada@example.org");
    UserRepo::insert(&rig.store, &ada).await.expect("account");
    for days in [10, 100, 400] {
        PrivacyLog::record_event(&rig.store, event(ada.id, now - Duration::days(days)), None)
            .await
            .expect("an event");
    }

    // The console saves 90 days; the job is the one retention job, with no setting of its own.
    let console = Settings {
        repo: rig.store.clone(),
        seal: rig.crypto.clone(),
        env: NoEnv,
    };
    let change =
        |days: &str| BTreeMap::from([("event_log_days".to_owned(), Change::Set(days.to_owned()))]);
    console.apply(&change("90")).await.expect("saved");
    let watch = SettingsWatch::start(
        rig.store.clone(),
        rig.crypto.clone(),
        Layered::new(|_| None, BTreeMap::new()),
    )
    .await
    .expect("the settings are read");
    watch.overlay_retention(&rig.store);

    let report = retention_once(
        &rig.store,
        &rig.crypto,
        &rig.files,
        "me",
        &kemlock_app::notices::Notices::logging(),
    )
    .await
    .expect("the job runs")
    .expect("the lease was free");
    assert_eq!(
        report.events, 2,
        "the 100 and 400 day old events: {report:?}"
    );
    let left = PrivacyLog::events_of(&rig.store, ada.id)
        .await
        .expect("events");
    assert_eq!(left.len(), 1);

    // A longer period saved later applies to the next run, which finds nothing more to delete.
    console.apply(&change("2555")).await.expect("saved");
    assert!(watch.refresh().await.expect("reads"));
    let report = retention_once(
        &rig.store,
        &rig.crypto,
        &rig.files,
        "me",
        &kemlock_app::notices::Notices::logging(),
    )
    .await
    .expect("the job runs")
    .expect("the lease was free");
    assert_eq!(report.events, 0, "{report:?}");
}

/// A mail server that keeps who it was asked to write to and what about, or refuses everything.
#[derive(Clone, Default)]
struct Post {
    sent: Arc<Mutex<Vec<(String, String)>>>,
    refuses: bool,
}

impl Mailer for Post {
    fn send(&self, mail: Mail) -> kemlock_app::notices::BoxFuture<'_, Result<(), MailError>> {
        Box::pin(async move {
            if self.refuses {
                return Err(MailError::Transport("550 no".to_owned()));
            }
            self.sent
                .lock()
                .expect("the lock")
                .push((mail.to, mail.subject));
            Ok(())
        })
    }
}

impl Post {
    fn notices(&self) -> Notices {
        MailOutbox::new(
            Arc::new(self.clone()),
            Branding::new("https://vault.example.org"),
        )
        .into_notices()
    }

    fn recipients(&self) -> Vec<String> {
        let sent = self.sent.lock().expect("the lock");
        sent.iter().map(|(to, _)| to.clone()).collect()
    }
}

/// The erasure the admin console holds.
fn console_erasure(rig: &Rig, notices: Notices) -> Arc<dyn AccountErasure> {
    Arc::new(EraseAccount {
        users: rig.store.clone(),
        eraser: rig.store.clone(),
        files: rig.files.clone(),
        settings: rig.store.clone(),
        log: rig.store.clone(),
        env: rig.crypto.clone(),
        notices,
    })
}

#[tokio::test]
async fn the_end_of_the_grace_period_and_an_admins_deletion_mail_the_address() {
    let rig = rig().await;
    let now = OffsetDateTime::now_utc();
    let ada = account("ada@example.org");
    let bob = account("bob@example.org");
    UserRepo::insert(&rig.store, &ada).await.expect("account");
    UserRepo::insert(&rig.store, &bob).await.expect("account");
    AccountEraser::schedule_erasure(
        &rig.store,
        ada.id,
        now - Duration::days(8),
        now - Duration::days(1),
    )
    .await
    .expect("scheduled");
    let post = Post::default();

    retention_once(&rig.store, &rig.crypto, &rig.files, "me", &post.notices())
        .await
        .expect("the job runs")
        .expect("the lease was free");
    assert_eq!(post.recipients(), ["ada@example.org"]);

    console_erasure(&rig, post.notices())
        .erase(bob.id, UserId::random())
        .await
        .expect("erased");
    assert_eq!(post.recipients(), ["ada@example.org", "bob@example.org"]);
    let about = post.sent.lock().expect("the lock")[1].1.clone();
    assert!(about.to_lowercase().contains("deleted"), "{about}");
}

#[tokio::test]
async fn a_mail_server_that_refuses_leaves_the_erasure_whole() {
    let rig = rig().await;
    let ada = account("ada@example.org");
    UserRepo::insert(&rig.store, &ada).await.expect("account");
    let post = Post {
        refuses: true,
        ..Post::default()
    };

    console_erasure(&rig, post.notices())
        .erase(ada.id, UserId::random())
        .await
        .expect("the erasure works");

    assert_eq!(UserRepo::by_id(&rig.store, ada.id).await, Ok(None));
}
