//! The inserts that pass over a row already there. MySQL writes such a clause differently from
//! the others, and answers it differently, so each runs on every backend that is available, as
//! `passkeys.rs` does.

mod common;

use common::{external, file, memory, unique_email, user};
use kemlock_app::files::AttachmentRepo;
use kemlock_app::ports::{ServerInfo, UserRepo};
use kemlock_app::privacy::AccountEraser;
use kemlock_app::two_step::RecoveryCodeRepo;
use kemlock_domain::{Attachment, AttachmentId, AttachmentStatus, BlobId, ItemId, Owner, ServerId};
use kemlock_federation::extra::{ErasureOutbox, FedAdminRepo};
use kemlock_federation::home::VaultFederation;
use kemlock_federation::ports::{Peer, PeerRepo, PeerState, VaultRepo};
use kemlock_store_sql::SqlStore;
use time::macros::datetime;

const T0: time::OffsetDateTime = datetime!(2026-12-22 10:00:00 UTC);

/// The first answer of an insert-if-absent is `true`, the next `false` with nothing changed.
async fn a_recovery_code_is_stored_once(store: &SqlStore) {
    let account = user(&unique_email("code"));
    UserRepo::insert(store, &account).await.expect("account");
    assert_eq!(
        store
            .put_recovery_code_if_absent(account.id, b"first", T0)
            .await,
        Ok(true)
    );
    assert_eq!(
        store
            .put_recovery_code_if_absent(account.id, b"second", T0)
            .await,
        Ok(false)
    );
    assert_eq!(
        store.recovery_code(account.id).await,
        Ok(Some(b"first".to_vec()))
    );
}

/// An erasure queues its files, marks the owner gone and owes the replicas the news.
async fn an_erasure_with_files_and_replicas_is_carried_out(store: &SqlStore) {
    let me = ServerInfo::server_id(store);
    let account = user(&unique_email("erase"));
    UserRepo::insert(store, &account).await.expect("account");
    let owner = Owner::User(account.id);
    let attachment = Attachment {
        id: AttachmentId::random(),
        item: ItemId::random(),
        owner,
        blob: BlobId::random(),
        size: 10,
        status: AttachmentStatus::Pending,
        created_at: T0,
    };
    AttachmentRepo::add(store, &attachment)
        .await
        .expect("added");
    let peer = ServerId::random();
    store
        .put_vault(&VaultFederation::federated(owner, me, vec![peer]))
        .await
        .expect("settings");

    AccountEraser::erase_user(store, &account)
        .await
        .expect("the erasure works");

    assert!(
        AccountEraser::queued_blobs(store)
            .await
            .expect("queue")
            .contains(&attachment.blob)
    );
    assert_eq!(
        store.pending_erasures(peer).await.expect("pending").len(),
        1
    );
}

async fn an_address_is_trusted_once(store: &SqlStore) {
    let id = ServerId::random();
    store
        .insert_peer(&Peer {
            id,
            operator: "Other".to_owned(),
            identity_key: id.0.as_bytes().to_vec(),
            addresses: vec!["https://other.example.org".to_owned()],
            suites: Vec::new(),
            state: PeerState::Paired,
            paired_at: 1_800_000_000,
            last_seen: None,
        })
        .await
        .expect("a peer");
    let address = vec!["https://other.example.org".to_owned()];
    store.trust_addresses(id, &address).await.expect("trusted");
    store.trust_addresses(id, &address).await.expect("again");
    assert_eq!(store.trusted_addresses(id).await, Ok(address));
}

async fn run_all(store: &SqlStore) {
    a_recovery_code_is_stored_once(store).await;
    an_erasure_with_files_and_replicas_is_carried_out(store).await;
    an_address_is_trusted_once(store).await;
}

#[tokio::test]
async fn sqlite_in_memory() {
    run_all(&memory().await).await;
}

#[tokio::test]
async fn sqlite_in_a_file() {
    let (store, _dir) = file().await;
    run_all(&store).await;
}

#[tokio::test]
async fn postgres_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_POSTGRES_URL").await {
        run_all(&store).await;
    }
}

#[tokio::test]
async fn mysql_when_configured() {
    if let Some(store) = external("KEMLOCK_TEST_MYSQL_URL").await {
        run_all(&store).await;
    }
}

/// MySQL has no `ON CONFLICT DO NOTHING`: `do_nothing()` is written for it as a statement it
/// can't parse. `do_nothing_on(<key columns>)` is the form all three take. This holds without a
/// MySQL server to hand.
#[test]
fn no_insert_uses_the_form_mysql_cannot_parse() {
    fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("a folder of sources") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if std::fs::read_to_string(&path)
                .is_ok_and(|text| text.contains(".do_nothing()"))
            {
                found.push(path.display().to_string());
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    assert!(found.is_empty(), "{found:?}");
}
