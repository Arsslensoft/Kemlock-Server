//! Snapshots and restores: every table goes out as plain rows and comes back, between databases
//! of any kind, and a table the backup doesn't know about stops a snapshot instead of going
//! missing from it.

mod common;

use common::{MADE_AT, device, draft, external, file, file_url, memory, put, unique_email, user};
use kemlock_app::ports::{DeviceRepo, ItemStore, StoreError, UserRepo};
use kemlock_app::privacy::{NewSignIn, PrivacyLog, PrivacySettings};
use kemlock_domain::privacy::{Retention, SignInOutcome};
use kemlock_domain::{ItemId, Owner, ServerId};
use kemlock_federation::relay::{LearnedKey, OriginKeys};
use kemlock_store_sql::{Snapshot, SnapshotTable, SqlStore};
use std::net::IpAddr;

/// Gives a store some of everything the tests look for.
async fn populate(store: &SqlStore) -> (kemlock_domain::User, ItemId) {
    let account = user(&unique_email("backup"));
    UserRepo::insert(store, &account).await.expect("account");
    DeviceRepo::upsert(store, &device(account.id, "Pixel", MADE_AT))
        .await
        .expect("device");
    let id = ItemId::random();
    put(store, draft(id, Owner::User(account.id), None, 1)).await;
    put(
        store,
        draft(ItemId::random(), Owner::User(account.id), None, 1),
    )
    .await;
    PrivacySettings::save_retention(
        store,
        &Retention {
            backup_days: 45,
            ..Retention::default()
        },
    )
    .await
    .expect("settings");
    let from: IpAddr = "203.0.113.5".parse().expect("ip");
    PrivacyLog::record_sign_in(
        store,
        NewSignIn {
            user: Some(account.id),
            device: None,
            method: "password",
            outcome: SignInOutcome::Success,
            at: MADE_AT,
            ip: Some(from),
        },
    )
    .await
    .expect("sign-in");
    (account, id)
}

fn rows_of(snapshot: &Snapshot, table: &str) -> u64 {
    snapshot
        .tables
        .iter()
        .find(|t| t.name == table)
        .unwrap_or_else(|| panic!("the snapshot has {table}"))
        .rows
}

#[tokio::test]
async fn a_snapshot_counts_its_rows_and_restores_into_another_database() {
    let source = memory().await;
    let (account, item) = populate(&source).await;
    let dir = tempfile::tempdir().expect("a temp dir");

    let snapshot = source.snapshot_to(dir.path()).await.expect("the snapshot");

    assert_eq!(snapshot.database, "sqlite");
    assert_eq!(rows_of(&snapshot, "users"), 1);
    assert_eq!(rows_of(&snapshot, "devices"), 1);
    assert_eq!(rows_of(&snapshot, "items"), 2);
    assert_eq!(rows_of(&snapshot, "sign_in_log"), 1);
    assert_eq!(rows_of(&snapshot, "settings"), 1);
    assert!(
        snapshot.migrations.iter().any(|m| m.ends_with("_privacy")),
        "{:?}",
        snapshot.migrations
    );
    assert!(dir.path().join("users.jsonl").exists());
    // The counts are the database's own.
    let counts = source.row_counts().await.expect("counts");
    for table in &snapshot.tables {
        let live = counts
            .iter()
            .find(|(name, _)| *name == table.name)
            .map(|(_, n)| *n);
        assert_eq!(live, Some(table.rows), "{}", table.name);
    }

    // Into a database that already holds rows of its own: they are replaced.
    let target = memory().await;
    let stranger = user(&unique_email("stranger"));
    UserRepo::insert(&target, &stranger)
        .await
        .expect("a stranger");
    target
        .restore_from(dir.path(), &snapshot.tables)
        .await
        .expect("the restore works");

    assert_eq!(
        UserRepo::by_id(&target, account.id).await.expect("a read"),
        Some(account.clone()),
        "the account comes back as it was, blobs and times included"
    );
    assert_eq!(
        UserRepo::by_id(&target, stranger.id).await,
        Ok(None),
        "what was there is replaced"
    );
    let restored = ItemStore::get(&target, item)
        .await
        .expect("a read")
        .expect("the item");
    let original = ItemStore::get(&source, item)
        .await
        .expect("a read")
        .expect("the item");
    assert_eq!(restored, original);
    assert_eq!(
        DeviceRepo::list(&target, account.id)
            .await
            .expect("devices")
            .len(),
        1
    );
    assert_eq!(
        PrivacySettings::retention(&target)
            .await
            .map(|r| r.backup_days),
        Ok(45)
    );
    assert_eq!(
        target.row_counts().await.expect("counts"),
        source.row_counts().await.expect("counts")
    );

    // Restoring again changes nothing.
    target
        .restore_from(dir.path(), &snapshot.tables)
        .await
        .expect("a second restore");
    assert_eq!(
        target.row_counts().await.expect("counts"),
        source.row_counts().await.expect("counts")
    );
}

#[tokio::test]
async fn a_restore_that_finds_the_files_wrong_changes_nothing() {
    let source = memory().await;
    populate(&source).await;
    let dir = tempfile::tempdir().expect("a temp dir");
    let snapshot = source.snapshot_to(dir.path()).await.expect("the snapshot");

    let target = memory().await;
    let (kept, _) = populate(&target).await;

    // A row goes missing from the items file: the manifest's count no longer matches.
    let path = dir.path().join("items.jsonl");
    let text = std::fs::read_to_string(&path).expect("the file");
    let mut lines: Vec<&str> = text.lines().collect();
    lines.pop();
    std::fs::write(&path, lines.join("\n") + "\n").expect("rewritten");

    let refused = target.restore_from(dir.path(), &snapshot.tables).await;
    assert!(
        matches!(refused, Err(StoreError::Backend(_))),
        "{refused:?}"
    );
    assert!(
        UserRepo::by_id(&target, kept.id)
            .await
            .expect("a read")
            .is_some(),
        "the transaction rolled back: the target is as it was"
    );
}

#[tokio::test]
async fn a_table_the_backup_does_not_know_stops_the_snapshot() {
    let (store, dir) = file().await;
    let url = file_url(&dir.path().join("kemlock.db"));
    let raw = sea_orm::Database::connect(&url)
        .await
        .expect("a raw connection");
    sea_orm::ConnectionTrait::execute_unprepared(&raw, "CREATE TABLE mystery (x INTEGER)")
        .await
        .expect("a table");
    raw.close().await.expect("closed");

    let out = tempfile::tempdir().expect("a temp dir");
    let refused = store.snapshot_to(out.path()).await;
    match refused {
        Err(StoreError::Backend(message)) => {
            assert!(message.contains("mystery"), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
async fn a_snapshot_of_a_file_database_works_while_it_is_open_for_writing() {
    let (store, dir) = file().await;
    populate(&store).await;
    let out = tempfile::tempdir().expect("a temp dir");
    let snapshot = store.snapshot_to(out.path()).await.expect("the snapshot");
    assert_eq!(rows_of(&snapshot, "users"), 1);
    // The database keeps taking writes after.
    populate(&store).await;
    assert_eq!(
        rows_of(
            &store.snapshot_to(out.path()).await.expect("again"),
            "users"
        ),
        2
    );
    drop(dir);
}

#[tokio::test]
async fn a_postgresql_or_mysql_snapshot_restores_into_sqlite() {
    for var in ["KEMLOCK_TEST_POSTGRES_URL", "KEMLOCK_TEST_MYSQL_URL"] {
        let Some(source) = external(var).await else {
            continue;
        };
        populate(&source).await;
        let dir = tempfile::tempdir().expect("a temp dir");
        let snapshot = source.snapshot_to(dir.path()).await.expect("the snapshot");
        assert_ne!(snapshot.database, "sqlite");
        // Reading is all that is done to the shared database; the rows go into a private one.
        let target = memory().await;
        target
            .restore_from(dir.path(), &snapshot.tables)
            .await
            .expect("the restore works");
        let counts = target.row_counts().await.expect("counts");
        for table in &snapshot.tables {
            let n = counts
                .iter()
                .find(|(name, _)| *name == table.name)
                .map(|(_, n)| *n);
            assert_eq!(n, Some(table.rows), "{var} {}", table.name);
        }
    }
}

/// A key kept for a server that was unpaired has no visit to come back from.
#[tokio::test]
async fn learned_keys_are_restored_and_an_old_shape_of_them_is_passed_over() {
    let source = memory().await;
    populate(&source).await;
    source
        .put_learned_key(&LearnedKey {
            vault: Owner::User(kemlock_domain::UserId::random()),
            server: ServerId::random(),
            key: vec![1; 1984],
            via: ServerId::random(),
            learned_at: 1_800_000_000,
        })
        .await
        .expect("kept");
    let dir = tempfile::tempdir().expect("a temp dir");
    let mut snapshot = source.snapshot_to(dir.path()).await.expect("the snapshot");
    let target = memory().await;
    target
        .restore_and_mark(dir.path(), &snapshot.tables)
        .await
        .expect("restored");
    assert_eq!(
        target.learned_keys().await.expect("keys"),
        source.learned_keys().await.expect("keys")
    );
    assert!(target.restore_unfinished().await.expect("read"));
    target.finish_restore().await.expect("finished");
    assert!(!target.restore_unfinished().await.expect("read"));

    // A snapshot made before the table named a vault lists it, with rows this schema can't take.
    std::fs::write(
        dir.path().join("learned_keys.jsonl"),
        "{\"table\":\"learned_keys\",\"columns\":[\"server\",\"identity_key\",\"via\",\"learned_at\"]}\n\
         [\"00000000-0000-4000-8000-000000000001\",\"AQID\",\"00000000-0000-4000-8000-000000000002\",1]\n",
    )
    .expect("an old file");
    snapshot.tables.retain(|t| t.name != "learned_keys");
    snapshot.tables.push(SnapshotTable {
        name: "learned_keys".to_owned(),
        columns: ["server", "identity_key", "via", "learned_at"]
            .map(str::to_owned)
            .to_vec(),
        rows: 1,
    });

    let target = memory().await;
    target
        .restore_from(dir.path(), &snapshot.tables)
        .await
        .expect("the restore passes over the old rows");
    assert!(target.learned_keys().await.expect("keys").is_empty());
}

#[tokio::test]
async fn a_restored_database_is_marked_and_gives_no_sequence_number_twice() {
    let store = memory().await;
    let account = user(&unique_email("restored"));
    UserRepo::insert(&store, &account).await.expect("account");
    let owner = Owner::User(account.id);
    let before = put(&store, draft(ItemId::random(), owner, None, 1)).await;
    assert_eq!(store.restore_mark().await, Ok(None));

    store.mark_restored().await.expect("marked");
    let first = store.restore_mark().await.expect("read").expect("a mark");
    let after = put(&store, draft(ItemId::random(), owner, None, 1)).await;
    assert!(after.change.seq > before.change.seq + 1_000_000);

    store.mark_restored().await.expect("marked again");
    assert_ne!(store.restore_mark().await, Ok(Some(first)));
}

#[tokio::test]
async fn a_table_of_many_pages_is_written_whole_and_each_row_once() {
    let source = memory().await;
    let account = user(&unique_email("pages"));
    UserRepo::insert(&source, &account).await.expect("account");
    for _ in 0..230 {
        put(
            &source,
            draft(ItemId::random(), Owner::User(account.id), None, 1),
        )
        .await;
    }
    let dir = tempfile::tempdir().expect("a temp dir");

    let snapshot = source.snapshot_to(dir.path()).await.expect("the snapshot");

    for table in ["items", "changes"] {
        assert_eq!(rows_of(&snapshot, table), 230, "{table}");
        let written =
            std::fs::read_to_string(dir.path().join(format!("{table}.jsonl"))).expect("the file");
        let rows: std::collections::BTreeSet<&str> = written.lines().skip(1).collect();
        assert_eq!(rows.len(), 230, "{table}");
    }
}
