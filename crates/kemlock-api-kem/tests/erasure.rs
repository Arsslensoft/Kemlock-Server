//! The console's "Delete user" goes through `Api::erasing_to_its_end`: closing the console must
//! not stop an erasure that is under way.

mod common;

use common::*;
use kemlock_app::admin::{AccountErasure, AdminError};
use kemlock_app::notices::BoxFuture;
use kemlock_domain::UserId;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::Notify;

/// An erasure that stands still until it is let go, and then answers `answer`.
struct Held {
    started: Notify,
    go: Notify,
    finished: AtomicBool,
    answer: Result<(), AdminError>,
}

impl Held {
    fn answering(answer: Result<(), AdminError>) -> Arc<Held> {
        Arc::new(Held {
            started: Notify::new(),
            go: Notify::new(),
            finished: AtomicBool::new(false),
            answer,
        })
    }
}

impl AccountErasure for Held {
    fn erase(&self, _user: UserId, _admin: UserId) -> BoxFuture<'_, Result<(), AdminError>> {
        Box::pin(async move {
            self.started.notify_one();
            self.go.notified().await;
            self.finished.store(true, Ordering::SeqCst);
            self.answer.clone()
        })
    }
}

#[tokio::test]
async fn an_erasure_goes_on_after_the_console_stops_waiting() {
    let app = App::new(false);
    let held = Held::answering(Ok(()));
    let erasure = app.api.erasing_to_its_end(held.clone());
    // The wait is dropped once the erasure is under way, as a request is when its page closes.
    tokio::select! {
        _ = erasure.erase(UserId::random(), UserId::random()) => panic!("it isn't done yet"),
        () = held.started.notified() => {}
    }
    held.go.notify_one();
    app.api.background.drain().await;
    assert!(held.finished.load(Ordering::SeqCst));
}

#[tokio::test]
async fn the_console_is_told_how_the_erasure_ended() {
    let app = App::new(false);
    let held = Held::answering(Err(AdminError::NotFound));
    let erasure = app.api.erasing_to_its_end(held.clone());
    held.go.notify_one();
    assert_eq!(
        erasure.erase(UserId::random(), UserId::random()).await,
        Err(AdminError::NotFound)
    );
}
