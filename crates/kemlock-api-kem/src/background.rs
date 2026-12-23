//! Work that goes on after a request has been answered: mail, and whatever must not show in the
//! time the answer took. The server waits for it before it stops.

use std::future::Future;
use std::sync::{Mutex, PoisonError};
use tokio::task::JoinSet;

#[derive(Debug, Default)]
pub struct Background(Mutex<JoinSet<()>>);

impl Background {
    pub fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        let mut tasks = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        // The finished ones go, so the set holds only what is still running.
        while tasks.try_join_next().is_some() {}
        tasks.spawn(work);
    }

    /// Waits until everything spawned has finished. Dropping the wait (a time limit) stops what
    /// was still running.
    pub async fn drain(&self) {
        loop {
            let mut running =
                std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
            if running.is_empty() {
                return;
            }
            while running.join_next().await.is_some() {}
        }
    }
}
