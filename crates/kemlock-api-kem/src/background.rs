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

    /// [`spawn`](Self::spawn), and waits for what `work` answers. Dropping the wait (the caller
    /// went away) leaves the work running to its end. `None` when the work panicked.
    pub async fn finish<T: Send + 'static>(
        &self,
        work: impl Future<Output = T> + Send + 'static,
    ) -> Option<T> {
        let (done, answer) = tokio::sync::oneshot::channel();
        self.spawn(async move {
            // Nobody left to tell is no fault of the work's.
            let _ = done.send(work.await);
        });
        answer.await.ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::Notify;

    #[tokio::test]
    async fn work_that_nobody_waits_for_any_more_is_still_finished() {
        let background = Background::default();
        let (started, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let done = Arc::new(AtomicBool::new(false));
        let work = {
            let (started, go, done) = (started.clone(), go.clone(), done.clone());
            async move {
                started.notify_one();
                go.notified().await;
                done.store(true, Ordering::SeqCst);
            }
        };
        // The wait is dropped once the work is under way, as a request is when its page closes.
        tokio::select! {
            _ = background.finish(work) => panic!("the work isn't done yet"),
            () = started.notified() => {}
        }
        go.notify_one();
        background.drain().await;
        assert!(done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn the_answer_comes_back_to_whoever_waited() {
        assert_eq!(Background::default().finish(async { 7 }).await, Some(7));
    }
}
