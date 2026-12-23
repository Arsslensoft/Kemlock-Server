//! Work that goes on after a request has been answered: mail, and whatever must not show in the
//! time the answer took. The server waits for it before it stops.

use std::fmt::Display;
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
    /// went away) leaves the work running to its end, and an error nobody is left to take is
    /// logged under `name`. `None` when the work panicked.
    pub async fn finish<T, E>(
        &self,
        name: &'static str,
        work: impl Future<Output = Result<T, E>> + Send + 'static,
    ) -> Option<Result<T, E>>
    where
        T: Send + 'static,
        E: Display + Send + 'static,
    {
        let (done, answer) = tokio::sync::oneshot::channel();
        self.spawn(async move {
            // An answer that can't be sent, or is sent and never read, is dropped: it logs then.
            let _ = done.send(Untaken {
                name,
                answer: Some(work.await),
            });
        });
        answer
            .await
            .ok()
            .and_then(|mut untaken| untaken.answer.take())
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

/// An answer on its way to whoever waited for it: an error that never gets there is logged.
struct Untaken<T, E: Display> {
    name: &'static str,
    answer: Option<Result<T, E>>,
}

impl<T, E: Display> Drop for Untaken<T, E> {
    fn drop(&mut self) {
        if let Some(Err(error)) = &self.answer {
            tracing::error!(work = self.name, %error, "failed after its request went away");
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
                Ok::<_, String>(())
            }
        };
        // The wait is dropped once the work is under way, as a request is when its page closes.
        tokio::select! {
            _ = background.finish("work", work) => panic!("the work isn't done yet"),
            () = started.notified() => {}
        }
        go.notify_one();
        background.drain().await;
        assert!(done.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn the_answer_comes_back_to_whoever_waited() {
        let answered = Background::default()
            .finish("work", async { Ok::<_, String>(7) })
            .await;
        assert_eq!(answered, Some(Ok(7)));
    }

    /// Every event, as text.
    #[derive(Clone, Default)]
    struct Logs(Arc<Mutex<Vec<String>>>);

    struct Collect<'a>(&'a mut String);

    impl tracing::field::Visit for Collect<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            use std::fmt::Write;
            let _ = write!(self.0, " {}={:?}", field.name(), value);
        }
    }

    impl tracing::Subscriber for Logs {
        fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }
        fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
        fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
        fn event(&self, event: &tracing::Event<'_>) {
            let mut text = String::new();
            event.record(&mut Collect(&mut text));
            self.0.lock().expect("lock").push(text);
        }
        fn enter(&self, _: &tracing::span::Id) {}
        fn exit(&self, _: &tracing::span::Id) {}
    }

    #[tokio::test]
    async fn an_error_nobody_waits_for_is_logged_and_one_that_is_taken_is_not() {
        let logs = Logs::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let background = Background::default();

        let taken = background
            .finish("work", async { Err::<(), _>("told".to_owned()) })
            .await;
        assert_eq!(taken, Some(Err("told".to_owned())));
        assert!(logs.0.lock().expect("lock").is_empty());

        let (started, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let work = {
            let (started, go) = (started.clone(), go.clone());
            async move {
                started.notify_one();
                go.notified().await;
                Err::<(), _>("untold".to_owned())
            }
        };
        tokio::select! {
            _ = background.finish("work", work) => panic!("the work isn't done yet"),
            () = started.notified() => {}
        }
        go.notify_one();
        background.drain().await;
        let logged = logs.0.lock().expect("lock");
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("untold"), "{logged:?}");
    }
}
