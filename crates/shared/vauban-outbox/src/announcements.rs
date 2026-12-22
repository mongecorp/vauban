//! Tells every process that listens which digest a delivery was just settled about. An announcement
//! carries no result: it only says when to read the recorded state again.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use sqlx::PgConnection;
use sqlx::postgres::PgListener;
use tokio::sync::watch;

use crate::OutboxError;

/// The channel announcements are sent on, each a digest.
pub const ANNOUNCED: &str = "outbox_settled";

const FIRST_BACKOFF: Duration = Duration::from_secs(1);
const LONGEST_BACKOFF: Duration = Duration::from_secs(30);

/// Announces, once the caller's transaction commits, the digest `payload` names, if it names one.
pub(crate) async fn announce(
    transaction: &mut PgConnection,
    payload: &Value,
) -> Result<(), OutboxError> {
    let Some(digest) = payload.get("digest").and_then(Value::as_str) else {
        return Ok(());
    };
    sqlx::query!("SELECT pg_notify($1, $2)", ANNOUNCED, digest)
        .execute(transaction)
        .await?;
    Ok(())
}

/// The digests somebody waits on in this process, each woken by the announcements about it.
#[derive(Default)]
pub struct Announcements {
    waited_on: Mutex<HashMap<String, watch::Sender<()>>>,
}

impl Announcements {
    /// What is announced about `digest` from now on. Read the recorded state after asking for
    /// this, not before, and nothing announced in between is missed.
    pub fn about(self: &Arc<Self>, digest: &str) -> Announced {
        let woken = self
            .waited_on()
            .entry(digest.to_owned())
            .or_insert_with(|| watch::Sender::new(()))
            .subscribe();
        Announced {
            announcements: Arc::clone(self),
            digest: digest.to_owned(),
            woken: Some(woken),
        }
    }

    /// Hears announcements on a connection of its own until `stopping` completes, opening it again
    /// whenever it is lost. Everyone waiting looks again each time it listens anew.
    pub async fn listen_until(&self, database_url: &str, stopping: impl Future<Output = ()>) {
        tokio::select! {
            () = stopping => {}
            () = self.listen(database_url) => {}
        }
    }

    async fn listen(&self, database_url: &str) {
        let mut backoff = FIRST_BACKOFF;
        loop {
            let lost = match listening(database_url).await {
                Ok(listener) => {
                    backoff = FIRST_BACKOFF;
                    self.hear(listener).await
                }
                Err(error) => error,
            };
            tracing::warn!(error = %lost, retry_in = ?backoff, "announcements cannot be heard");
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(LONGEST_BACKOFF);
        }
    }

    /// Passes on what `listener` hears until it can no longer be reconnected, which it answers.
    async fn hear(&self, mut listener: PgListener) -> sqlx::Error {
        self.listens_anew();
        loop {
            match listener.try_recv().await {
                Ok(Some(announced)) => self.wake(announced.payload()),
                Ok(None) => self.listens_anew(),
                Err(error) => return error,
            }
        }
    }

    fn listens_anew(&self) {
        tracing::info!("listening to announcements");
        self.wake_everyone();
    }

    fn wake(&self, digest: &str) {
        if let Some(waiting) = self.waited_on().get(digest) {
            waiting.send_replace(());
        }
    }

    fn wake_everyone(&self) {
        for waiting in self.waited_on().values() {
            waiting.send_replace(());
        }
    }

    fn waited_on(&self) -> MutexGuard<'_, HashMap<String, watch::Sender<()>>> {
        self.waited_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

async fn listening(database_url: &str) -> Result<PgListener, sqlx::Error> {
    let mut listener = PgListener::connect(database_url).await?;
    listener.listen(ANNOUNCED).await?;
    Ok(listener)
}

/// What is announced about one digest, for as long as this is held.
pub struct Announced {
    announcements: Arc<Announcements>,
    digest: String,
    woken: Option<watch::Receiver<()>>,
}

impl Announced {
    /// Completes when the recorded state is worth reading again: a delivery about the digest was
    /// settled since the last look, or announcements may have been missed.
    pub async fn look(&mut self) {
        let woken = self.woken.as_mut().expect("held until this is dropped");
        woken
            .changed()
            .await
            .expect("a digest waited on keeps its sender");
    }
}

impl Drop for Announced {
    fn drop(&mut self) {
        let mut waited_on = self.announcements.waited_on();
        drop(self.woken.take());
        if waited_on
            .get(&self.digest)
            .is_some_and(|waiting| waiting.receiver_count() == 0)
        {
            waited_on.remove(&self.digest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forgets_a_digest_once_nobody_waits_on_it_any_more() {
        let announcements = Arc::new(Announcements::default());
        let (one, two) = (
            announcements.about("sha256:1"),
            announcements.about("sha256:1"),
        );

        drop(one);
        let while_one_waits = announcements.waited_on().len();
        drop(two);

        assert_eq!((while_one_waits, announcements.waited_on().len()), (1, 0));
    }
}
