//! The turns packuments are assembled in, and who waits for each. One turn answers every request
//! that was waiting for the same packument; one that comes once it began waits for another, so
//! that nobody is answered from before they asked.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::{OnceCell, Semaphore};
use vauban_identity_contract::Caller;

use crate::domain::PackageName;

/// How many packuments are assembled at once: each holds its whole document in memory.
const ASSEMBLED_AT_ONCE: usize = 2;

/// All that a packument depends on beyond the versions it is assembled from: two requests alike in
/// it are answered the same.
#[derive(PartialEq)]
pub struct AskedPackument {
    pub package: PackageName,
    /// Where its tarballs are addressed, which names its repository.
    pub tarballs: String,
    pub caller: Caller,
    pub is_abbreviated: bool,
    pub tags: BTreeMap<String, String>,
}

pub struct PackumentTurns<Answer> {
    places: Semaphore,
    waited_for: Mutex<Vec<(AskedPackument, Weak<OnceCell<Answer>>)>>,
}

impl<Answer> Default for PackumentTurns<Answer> {
    fn default() -> Self {
        Self {
            places: Semaphore::new(ASSEMBLED_AT_ONCE),
            waited_for: Mutex::default(),
        }
    }
}

impl<Answer: Clone> PackumentTurns<Answer> {
    /// What `assemble` answers, or what it answered another request waiting for the same packument.
    /// A request that leaves hands its turn to the others.
    pub async fn answer(
        &self,
        asked: AskedPackument,
        assemble: impl Future<Output = Answer>,
    ) -> Answer {
        let turn = self.turn_for(asked);
        let answer = turn.get_or_init(|| async {
            let _place = self.places.acquire().await;
            self.begin(&turn);
            assemble.await
        });
        answer.await.clone()
    }

    /// The turn requests already wait in for what is `asked`, else one of its own.
    fn turn_for(&self, asked: AskedPackument) -> Arc<OnceCell<Answer>> {
        let mut waited_for = self
            .waited_for
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        waited_for.retain(|(_, turn)| turn.strong_count() > 0);
        let waiting = waited_for.iter().find(|(other, _)| *other == asked);
        if let Some(turn) = waiting.and_then(|(_, turn)| turn.upgrade()) {
            return turn;
        }
        let turn = Arc::default();
        waited_for.push((asked, Arc::downgrade(&turn)));
        turn
    }

    /// Lets no more request join `turn`.
    fn begin(&self, turn: &Arc<OnceCell<Answer>>) {
        self.waited_for
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|(_, other)| !std::ptr::eq(other.as_ptr(), Arc::as_ptr(turn)));
    }
}
