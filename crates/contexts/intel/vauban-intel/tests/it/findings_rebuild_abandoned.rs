//! A rebuild of the findings that does not end leaves nothing beside the findings in use.

use std::sync::Mutex;

use vauban_composition::contract::{ComponentsNamed, NamedComponent, PackageName, ReadModelError};
use vauban_intel::application::port::{
    AffectedVersion, FiledRange, FindingsRebuilds, MatchingError, MatchingTurns, PackageKey,
    RangesInOrder, RoomToRebuild,
};
use vauban_intel::application::rebuild_findings;

/// A rebuild asked for, failing at the step named: the steps taken, in order.
struct FailingAt {
    step: &'static str,
    taken: Mutex<Vec<&'static str>>,
}

impl FailingAt {
    fn step(step: &'static str) -> Self {
        Self {
            step,
            taken: Mutex::default(),
        }
    }

    fn take(&self, step: &'static str) -> Result<(), MatchingError> {
        self.taken.lock().expect("not poisoned").push(step);
        if step == self.step {
            return Err(MatchingError::Unavailable(format!("{step} failed").into()));
        }
        Ok(())
    }

    /// Why the rebuild failed, and the steps it took.
    async fn rebuilt(self) -> (Option<String>, Vec<&'static str>) {
        let failure = rebuild_findings(&self, &self, &self, &self, &self)
            .await
            .err();
        let taken = self.taken.into_inner().expect("not poisoned");
        (failure.map(|failure| failure.to_string()), taken)
    }
}

impl FindingsRebuilds for FailingAt {
    async fn requested(&self) -> Result<Option<i64>, MatchingError> {
        Ok(Some(1))
    }
    async fn abandon(&self) -> Result<(), MatchingError> {
        self.take("abandon")
    }
    async fn begin(&self) -> Result<(), MatchingError> {
        self.take("begin")
    }
    async fn keep(&self, _: &[AffectedVersion]) -> Result<usize, MatchingError> {
        unreachable!("no range is filed")
    }
    async fn swap(&self, _: i64) -> Result<(), MatchingError> {
        self.take("swap")
    }
}

impl RangesInOrder for FailingAt {
    async fn following(
        &self,
        _: Option<&PackageKey>,
        _: i64,
    ) -> Result<Vec<FiledRange>, MatchingError> {
        self.take("read").map(|()| Vec::new())
    }
}

impl ComponentsNamed for FailingAt {
    async fn components_named(
        &self,
        _: &[PackageName],
    ) -> Result<Vec<NamedComponent>, ReadModelError> {
        unreachable!("no range is filed")
    }
}

impl MatchingTurns for FailingAt {
    type Turn = ();
    async fn shared(&self) -> Result<(), MatchingError> {
        unreachable!("a rebuild takes its turn alone")
    }
    async fn exclusive(&self) -> Result<(), MatchingError> {
        Ok(())
    }
}

impl RoomToRebuild for FailingAt {
    async fn check(&self) -> Result<(), MatchingError> {
        self.take("check the room")
    }
}

fn unavailable(step: &str) -> Option<String> {
    Some(format!(
        "the advisories or findings are unavailable: {step} failed"
    ))
}

#[tokio::test]
async fn a_rebuild_that_fails_on_the_way_leaves_nothing_and_says_why() {
    let (failure, taken) = FailingAt::step("read").rebuilt().await;

    assert_eq!(failure, unavailable("read"));
    assert_eq!(
        taken,
        ["abandon", "check the room", "begin", "read", "abandon"]
    );
}

#[tokio::test]
async fn a_rebuild_that_cannot_be_put_in_use_leaves_nothing_and_says_why() {
    let (failure, taken) = FailingAt::step("swap").rebuilt().await;

    assert_eq!(failure, unavailable("swap"));
    assert_eq!(
        taken,
        [
            "abandon",
            "check the room",
            "begin",
            "read",
            "swap",
            "abandon"
        ]
    );
}

#[tokio::test]
async fn a_rebuild_starts_by_clearing_what_a_killed_one_left() {
    let (failure, taken) = FailingAt::step("none").rebuilt().await;

    assert_eq!(failure, None);
    assert_eq!(
        taken,
        ["abandon", "check the room", "begin", "read", "swap"]
    );
}

#[tokio::test]
async fn a_rebuild_without_the_room_for_it_does_not_start_once_what_was_left_is_cleared() {
    let (failure, taken) = FailingAt::step("check the room").rebuilt().await;

    assert_eq!(failure, unavailable("check the room"));
    assert_eq!(taken, ["abandon", "check the room"]);
}
