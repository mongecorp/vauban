//! Refreshing what many artefacts count toward, a page at a time: those of a repository whose
//! release rule changed, and every held artefact.

use std::sync::Mutex;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_intel::application::port::{
    ExposureError, ExposurePageQueue, RefreshExposure, RefreshExposurePages,
};
use vauban_intel::application::{ARTEFACTS_AT_A_TIME, ExposurePages};
use vauban_intel::contract::{ExposureRebuildRequested, RebuiltUpTo, RepositoryExposurePage};
use vauban_registry::contract::{
    Holding, HoldingCursor, HoldingsByRepository, HoldingsError, RepositoryHoldings,
};

fn digest(position: usize) -> String {
    format!("sha256:{position:064x}")
}

/// What `repository` holds: `count` artefacts, in digest order.
fn held(repository: &str, count: usize) -> Vec<Holding> {
    (0..count)
        .map(|position| Holding {
            digest: digest(position).parse().expect("a sha256 digest"),
            repository: repository.to_owned(),
            authority: Uuid::nil(),
            is_released: true,
            pushed_at: OffsetDateTime::UNIX_EPOCH,
        })
        .collect()
}

/// The registry, holding exactly these, in order of repository and digest.
struct Registry(Vec<Holding>);

impl HoldingsByRepository for Registry {
    async fn held_in(
        &self,
        repository: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| holding.repository == repository)
            .filter(|holding| after.is_none_or(|after| holding.digest.to_string().as_str() > after))
            .take(limit)
            .cloned()
            .collect())
    }
}

impl RepositoryHoldings for Registry {
    async fn held_under(&self, _: &str) -> Result<Vec<Holding>, HoldingsError> {
        Ok(Vec::new())
    }

    async fn held_after(
        &self,
        after: Option<&HoldingCursor>,
        limit: usize,
    ) -> Result<Vec<Holding>, HoldingsError> {
        Ok(self
            .0
            .iter()
            .filter(|holding| after.is_none_or(|after| HoldingCursor::from(*holding) > *after))
            .take(limit)
            .cloned()
            .collect())
    }
}

#[derive(Default)]
struct Refreshed(Mutex<Vec<String>>);

impl RefreshExposure for Refreshed {
    async fn refresh_exposure(&self, digest: &str) -> Result<(), ExposureError> {
        self.0.lock().unwrap().push(digest.to_owned());
        Ok(())
    }
}

#[derive(Default)]
struct Queued {
    repository_pages: Mutex<Vec<RepositoryExposurePage>>,
    rebuild_pages: Mutex<Vec<ExposureRebuildRequested>>,
}

impl ExposurePageQueue for Queued {
    async fn continue_repository(
        &self,
        next: &RepositoryExposurePage,
    ) -> Result<(), ExposureError> {
        self.repository_pages.lock().unwrap().push(next.clone());
        Ok(())
    }

    async fn continue_rebuild(&self, next: &ExposureRebuildRequested) -> Result<(), ExposureError> {
        self.rebuild_pages.lock().unwrap().push(next.clone());
        Ok(())
    }
}

fn pages<'a>(
    registry: Vec<Holding>,
    refreshed: &'a Refreshed,
    queued: &'a Queued,
) -> ExposurePages<Registry, &'a Refreshed, &'a Queued> {
    ExposurePages {
        holdings: Registry(registry),
        exposure: refreshed,
        queue: queued,
    }
}

fn first_page_of(repository: &str) -> RepositoryExposurePage {
    RepositoryExposurePage {
        repository: repository.to_owned(),
        after: None,
    }
}

#[tokio::test]
async fn refreshes_each_artefact_a_repository_holds() {
    let (refreshed, queued) = (Refreshed::default(), Queued::default());
    let registry = [held("team/app", 2), held("team/other", 1)].concat();

    pages(registry, &refreshed, &queued)
        .refresh_repository(&first_page_of("team/app"))
        .await
        .unwrap();

    assert_eq!(*refreshed.0.lock().unwrap(), [digest(0), digest(1)]);
    assert_eq!(*queued.repository_pages.lock().unwrap(), []);
}

#[tokio::test]
async fn a_full_page_of_a_repository_continues_after_its_last_artefact() {
    let (refreshed, queued) = (Refreshed::default(), Queued::default());
    let registry = held("team/app", ARTEFACTS_AT_A_TIME + 1);

    pages(registry, &refreshed, &queued)
        .refresh_repository(&first_page_of("team/app"))
        .await
        .unwrap();

    assert_eq!(refreshed.0.lock().unwrap().len(), ARTEFACTS_AT_A_TIME);
    assert_eq!(
        *queued.repository_pages.lock().unwrap(),
        [RepositoryExposurePage {
            repository: "team/app".to_owned(),
            after: Some(digest(ARTEFACTS_AT_A_TIME - 1)),
        }]
    );
}

#[tokio::test]
async fn a_rebuild_refreshes_every_held_artefact() {
    let (refreshed, queued) = (Refreshed::default(), Queued::default());
    let registry = [held("team/app", 1), held("team/other", 1)].concat();

    pages(registry, &refreshed, &queued)
        .rebuild(&ExposureRebuildRequested { after: None })
        .await
        .unwrap();

    assert_eq!(*refreshed.0.lock().unwrap(), [digest(0), digest(0)]);
    assert_eq!(*queued.rebuild_pages.lock().unwrap(), []);
}

#[tokio::test]
async fn a_full_page_of_a_rebuild_continues_after_its_last_holding() {
    let (refreshed, queued) = (Refreshed::default(), Queued::default());
    let registry = held("team/app", ARTEFACTS_AT_A_TIME + 1);

    pages(registry, &refreshed, &queued)
        .rebuild(&ExposureRebuildRequested { after: None })
        .await
        .unwrap();

    assert_eq!(
        *queued.rebuild_pages.lock().unwrap(),
        [ExposureRebuildRequested {
            after: Some(RebuiltUpTo {
                repository: "team/app".to_owned(),
                digest: digest(ARTEFACTS_AT_A_TIME - 1),
            }),
        }]
    );
}
