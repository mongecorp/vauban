//! What the registry holds, a page at a time, newest push first: the artefacts list's query.

use crate::oci::Registry;
use uuid::Uuid;
use vauban_registry::application::port::{ArtefactQuery, ListCursor, Placements};

async fn authority(registry: &Registry) -> Uuid {
    registry
        .kept(&registry.name)
        .await
        .expect("the registry declares its repository")
        .authority()
        .as_uuid()
}

async fn listed(
    registry: &Registry,
    query: ArtefactQuery,
    after: Option<ListCursor>,
    limit: u32,
) -> Vec<(String, Vec<String>)> {
    registry
        .placements()
        .listed(&[authority(registry).await], &query, after.as_ref(), limit)
        .await
        .expect("the placements read")
        .into_iter()
        .map(|listed| (listed.digest.to_string(), listed.placement.tags))
        .collect()
}

fn everything() -> ArtefactQuery {
    ArtefactQuery::default()
}

fn text(text: &str) -> ArtefactQuery {
    ArtefactQuery {
        text: Some(text.to_owned()),
        ..ArtefactQuery::default()
    }
}

#[tokio::test]
async fn lists_what_a_repository_holds_newest_push_first_with_its_tags() {
    let registry = Registry::start().await;
    let (_, older) = registry.pushed_manifest("1.0.0").await;
    let (_, newer) = registry.pushed_manifest("2.0.0").await;

    let page = listed(&registry, everything(), None, 50).await;

    assert_eq!(
        page,
        [
            (newer, vec!["2.0.0".to_owned()]),
            (older, vec!["1.0.0".to_owned()]),
        ]
    );
}

#[tokio::test]
async fn lists_nothing_held_outside_the_authorities_given() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0.0").await;

    let page = registry
        .placements()
        .listed(&[Uuid::now_v7()], &everything(), None, 50)
        .await
        .expect("the placements read");

    assert!(page.is_empty());
}

#[tokio::test]
async fn lists_a_referrer_with_the_subject_it_is_about_and_the_type_it_states() {
    let registry = Registry::start().await;
    let (subject, subject_digest) = registry.pushed_manifest("1.0.0").await;
    registry
        .pushed_referrer(&subject, &subject_digest, "application/spdx+json")
        .await;

    let page = registry
        .placements()
        .listed(&[authority(&registry).await], &everything(), None, 50)
        .await
        .expect("the placements read");

    let referred: Vec<_> = page
        .iter()
        .map(|listed| {
            listed
                .referred
                .as_ref()
                .map(|referred| (referred.subject.to_string(), referred.artifact_type.clone()))
        })
        .collect();
    assert_eq!(
        referred,
        [
            Some((subject_digest, Some("application/spdx+json".to_owned()))),
            None
        ]
    );
}

#[tokio::test]
async fn finds_an_artefact_by_part_of_one_of_its_tags() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0.0").await;
    let (_, wanted) = registry.pushed_manifest("2.0.0-rc.1").await;

    let page = listed(&registry, text("rc"), None, 50).await;

    assert_eq!(page, [(wanted, vec!["2.0.0-rc.1".to_owned()])]);
}

#[tokio::test]
async fn finds_an_artefact_by_part_of_its_digest() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0.0").await;
    let (_, wanted) = registry.pushed_manifest("2.0.0").await;

    let page = listed(&registry, text(&wanted[7..19]), None, 50).await;

    assert_eq!(page, [(wanted, vec!["2.0.0".to_owned()])]);
}

#[tokio::test]
async fn finds_every_artefact_of_a_repository_by_part_of_its_name() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0.0").await;

    let page = listed(&registry, text(&registry.name[5..15]), None, 50).await;

    assert_eq!(page.len(), 1);
}

#[tokio::test]
async fn narrows_to_the_repository_named() {
    let registry = Registry::start().await;
    registry.pushed_manifest("1.0.0").await;
    let query = ArtefactQuery {
        repository: Some("elsewhere/app".to_owned()),
        ..ArtefactQuery::default()
    };

    let page = listed(&registry, query, None, 50).await;

    assert!(page.is_empty());
}

#[tokio::test]
async fn reads_the_next_page_after_the_last_placement_of_the_previous_one() {
    let registry = Registry::start().await;
    let (_, oldest) = registry.pushed_manifest("1.0.0").await;
    registry.pushed_manifest("2.0.0").await;
    let first = registry
        .placements()
        .listed(&[authority(&registry).await], &everything(), None, 1)
        .await
        .expect("the placements read");
    let after = ListCursor::after(&first[0]);

    let next = listed(&registry, everything(), Some(after), 50).await;

    assert_eq!(next, [(oldest, vec!["1.0.0".to_owned()])]);
}
