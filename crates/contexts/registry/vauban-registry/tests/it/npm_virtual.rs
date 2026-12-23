//! A virtual npm repository answers for its members: their versions merged, locals first, its
//! dist-tags from the first member that has them, and each tarball from the first member that
//! holds or lists it.

use crate::npm_remote::{Unenforced, Upstream, an_upstream, sha512};
use crate::oci::Registry;

use serde_json::json;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_registry::application::{Downloaded, PackageReadingUnavailable, PublishRefused};
use vauban_registry::contract::UPSTREAM_PACKUMENT_STALE;
use vauban_registry::domain::{PublishedVersion, RepositoryName};
use vauban_storage::contract::Digest;

/// A virtual repository over two local npm members and a remote one of `upstream`, the remote
/// declared first; the registry is named for the virtual one.
struct Grouped {
    registry: Registry,
    local: RepositoryName,
    other_local: RepositoryName,
}

/// The declarations of a virtual repository, its local, other local and remote members.
fn declarations(upstream: &Upstream) -> (Vec<String>, [String; 4]) {
    let id = uuid::Uuid::now_v7().simple();
    let names = [
        format!("npm/{id}"),
        format!("npm/{id}-local"),
        format!("npm/{id}-other"),
        format!("npm/{id}-remote"),
    ];
    let [group, local, other, remote] = names.clone();
    (
        vec![
            format!("{group}=[{remote}+{local}+{other}];ecosystem=npm"),
            format!("{local};ecosystem=npm"),
            format!("{other};ecosystem=npm"),
            format!("{remote}={};ecosystem=npm", upstream.origin),
        ],
        names,
    )
}

async fn grouped(upstream: &Upstream) -> Grouped {
    let (declared, [_, local, other, _]) = declarations(upstream);
    Grouped {
        registry: Registry::declaring_all(&declared).await,
        local: local.parse().expect("a repository name"),
        other_local: other.parse().expect("a repository name"),
    }
}

fn left_pad(version: &str, tags: &[&str]) -> PublishedVersion {
    left_pad_held(version, tags, "locally")
}

fn left_pad_held(version: &str, tags: &[&str], where_: &str) -> PublishedVersion {
    let tarball = format!("left-pad {version} held {where_}").into_bytes();
    PublishedVersion {
        package: "left-pad".to_owned(),
        version: version.to_owned(),
        integrity: sha512(&tarball),
        tarball,
        metadata: json!({ "name": "left-pad", "version": version }),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
    }
}

impl Grouped {
    async fn published_locally(&self, version: &str, tags: &[&str]) {
        self.registry
            .published_into(&self.local, None, left_pad(version, tags))
            .await
            .expect("the version is published");
    }

    async fn published_in_the_other_local(&self, version: &str) {
        self.registry
            .published_into(
                &self.other_local,
                None,
                left_pad_held(version, &[], "in the other"),
            )
            .await
            .expect("the version is published");
    }
}

fn versions_of(listed: &[vauban_registry::domain::ListedVersion]) -> Vec<(&str, String)> {
    listed
        .iter()
        .map(|version| (version.version.as_str(), version.integrity.clone()))
        .collect()
}

#[tokio::test]
async fn lists_a_package_its_local_members_hold_as_the_union_of_their_versions_the_first_first() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("1.0.0", &[]).await;
    grouped.published_in_the_other_local("1.0.0").await;
    grouped.published_in_the_other_local("3.0.0").await;

    let listed = grouped.registry.read_versions(None, "left-pad").await;

    assert_eq!(
        versions_of(&listed),
        [
            ("1.0.0", sha512(b"left-pad 1.0.0 held locally")),
            ("3.0.0", sha512(b"left-pad 3.0.0 held in the other")),
        ]
    );
}

#[tokio::test]
async fn lists_no_version_a_remote_member_adds_to_a_package_a_local_member_holds() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("2.0.0", &[]).await;

    let listed = grouped.registry.read_versions(None, "left-pad").await;

    assert_eq!(
        versions_of(&listed),
        [("2.0.0", sha512(b"left-pad 2.0.0 held locally"))]
    );
}

#[tokio::test]
async fn lists_a_package_no_local_member_holds_as_its_remote_members_list_it() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;

    let listed = grouped.registry.read_versions(None, "left-pad").await;

    assert_eq!(
        versions_of(&listed),
        [
            ("1.0.0", sha512(b"left-pad 1.0.0")),
            ("1.1.0", sha512(b"another"))
        ]
    );
}

#[tokio::test]
async fn names_the_dist_tags_of_its_first_local_member_that_has_them() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("2.0.0", &["latest"]).await;

    let tags = grouped.registry.read_tags(None, "left-pad").await;

    assert_eq!(
        tags.into_iter().collect::<Vec<_>>(),
        [("latest".to_owned(), "2.0.0".to_owned())]
    );
}

#[tokio::test]
async fn names_the_dist_tags_its_remote_members_list_for_a_package_no_local_member_holds() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;

    let tags = grouped.registry.read_tags(None, "left-pad").await;

    assert_eq!(
        tags.into_iter().collect::<Vec<_>>(),
        [("latest".to_owned(), "1.1.0".to_owned())]
    );
}

#[tokio::test]
async fn serves_a_version_from_its_local_member_without_asking_the_remote_s_upstream_for_it() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("1.0.0", &[]).await;

    let downloaded = grouped
        .registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
    assert!(
        !upstream
            .asked()
            .contains(&"/left-pad/-/left-pad-1.0.0.tgz".to_owned())
    );
}

#[tokio::test]
async fn serves_the_tarball_whose_integrity_it_lists() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("1.0.0", &[]).await;
    let listed = grouped.registry.read_versions(None, "left-pad").await;

    let Downloaded::Served(mut blob) = grouped
        .registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await
    else {
        panic!("the tarball is served");
    };

    let mut served = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut blob.content, &mut served)
        .await
        .expect("the tarball reads");
    assert_eq!(sha512(&served), listed[0].integrity);
}

#[tokio::test]
async fn serves_no_version_a_remote_member_adds_to_a_package_a_local_member_holds() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("2.0.0", &[]).await;

    let downloaded = grouped
        .registry
        .downloaded(None, "left-pad", "1.1.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::NotKept));
}

#[tokio::test]
async fn serves_a_version_only_a_remote_member_lists_pulled_through_from_its_upstream() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;

    let downloaded = grouped
        .registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
}

/// A virtual repository whose local member holds `left-pad` 2.0.0, read by a caller who may read
/// the virtual repository and its remote member only.
async fn held_by_a_local_member_only_others_may_read(upstream: &Upstream) -> Registry {
    let (declared, [group, local, _, remote]) = declarations(upstream);
    Registry::declaring_all(&declared)
        .await
        .published_into(
            &local.parse().expect("a repository name"),
            None,
            left_pad("2.0.0", &["latest"]),
        )
        .await
        .expect("the version is published");
    Registry::guarded(&declared, &[&group, &remote]).await
}

#[tokio::test]
async fn a_remote_member_lists_no_version_of_a_package_any_local_member_holds() {
    let upstream = an_upstream().await;
    let registry = held_by_a_local_member_only_others_may_read(&upstream).await;

    let listed = registry.read_versions(None, "left-pad").await;

    assert!(
        versions_of(&listed).is_empty(),
        "{:?}",
        versions_of(&listed)
    );
}

#[tokio::test]
async fn a_remote_member_names_no_dist_tag_of_a_package_any_local_member_holds() {
    let upstream = an_upstream().await;
    let registry = held_by_a_local_member_only_others_may_read(&upstream).await;

    let tags = registry.read_tags(None, "left-pad").await;

    assert!(tags.is_empty(), "{tags:?}");
}

#[tokio::test]
async fn a_remote_member_serves_no_tarball_of_a_package_any_local_member_holds() {
    let upstream = an_upstream().await;
    let registry = held_by_a_local_member_only_others_may_read(&upstream).await;

    let downloaded = registry
        .downloaded(None, "left-pad", "1.0.0", Unenforced)
        .await;

    assert!(matches!(downloaded, Downloaded::NotKept));
}

#[tokio::test]
async fn a_refusal_naming_a_member_the_caller_may_not_read_never_reaches_them() {
    let upstream = an_upstream().await;
    let registry = held_by_a_local_member_only_others_may_read(&upstream).await;
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));

    let downloaded = registry
        .downloaded(None, "left-pad", "2.0.0", RefusingEvery(asked.clone()))
        .await;

    assert_eq!(
        (
            matches!(downloaded, Downloaded::NotKept),
            asked.lock().expect("the record is not poisoned").clone()
        ),
        (true, Vec::<String>::new())
    );
}

#[tokio::test]
async fn answers_unavailable_when_whether_the_caller_may_read_a_member_cannot_be_told() {
    let upstream = an_upstream().await;
    let (declared, [group, local, _, _]) = declarations(&upstream);
    Registry::declaring_all(&declared)
        .await
        .published_into(
            &local.parse().expect("a repository name"),
            None,
            left_pad("2.0.0", &[]),
        )
        .await
        .expect("the version is published");
    let registry = Registry::undecided_beyond(&declared, &[&group]).await;

    let read = registry
        .reading()
        .versions(
            &registry.caller(None).await,
            &registry.repository(),
            "left-pad",
        )
        .await;

    assert!(matches!(
        read,
        Err(PackageReadingUnavailable::Unavailable(_))
    ));
}

/// Refuses every pull, and records the repository each was asked in.
struct RefusingEvery(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl Enforcement for RefusingEvery {
    async fn on_pull(
        &self,
        repository: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        self.0
            .lock()
            .expect("the record is not poisoned")
            .push(repository.to_owned());
        PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_0000".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "alice".to_owned(),
            rule_author_name: None,
            rule_modified_at: time::macros::datetime!(2026-12-01 09:00 UTC),
            advisory: None,
            component: None,
            path: None,
            explanation: None,
        })
    }
}

#[tokio::test]
async fn asks_policy_in_a_virtual_repository_that_enforces_it() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    grouped.published_locally("1.0.0", &[]).await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(&grouped.registry.name)
        .execute(&grouped.registry.pool())
        .await
        .expect("the virtual repository enforces policy");
    let asked = std::sync::Arc::default();

    let downloaded = grouped
        .registry
        .downloaded(
            None,
            "left-pad",
            "1.0.0",
            RefusingEvery(std::sync::Arc::clone(&asked)),
        )
        .await;

    assert!(matches!(downloaded, Downloaded::Refused(_)));
    assert_eq!(
        *asked.lock().expect("the record is not poisoned"),
        std::slice::from_ref(&grouped.registry.name)
    );
}

#[tokio::test]
async fn refuses_a_publication_into_a_virtual_repository() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;

    let refused = grouped
        .registry
        .published(None, left_pad("9.0.0", &["latest"]))
        .await;

    assert!(matches!(refused, Err(PublishRefused::NotLocal(_))));
}

#[tokio::test]
async fn asks_one_refresh_of_a_remote_member_s_stale_document_read_through_it() {
    let upstream = an_upstream().await;
    let (declared, [_, _, _, remote]) = declarations(&upstream);
    let registry = Registry::declaring_all(&declared).await;
    registry.read_versions(None, "left-pad").await;
    sqlx::query(
        "UPDATE upstream_packument SET fetched_at = now() - interval '1 hour'
          WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&remote)
    .execute(&registry.pool())
    .await
    .expect("the remote's document was read an hour ago");

    registry.read_versions(None, "left-pad").await;
    registry.read_versions(None, "left-pad").await;

    let asked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM outbox WHERE topic = $1 AND payload->>'repository' = $2",
    )
    .bind(UPSTREAM_PACKUMENT_STALE)
    .bind(&remote)
    .fetch_one(&registry.pool())
    .await
    .expect("the outbox is readable");
    assert_eq!(asked, 1);
}

#[tokio::test]
async fn serves_a_tarball_through_a_virtual_repository_without_reading_every_version_held() {
    let upstream = an_upstream().await;
    let grouped = grouped(&upstream).await;
    for minor in 0..50 {
        grouped
            .published_in_the_other_local(&format!("2.{minor}.0"))
            .await;
    }

    let (downloaded, whole_reads) = grouped
        .registry
        .downloaded_counting_whole_reads("left-pad", "2.49.0")
        .await;

    assert!(matches!(downloaded, Downloaded::Served(_)));
    assert_eq!(whole_reads, 0);
}

#[tokio::test]
async fn answers_nothing_for_a_package_another_local_member_holds_to_who_may_read_only_the_first() {
    let upstream = an_upstream().await;
    let (declared, [group, local, other, remote]) = declarations(&upstream);
    Registry::declaring_all(&declared)
        .await
        .published_into(
            &other.parse().expect("a repository name"),
            None,
            left_pad("2.0.0", &["latest"]),
        )
        .await
        .expect("the version is published");
    let registry = Registry::guarded(&declared, &[&group, &local, &remote]).await;

    let listed = registry.read_versions(None, "left-pad").await;

    assert!(
        versions_of(&listed).is_empty(),
        "{:?}",
        versions_of(&listed)
    );
}
