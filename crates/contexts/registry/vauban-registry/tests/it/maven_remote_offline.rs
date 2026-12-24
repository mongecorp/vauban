//! What a remote Maven repository answers from what it keeps: an artifact's versions read from
//! its upstream at most once within a bound, and served past it while the upstream is down.

use std::time::Duration;

use crate::maven_remote::{
    Upstream, an_upstream, downloaded, jar_bytes, mirroring, ok, served_bytes, sha1_of,
};
use crate::npm_remote::Unenforced;
use crate::oci::Registry;
use vauban_registry::application::port::Repositories;
use vauban_registry::application::{
    MavenDownloaded, PackageReadingUnavailable, forget_artifacts_upstreams_lack,
};
use vauban_registry::domain::ArtifactVersions;
use vauban_registry::domain::UpstreamStanding;
use vauban_registry::infrastructure::postgres::{
    PostgresRemoteMavenVersions, PostgresRepositories,
};

const METADATA_PATH: &str = "/maven2/com/acme/app/maven-metadata.xml";
const JAR_PATH: &str = "/maven2/com/acme/app/1.0/app-1.0.jar";

fn metadata(versions: &[&str]) -> Vec<u8> {
    let listed: String = versions
        .iter()
        .map(|version| format!("<version>{version}</version>"))
        .collect();
    format!(
        "<metadata><groupId>com.acme</groupId><artifactId>app</artifactId><versioning>\
         <versions>{listed}</versions><lastUpdated>20261223021500</lastUpdated>\
         </versioning></metadata>"
    )
    .into_bytes()
}

async fn versions(
    registry: &Registry,
) -> Result<Option<ArtifactVersions>, PackageReadingUnavailable> {
    registry
        .maven_versions_answer(None, "com.acme", "app", Unenforced)
        .await
}

async fn listed(registry: &Registry) -> Vec<String> {
    versions(registry)
        .await
        .expect("the remote answers")
        .map(|versions| versions.versions)
        .unwrap_or_default()
}

fn asked_for_the_metadata(upstream: &Upstream) -> usize {
    upstream
        .asked()
        .iter()
        .filter(|path| *path == METADATA_PATH)
        .count()
}

async fn owner_of_the_schema() -> sqlx::PgPool {
    let url = std::env::var("VAUBAN_MIGRATION_DATABASE_URL")
        .expect("the migration database `just up` starts");
    sqlx::PgPool::connect(&url)
        .await
        .expect("the migration database answers")
}

/// The artifacts `registry` keeps upstream versions of, and how many each lists.
async fn kept_artifacts(registry: &Registry) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT v.artifact_id, cardinality(v.versions)::bigint FROM remote_maven_versions v
         JOIN repository r ON r.id = v.repository_id WHERE r.name = $1 ORDER BY 1",
    )
    .bind(&registry.name)
    .fetch_all(&owner_of_the_schema().await)
    .await
    .expect("the kept versions read")
}

/// Makes what `registry` keeps of its upstream's versions older than the bound.
async fn outdated(registry: &Registry) {
    let owner = owner_of_the_schema().await;
    sqlx::query(
        "UPDATE remote_maven_versions SET fetched_at = fetched_at - interval '1 day'
         WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(&registry.name)
    .execute(&owner)
    .await
    .expect("the kept versions age");
}

#[tokio::test]
async fn lists_the_versions_its_upstream_lists_for_an_artifact_it_holds_nothing_of() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0", "2.0"])));
    let registry = mirroring(&upstream).await;

    assert_eq!(listed(&registry).await, ["1.0", "2.0"]);
}

#[tokio::test]
async fn asks_its_upstream_for_an_artifact_s_versions_once_within_the_bound() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0"])));
    let registry = mirroring(&upstream).await;

    listed(&registry).await;
    listed(&registry).await;

    assert_eq!(asked_for_the_metadata(&upstream), 1);
}

#[tokio::test]
async fn asks_its_upstream_again_once_what_it_kept_is_older_than_the_bound() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0"])));
    let registry = mirroring(&upstream).await;
    listed(&registry).await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0", "2.0"])));
    outdated(&registry).await;

    assert_eq!(listed(&registry).await, ["1.0", "2.0"]);
}

#[tokio::test]
async fn serves_what_it_kept_past_the_bound_while_its_upstream_is_down() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0"])));
    let registry = mirroring(&upstream).await;
    listed(&registry).await;
    upstream.fail();
    outdated(&registry).await;

    assert_eq!(listed(&registry).await, ["1.0"]);
}

#[tokio::test]
async fn serves_what_it_kept_past_the_bound_when_its_upstream_takes_too_long() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0"])));
    let registry = mirroring(&upstream).await;
    listed(&registry).await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0", "2.0"])));
    upstream.slow_at(METADATA_PATH, Duration::from_secs(10));
    outdated(&registry).await;

    assert_eq!(listed(&registry).await, ["1.0"]);
}

#[tokio::test]
async fn answers_its_upstream_s_failure_not_not_found_when_it_kept_nothing() {
    let upstream = an_upstream().await;
    upstream.fail();
    let registry = mirroring(&upstream).await;

    assert!(matches!(
        versions(&registry).await,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    ));
}

#[tokio::test]
async fn asks_its_upstream_once_within_the_bound_for_an_artifact_it_does_not_know() {
    let upstream = an_upstream().await;
    let registry = mirroring(&upstream).await;

    let first = versions(&registry).await.expect("the remote answers");
    versions(&registry).await.expect("the remote answers");

    assert_eq!((first, asked_for_the_metadata(&upstream)), (None, 1));
}

#[tokio::test]
async fn lists_a_version_it_holds_that_its_upstream_no_longer_lists() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    upstream.serve(METADATA_PATH, ok(metadata(&["2.0"])));
    let registry = mirroring(&upstream).await;
    served_bytes(&registry).await;

    assert_eq!(listed(&registry).await, ["2.0", "1.0"]);
}

#[tokio::test]
async fn serves_a_file_it_holds_while_its_upstream_is_down() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;
    served_bytes(&registry).await;
    upstream.fail();

    assert!(matches!(
        downloaded(&registry).await,
        Ok(MavenDownloaded::Served(_))
    ));
    assert!(
        upstream
            .asked()
            .iter()
            .filter(|path| *path == JAR_PATH)
            .count()
            == 1
    );
}

#[tokio::test]
async fn lists_the_versions_it_holds_when_its_upstream_is_down_and_was_never_read() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;
    served_bytes(&registry).await;
    upstream.fail();

    assert_eq!(listed(&registry).await, ["1.0"]);
}

#[tokio::test]
async fn forgets_an_artifact_its_upstream_does_not_have_after_a_while() {
    let upstream = an_upstream().await;
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0"])));
    let registry = mirroring(&upstream).await;
    listed(&registry).await;
    registry
        .maven_versions_answer(None, "com.acme", "unknown", Unenforced)
        .await
        .expect("the remote answers");
    outdated(&registry).await;

    forget_artifacts_upstreams_lack(&PostgresRemoteMavenVersions::new(registry.pool()))
        .await
        .expect("the kept versions are forgotten");

    assert_eq!(kept_artifacts(&registry).await, [("app".to_owned(), 1)]);
}

async fn standing(registry: &Registry) -> UpstreamStanding {
    let repositories = PostgresRepositories::new(registry.pool());
    let repository = repositories
        .find(&registry.repository())
        .await
        .expect("the repositories answer")
        .expect("a declared repository");
    repositories
        .upstream_standing(repository.authority())
        .await
        .expect("the standing is readable")
}

#[tokio::test]
async fn stands_reachable_once_its_upstream_answered_a_file() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;

    served_bytes(&registry).await;

    assert!(matches!(
        standing(&registry).await,
        UpstreamStanding::Reachable { .. }
    ));
}

#[tokio::test]
async fn stands_serving_from_what_it_holds_once_its_upstream_failed() {
    let upstream = an_upstream().await;
    upstream.fail();
    let registry = mirroring(&upstream).await;

    downloaded(&registry).await.ok();

    assert!(matches!(
        standing(&registry).await,
        UpstreamStanding::ServingFromCache { .. }
    ));
}

const PLUGINS_PATH: &str = "/maven2/org/apache/maven/plugins/maven-metadata.xml";

fn group_metadata(prefix: &str, artifact: &str) -> Vec<u8> {
    format!(
        "<metadata><plugins><plugin><name>A plugin</name><prefix>{prefix}</prefix>\
         <artifactId>{artifact}</artifactId></plugin></plugins></metadata>"
    )
    .into_bytes()
}

async fn plugins_listed(registry: &Registry) -> Vec<String> {
    registry
        .maven_versions_answer(None, "org.apache.maven", "plugins", Unenforced)
        .await
        .expect("the remote answers")
        .map(|listed| {
            listed
                .plugins
                .into_iter()
                .map(|plugin| format!("{}={}", plugin.prefix, plugin.artifact_id))
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test]
async fn lists_the_plugins_its_upstream_maps_prefixes_to_for_a_group() {
    let upstream = an_upstream().await;
    upstream.serve(
        PLUGINS_PATH,
        ok(group_metadata("dependency", "maven-dependency-plugin")),
    );
    let registry = mirroring(&upstream).await;

    assert_eq!(
        plugins_listed(&registry).await,
        ["dependency=maven-dependency-plugin"]
    );
}

#[tokio::test]
async fn lists_the_plugins_it_kept_for_a_group_past_the_bound_while_its_upstream_is_down() {
    let upstream = an_upstream().await;
    upstream.serve(
        PLUGINS_PATH,
        ok(group_metadata("dependency", "maven-dependency-plugin")),
    );
    let registry = mirroring(&upstream).await;
    plugins_listed(&registry).await;
    upstream.fail();
    outdated(&registry).await;

    assert_eq!(
        plugins_listed(&registry).await,
        ["dependency=maven-dependency-plugin"]
    );
}

#[tokio::test]
async fn keeps_a_group_its_upstream_lists_plugins_of_and_no_version_after_a_while() {
    let upstream = an_upstream().await;
    upstream.serve(
        PLUGINS_PATH,
        ok(group_metadata("dependency", "maven-dependency-plugin")),
    );
    let registry = mirroring(&upstream).await;
    plugins_listed(&registry).await;
    outdated(&registry).await;

    forget_artifacts_upstreams_lack(&PostgresRemoteMavenVersions::new(registry.pool()))
        .await
        .expect("the kept versions are forgotten");

    assert_eq!(kept_artifacts(&registry).await, [("plugins".to_owned(), 0)]);
}

#[tokio::test]
async fn once_retired_serves_and_lists_what_it_holds_alone_asking_its_upstream_nothing() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    upstream.serve(METADATA_PATH, ok(metadata(&["1.0", "2.0"])));
    let registry = mirroring(&upstream).await;
    served_bytes(&registry).await;
    let asked = upstream.asked();
    registry.retire().await;

    let listed = listed(&registry).await;
    let served = served_bytes(&registry).await;

    assert_eq!((listed, served), (vec!["1.0".to_owned()], bytes));
    assert_eq!(upstream.asked(), asked);
}

#[tokio::test]
async fn once_retired_finds_no_file_it_does_not_hold_and_asks_its_upstream_nothing() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;
    registry.retire().await;

    let downloaded = downloaded(&registry).await;

    assert!(matches!(downloaded, Ok(MavenDownloaded::NotKept)));
    assert_eq!(upstream.asked(), Vec::<String>::new());
}

#[tokio::test]
async fn back_in_service_pulls_through_again() {
    let upstream = an_upstream().await;
    let bytes = jar_bytes();
    upstream.serve_jar(&bytes, &[("sha1", sha1_of(&bytes))]);
    let registry = mirroring(&upstream).await;
    registry.retire().await;
    registry.unretire().await;

    assert_eq!(served_bytes(&registry).await, bytes);
}
