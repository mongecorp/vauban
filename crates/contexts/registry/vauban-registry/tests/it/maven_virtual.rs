//! A virtual Maven repository resolves through its members in order, local before remote: a file
//! from the first that holds it, the versions of all that answer; a member that cannot answer is
//! not passed over.

use tokio::io::AsyncReadExt;

use crate::maven_remote::{Upstream, an_upstream, jar_bytes, ok, sha1_of};
use crate::npm_remote::Unenforced;
use crate::oci::Registry;
use time::macros::datetime;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_registry::application::{MavenDownloaded, PackageReadingUnavailable};
use vauban_registry::domain::MavenCoordinates;
use vauban_storage::contract::Digest;

const JAR_PATH: &str = "/maven2/com/acme/app/1.0/app-1.0.jar";
const METADATA_PATH: &str = "/maven2/com/acme/app/maven-metadata.xml";

/// A virtual repository and its members, by name: two locals, then two remotes.
struct Grouped {
    registry: Registry,
    local: String,
    other_local: String,
}

fn jar_of(version: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: version.to_owned(),
        classifier: None,
        extension: "jar".to_owned(),
    }
}

fn metadata(versions: &[&str]) -> Vec<u8> {
    let listed: String = versions
        .iter()
        .map(|version| format!("<version>{version}</version>"))
        .collect();
    format!(
        "<metadata><versioning><versions>{listed}</versions>\
         <lastUpdated>20261223021500</lastUpdated></versioning></metadata>"
    )
    .into_bytes()
}

/// The declarations of a virtual repository over two locals and two remotes, remotes first.
fn declarations(first: &Upstream, second: &Upstream) -> (Vec<String>, [String; 5]) {
    let id = uuid::Uuid::now_v7().simple();
    let names = [
        format!("java/{id}"),
        format!("java/{id}-local"),
        format!("java/{id}-other"),
        format!("java/{id}-first"),
        format!("java/{id}-second"),
    ];
    let [group, local, other, remote, later] = names.clone();
    (
        vec![
            format!("{group}=[{remote}+{later}+{local}+{other}];ecosystem=maven"),
            format!("{local};ecosystem=maven"),
            format!("{other};ecosystem=maven"),
            format!("{remote}={}/maven2;ecosystem=maven", first.origin),
            format!("{later}={}/maven2;ecosystem=maven", second.origin),
        ],
        names,
    )
}

async fn grouped(first: &Upstream, second: &Upstream) -> Grouped {
    let (declared, [_, local, other, _, _]) = declarations(first, second);
    Grouped {
        registry: Registry::declaring_all(&declared).await,
        local,
        other_local: other,
    }
}

impl Grouped {
    async fn deployed(&self, repository: &str, version: &str, bytes: &[u8]) {
        self.registry
            .deployed_into(repository, jar_of(version), bytes)
            .await
            .expect("the jar is deployed");
    }
}

/// Serves `bytes` as `app-1.0.jar`, with its SHA-1.
fn serving_the_jar(upstream: &Upstream, bytes: &[u8]) {
    upstream.serve(JAR_PATH, ok(bytes.to_vec()));
    upstream.serve(&format!("{JAR_PATH}.sha1"), ok(sha1_of(bytes)));
}

async fn downloaded(registry: &Registry) -> Result<MavenDownloaded, PackageReadingUnavailable> {
    registry
        .maven_download(None, &jar_of("1.0"), Unenforced)
        .await
}

async fn served(registry: &Registry) -> Vec<u8> {
    let Ok(MavenDownloaded::Served(blob)) = downloaded(registry).await else {
        panic!("the jar is served");
    };
    let mut bytes = Vec::new();
    let mut content = blob.content;
    content
        .read_to_end(&mut bytes)
        .await
        .expect("the blob reads");
    bytes
}

async fn listed(registry: &Registry) -> Result<Vec<String>, PackageReadingUnavailable> {
    let versions = registry
        .maven_versions_answer(None, "com.acme", "app", Unenforced)
        .await?;
    Ok(versions
        .map(|versions| versions.versions)
        .unwrap_or_default())
}

fn asked_for_the_jar(upstream: &Upstream) -> usize {
    upstream
        .asked()
        .iter()
        .filter(|path| *path == JAR_PATH)
        .count()
}

#[tokio::test]
async fn serves_a_file_a_local_member_holds_without_asking_a_remote_member_s_upstream() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    serving_the_jar(&first, b"the remote's jar");
    let grouped = grouped(&first, &second).await;
    let local = jar_bytes();
    grouped.deployed(&grouped.local, "1.0", &local).await;

    assert_eq!(
        (served(&grouped.registry).await, asked_for_the_jar(&first)),
        (local, 0)
    );
}

#[tokio::test]
async fn serves_a_version_two_local_members_hold_from_the_first() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let grouped = grouped(&first, &second).await;
    let local = jar_bytes();
    grouped.deployed(&grouped.local, "1.0", &local).await;
    grouped
        .deployed(&grouped.other_local, "1.0", &jar_bytes())
        .await;

    assert_eq!(served(&grouped.registry).await, local);
}

#[tokio::test]
async fn pulls_a_file_no_local_member_holds_through_its_first_remote_member() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let bytes = jar_bytes();
    serving_the_jar(&first, &bytes);
    let grouped = grouped(&first, &second).await;

    assert_eq!(served(&grouped.registry).await, bytes);
}

#[tokio::test]
async fn asks_the_next_remote_member_when_an_earlier_one_does_not_hold_the_file() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let bytes = jar_bytes();
    serving_the_jar(&second, &bytes);
    let grouped = grouped(&first, &second).await;

    assert_eq!(served(&grouped.registry).await, bytes);
}

#[tokio::test]
async fn answers_the_upstream_s_failure_when_an_earlier_remote_member_cannot_answer() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.fail();
    serving_the_jar(&second, &jar_bytes());
    let grouped = grouped(&first, &second).await;

    assert!(matches!(
        downloaded(&grouped.registry).await,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    ));
    assert_eq!(asked_for_the_jar(&second), 0);
}

#[tokio::test]
async fn serves_a_file_a_remote_member_holds_while_its_upstream_is_down() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let bytes = jar_bytes();
    serving_the_jar(&first, &bytes);
    let grouped = grouped(&first, &second).await;
    served(&grouped.registry).await;
    first.fail();

    assert_eq!(served(&grouped.registry).await, bytes);
}

#[tokio::test]
async fn serves_no_version_a_remote_member_adds_to_an_artifact_a_local_member_holds() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    serving_the_jar(&first, &jar_bytes());
    let grouped = grouped(&first, &second).await;
    grouped.deployed(&grouped.local, "2.0", &jar_bytes()).await;

    assert!(matches!(
        downloaded(&grouped.registry).await,
        Ok(MavenDownloaded::NotKept)
    ));
}

#[tokio::test]
async fn lists_the_versions_of_its_local_members_alone_once_one_holds_the_artifact() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.serve(METADATA_PATH, ok(metadata(&["3.0"])));
    let grouped = grouped(&first, &second).await;
    grouped.deployed(&grouped.local, "1.0", &jar_bytes()).await;
    grouped
        .deployed(&grouped.other_local, "2.0", &jar_bytes())
        .await;

    assert_eq!(
        listed(&grouped.registry).await.expect("listed"),
        ["1.0", "2.0"]
    );
}

#[tokio::test]
async fn lists_the_versions_of_its_remote_members_merged_once_each() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.serve(METADATA_PATH, ok(metadata(&["1.0", "2.0"])));
    second.serve(METADATA_PATH, ok(metadata(&["2.0", "3.0"])));
    let grouped = grouped(&first, &second).await;

    assert_eq!(
        listed(&grouped.registry).await.expect("listed"),
        ["1.0", "2.0", "3.0"]
    );
}

#[tokio::test]
async fn lists_what_its_other_members_list_while_a_remote_member_s_upstream_is_down() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.fail();
    second.serve(METADATA_PATH, ok(metadata(&["2.0"])));
    let grouped = grouped(&first, &second).await;

    assert_eq!(listed(&grouped.registry).await.expect("listed"), ["2.0"]);
}

#[tokio::test]
async fn answers_the_upstreams_failure_when_no_member_can_list_the_artifact() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.fail();
    second.fail();
    let grouped = grouped(&first, &second).await;

    assert!(matches!(
        listed(&grouped.registry).await,
        Err(PackageReadingUnavailable::UpstreamFailed(_))
    ));
}

#[tokio::test]
async fn lists_no_version_of_a_member_the_caller_may_not_read() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let (declared, [group, local, other, remote, later]) = declarations(&first, &second);
    let deploying = Registry::declaring_all(&declared).await;
    deploying
        .deployed_into(&local, jar_of("1.0"), &jar_bytes())
        .await
        .expect("deployed");
    deploying
        .deployed_into(&other, jar_of("2.0"), &jar_bytes())
        .await
        .expect("deployed");
    let reading = Registry::guarded(&declared, &[&group, &local, &remote, &later]).await;

    assert_eq!(listed(&reading).await.expect("listed"), ["1.0"]);
}

/// Refuses every pull, and keeps the repositories it was asked in.
#[derive(Clone, Default)]
struct Refusing {
    asked_in: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl Enforcement for Refusing {
    async fn on_pull(
        &self,
        repository: &str,
        _: uuid::Uuid,
        _: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        self.asked_in
            .lock()
            .expect("no spec panics holding it")
            .push(repository.to_owned());
        PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_0000".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "alice".to_owned(),
            rule_author_name: None,
            rule_modified_at: datetime!(2026-12-01 09:00 UTC),
            advisory: None,
            component: None,
            path: None,
            explanation: None,
        })
    }
}

async fn enforcing(repository: &str, registry: &Registry) {
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(repository)
        .execute(&registry.pool())
        .await
        .expect("the repository enforces policy");
}

#[tokio::test]
async fn refuses_a_file_where_the_virtual_repository_enforces_policy() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let grouped = grouped(&first, &second).await;
    grouped.deployed(&grouped.local, "1.0", &jar_bytes()).await;
    enforcing(&grouped.registry.name, &grouped.registry).await;
    let policy = Refusing::default();

    let downloaded = grouped
        .registry
        .maven_download(None, &jar_of("1.0"), policy.clone())
        .await;

    assert!(matches!(downloaded, Ok(MavenDownloaded::Refused(_))));
}

#[tokio::test]
async fn refuses_a_file_where_the_member_holding_it_enforces_policy() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let grouped = grouped(&first, &second).await;
    grouped.deployed(&grouped.local, "1.0", &jar_bytes()).await;
    enforcing(&grouped.local, &grouped.registry).await;
    let policy = Refusing::default();

    let downloaded = grouped
        .registry
        .maven_download(None, &jar_of("1.0"), policy.clone())
        .await;

    assert_eq!(
        (
            matches!(downloaded, Ok(MavenDownloaded::Refused(_))),
            policy.asked_in.lock().expect("unpoisoned").clone()
        ),
        (true, vec![grouped.local.clone()])
    );
}

#[tokio::test]
async fn states_a_snapshot_s_builds_as_the_first_member_holding_one_holds_them() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    let grouped = grouped(&first, &second).await;
    grouped
        .deployed(&grouped.other_local, "1.0-20261223.021500-1", &jar_bytes())
        .await;

    let snapshot = grouped
        .registry
        .maven_snapshot_versions(None, &jar_of("1.0-SNAPSHOT"), Unenforced)
        .await;

    assert_eq!(
        snapshot.map(|snapshot| snapshot.newest.build_number),
        Some(1)
    );
}

const PLUGINS_PATH: &str = "/maven2/org/apache/maven/plugins/maven-metadata.xml";

fn plugin_prefixes(plugins: &[(&str, &str)]) -> Vec<u8> {
    let listed: String = plugins
        .iter()
        .map(|(prefix, artifact)| {
            format!("<plugin><name>{artifact}</name><prefix>{prefix}</prefix><artifactId>{artifact}</artifactId></plugin>")
        })
        .collect();
    format!("<metadata><plugins>{listed}</plugins></metadata>").into_bytes()
}

async fn plugins_listed(registry: &Registry) -> Vec<String> {
    registry
        .maven_versions_answer(None, "org.apache.maven", "plugins", Unenforced)
        .await
        .expect("listed")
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
async fn maps_each_prefix_to_the_plugin_its_first_remote_member_names() {
    let (first, second) = (an_upstream().await, an_upstream().await);
    first.serve(
        PLUGINS_PATH,
        ok(plugin_prefixes(&[(
            "dependency",
            "maven-dependency-plugin",
        )])),
    );
    second.serve(
        PLUGINS_PATH,
        ok(plugin_prefixes(&[
            ("dependency", "other-dependency-plugin"),
            ("compiler", "maven-compiler-plugin"),
        ])),
    );
    let grouped = grouped(&first, &second).await;

    assert_eq!(
        plugins_listed(&grouped.registry).await,
        [
            "dependency=maven-dependency-plugin",
            "compiler=maven-compiler-plugin"
        ]
    );
}
