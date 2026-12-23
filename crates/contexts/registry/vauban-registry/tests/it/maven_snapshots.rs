//! A Maven snapshot's builds, each held under its own version: resolved under the snapshot's base
//! version to its newest build that holds the file asked for, and judged as that build.

use std::sync::{Arc, Mutex};

use crate::oci::Registry;

use sha2::{Digest as _, Sha256};
use time::macros::datetime;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind,
};
use vauban_registry::application::MavenDownloaded;
use vauban_registry::domain::{MavenChecksum, MavenCoordinates, SnapshotBuild};
use vauban_storage::contract::Digest;

const OLDER_BUILD: &str = "1.0-20261223.021500-1";
const NEWER_BUILD: &str = "1.0-20261224.000000-2";
const SNAPSHOT: &str = "1.0-SNAPSHOT";

/// Refuses the pull of one digest, serves every other, and keeps the digests it was asked about.
#[derive(Clone)]
struct RefusingOnly {
    digest: String,
    asked: Arc<Mutex<Vec<String>>>,
}

impl RefusingOnly {
    fn the_bytes(bytes: &[u8]) -> Self {
        Self {
            digest: digest_of(bytes),
            asked: Arc::default(),
        }
    }

    fn serving_all() -> Self {
        Self::the_bytes(b"no file holds these bytes")
    }

    fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .expect("no spec panics holding it")
            .clone()
    }
}

impl Enforcement for RefusingOnly {
    async fn on_pull(
        &self,
        _: &str,
        _: uuid::Uuid,
        digest: &Digest,
        _: &impl PulledArtefact,
    ) -> PullDecision {
        self.asked
            .lock()
            .expect("no spec panics holding it")
            .push(digest.to_string());
        if digest.to_string() != self.digest {
            return PullDecision::Serve;
        }
        PullDecision::Refuse(Refusal {
            kind: RefusalKind::NonCompliant,
            reference: DenialReference::new("dn_0000".to_owned()),
            rule: "no-critical".to_owned(),
            rule_author: "alice".to_owned(),
            rule_author_name: None,
            rule_modified_at: datetime!(2026-12-01 09:00 UTC),
            advisory: Some("CVE-2026-1234".to_owned()),
            component: Some("pkg:maven/com.acme/app@1.0-SNAPSHOT".to_owned()),
            path: None,
            explanation: None,
        })
    }
}

fn digest_of(bytes: &[u8]) -> String {
    let hex: String = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// A file's bytes, of this spec's own, so no other spec holds its blob.
fn bytes_of_a(file: &str) -> Vec<u8> {
    format!("a {file} {}", uuid::Uuid::now_v7()).into_bytes()
}

fn file(version: &str, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: version.to_owned(),
        classifier: None,
        extension: extension.to_owned(),
    }
}

fn jar(version: &str) -> MavenCoordinates {
    file(version, "jar")
}

async fn maven_registry() -> Registry {
    let name = format!("java/{}", uuid::Uuid::now_v7().simple());
    Registry::declaring_all(&[format!("{name};ecosystem=maven")]).await
}

/// A registry holding two builds of the snapshot's jar, and each one's bytes, older first.
async fn holding_two_builds() -> (Registry, Vec<u8>, Vec<u8>) {
    let registry = maven_registry().await;
    let (older, newer) = (bytes_of_a("older jar"), bytes_of_a("newer jar"));
    registry
        .deployed(None, jar(OLDER_BUILD), &older)
        .await
        .unwrap();
    registry
        .deployed(None, jar(NEWER_BUILD), &newer)
        .await
        .unwrap();
    (registry, older, newer)
}

async fn bytes_of(downloaded: MavenDownloaded) -> Option<Vec<u8>> {
    let MavenDownloaded::Served(mut blob) = downloaded else {
        return None;
    };
    let mut content = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut blob.content, &mut content)
        .await
        .expect("the blob reads");
    Some(content)
}

#[tokio::test]
async fn serves_the_newest_build_of_a_snapshot_asked_for_by_its_base_version() {
    let (registry, _, newer) = holding_two_builds().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(newer));
}

#[tokio::test]
async fn serves_an_older_build_asked_for_by_its_own_version() {
    let (registry, older, _) = holding_two_builds().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(OLDER_BUILD), RefusingOnly::serving_all())
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(older));
}

#[tokio::test]
async fn serves_the_newest_build_that_holds_the_file_asked_for() {
    let registry = maven_registry().await;
    let older_jar = bytes_of_a("older jar");
    registry
        .deployed(None, jar(OLDER_BUILD), &older_jar)
        .await
        .unwrap();
    registry
        .deployed(None, file(OLDER_BUILD, "pom"), &bytes_of_a("older pom"))
        .await
        .unwrap();
    registry
        .deployed(None, file(NEWER_BUILD, "pom"), &bytes_of_a("newer pom"))
        .await
        .unwrap();

    let downloaded = registry
        .maven_downloaded(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(older_jar));
}

#[tokio::test]
async fn refuses_a_snapshot_whose_newest_build_policy_refuses_rather_than_serve_an_older_one() {
    let (registry, _, newer) = holding_two_builds().await;
    registry.enforcing_policy().await;
    let enforcement = RefusingOnly::the_bytes(&newer);

    let downloaded = registry
        .maven_downloaded(None, &jar(SNAPSHOT), enforcement.clone())
        .await;

    assert!(
        matches!(downloaded, MavenDownloaded::Refused(refusal) if refusal.rule == "no-critical")
    );
    assert_eq!(enforcement.asked(), vec![digest_of(&newer)]);
}

#[tokio::test]
async fn serves_an_older_build_by_its_own_version_when_policy_refuses_the_newest() {
    let (registry, older, newer) = holding_two_builds().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(OLDER_BUILD), RefusingOnly::the_bytes(&newer))
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(older));
}

#[tokio::test]
async fn tells_the_size_and_checksum_of_a_snapshot_s_newest_build() {
    let (registry, _, newer) = holding_two_builds().await;

    let told = (
        registry
            .maven_size(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
            .await,
        registry
            .maven_checksum(
                None,
                &jar(SNAPSHOT),
                MavenChecksum::Sha256,
                RefusingOnly::serving_all(),
            )
            .await,
    );

    let sha256 = digest_of(&newer).replace("sha256:", "");
    assert_eq!(told, (Some(newer.len() as u64), Some(sha256)));
}

#[tokio::test]
async fn keeps_no_snapshot_of_which_no_build_is_held() {
    let registry = maven_registry().await;
    registry
        .deployed(None, jar("1.0"), &bytes_of_a("release jar"))
        .await
        .unwrap();

    let downloaded = registry
        .maven_downloaded(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
        .await;

    assert!(matches!(downloaded, MavenDownloaded::NotKept));
}

#[tokio::test]
async fn lists_a_snapshot_s_builds_once_under_its_base_version() {
    let (registry, _, _) = holding_two_builds().await;
    registry
        .deployed(None, jar("1.1"), &bytes_of_a("release jar"))
        .await
        .unwrap();

    let listed = registry
        .maven_versions(None, "com.acme", "app", RefusingOnly::serving_all())
        .await
        .expect("the artifact is held");

    assert_eq!(listed.versions, vec![SNAPSHOT.to_owned(), "1.1".to_owned()]);
}

#[tokio::test]
async fn states_a_snapshot_s_newest_build_and_each_file_s_newest_build() {
    let registry = maven_registry().await;
    registry
        .deployed(None, jar(OLDER_BUILD), &bytes_of_a("older jar"))
        .await
        .unwrap();
    registry
        .deployed(None, file(NEWER_BUILD, "pom"), &bytes_of_a("newer pom"))
        .await
        .unwrap();

    let stated = registry
        .maven_snapshot_versions(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
        .await
        .expect("the snapshot is held");

    assert_eq!(
        (
            stated.newest,
            stated
                .files
                .into_iter()
                .map(|file| file.coordinates)
                .collect::<Vec<_>>()
        ),
        (
            SnapshotBuild {
                base_version: SNAPSHOT.to_owned(),
                timestamp: "20261224.000000".to_owned(),
                build_number: 2,
            },
            vec![jar(OLDER_BUILD), file(NEWER_BUILD, "pom")]
        )
    );
}

#[tokio::test]
async fn states_nothing_of_a_snapshot_of_which_no_build_is_held() {
    let registry = maven_registry().await;

    let stated = registry
        .maven_snapshot_versions(None, &jar(SNAPSHOT), RefusingOnly::serving_all())
        .await;

    assert_eq!(stated, None);
}
