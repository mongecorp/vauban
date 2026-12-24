//! A Maven file a repository holds, downloaded as far as the caller may read it and policy lets
//! its release pass.

use std::sync::{Arc, Mutex};

use crate::oci::Registry;

use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use time::macros::datetime;
use vauban_identity_contract::Action;
use vauban_policy_contract::{
    DenialReference, Enforcement, PullDecision, PulledArtefact, Refusal, RefusalKind, Undecided,
};
use vauban_registry::application::{MavenDownloaded, PackageReadingUnavailable};
use vauban_registry::domain::{MavenChecksum, MavenCoordinates, UnjudgedRelease};
use vauban_storage::contract::Digest;

/// Answers every pull with one decision, and keeps the digests it was asked about.
#[derive(Clone)]
struct Deciding {
    decision: PullDecision,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Deciding {
    fn always(decision: PullDecision) -> Self {
        Self {
            decision,
            asked: Arc::default(),
        }
    }

    fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .expect("no spec panics holding it")
            .clone()
    }
}

impl Enforcement for Deciding {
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
        self.decision.clone()
    }
}

fn refused() -> PullDecision {
    PullDecision::Refuse(Refusal {
        kind: RefusalKind::NonCompliant,
        reference: DenialReference::new("dn_0000".to_owned()),
        rule: "no-critical".to_owned(),
        rule_author: "alice".to_owned(),
        rule_author_name: None,
        rule_modified_at: datetime!(2026-12-01 09:00 UTC),
        advisory: Some("CVE-2026-1234".to_owned()),
        component: Some("pkg:maven/com.acme/app@1.0".to_owned()),
        path: None,
        explanation: None,
    })
}

/// A file's bytes, of this spec's own, so no other spec holds its blob.
fn bytes_of_a(file: &str) -> Vec<u8> {
    format!("a {file} {}", uuid::Uuid::now_v7()).into_bytes()
}

fn maven_repository() -> String {
    format!("java/{}", uuid::Uuid::now_v7().simple())
}

fn file(classifier: Option<&str>, extension: &str) -> MavenCoordinates {
    MavenCoordinates {
        group: "com.acme".to_owned(),
        artifact: "app".to_owned(),
        version: "1.0".to_owned(),
        classifier: classifier.map(str::to_owned),
        extension: extension.to_owned(),
    }
}

fn jar() -> MavenCoordinates {
    file(None, "jar")
}

fn pom() -> MavenCoordinates {
    file(None, "pom")
}

fn sources() -> MavenCoordinates {
    file(Some("sources"), "jar")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A registry whose repository holds the release's jar, sources jar and pom, and the jar's bytes.
async fn holding_a_release() -> (Registry, Vec<u8>) {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    let jar_bytes = bytes_of_a("jar");
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    registry
        .deployed(None, sources(), &bytes_of_a("sources jar"))
        .await
        .unwrap();
    registry
        .deployed(None, pom(), &bytes_of_a("pom"))
        .await
        .unwrap();
    (registry, jar_bytes)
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
async fn serves_a_file_exactly_as_it_was_deployed() {
    let (registry, jar_bytes) = holding_a_release().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(), Deciding::always(PullDecision::Serve))
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(jar_bytes));
}

#[tokio::test]
async fn keeps_no_file_never_deployed() {
    let (registry, _) = holding_a_release().await;

    let downloaded = registry
        .maven_downloaded(
            None,
            &file(Some("javadoc"), "jar"),
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(downloaded, MavenDownloaded::NotKept));
}

#[tokio::test]
async fn keeps_no_file_for_a_caller_who_may_not_read_the_repository() {
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &bytes_of_a("jar"))
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let downloaded = registry
        .maven_downloaded(
            Some(&stranger),
            &jar(),
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(downloaded, MavenDownloaded::NotKept));
}

#[tokio::test]
async fn refuses_a_main_jar_policy_refuses_in_a_repository_that_enforces_it() {
    let (registry, _) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(), Deciding::always(refused()))
        .await;

    assert!(
        matches!(downloaded, MavenDownloaded::Refused(refusal) if refusal.rule == "no-critical")
    );
}

#[tokio::test]
async fn refuses_a_classified_jar_of_a_release_whose_main_jar_policy_refuses() {
    let (registry, _) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &sources(), Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Refused(_)));
}

#[tokio::test]
async fn refuses_the_pom_of_a_release_whose_main_jar_policy_refuses() {
    let (registry, _) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &pom(), Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Refused(_)));
}

#[tokio::test]
async fn judges_a_release_s_pom_by_its_main_jar() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry.enforcing_policy().await;
    let policy = Deciding::always(PullDecision::Serve);

    registry
        .maven_downloaded(None, &pom(), policy.clone())
        .await;

    assert_eq!(
        policy.asked(),
        vec![format!("sha256:{}", hex(&Sha256::digest(&jar_bytes)))]
    );
}

fn module_metadata() -> MavenCoordinates {
    file(None, "module")
}

#[tokio::test]
async fn refuses_the_module_metadata_of_a_release_whose_main_jar_policy_refuses() {
    let (registry, _) = holding_a_release().await;
    registry
        .deployed(None, module_metadata(), &bytes_of_a("module"))
        .await
        .unwrap();
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &module_metadata(), Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Refused(_)));
}

#[tokio::test]
async fn judges_a_release_s_module_metadata_by_its_main_jar() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry
        .deployed(None, module_metadata(), &bytes_of_a("module"))
        .await
        .unwrap();
    registry.enforcing_policy().await;
    let policy = Deciding::always(PullDecision::Serve);

    let downloaded = registry
        .maven_downloaded(None, &module_metadata(), policy.clone())
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Served(_)));
    assert_eq!(policy.asked(), vec![digest_of(&jar_bytes)]);
}

#[tokio::test]
async fn serves_unjudged_the_pom_of_a_release_with_no_main_jar() {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    let pom_bytes = bytes_of_a("pom");
    registry.deployed(None, pom(), &pom_bytes).await.unwrap();
    registry.enforcing_policy().await;
    let policy = Deciding::always(refused());

    let downloaded = registry
        .maven_downloaded(None, &pom(), policy.clone())
        .await;

    assert_eq!(
        (bytes_of(downloaded).await, policy.asked().len()),
        (Some(pom_bytes), 0)
    );
}

/// A registry whose repository holds a release of `files` beside its pom, and no main jar.
async fn holding_a_release_without_a_main_jar(files: &[MavenCoordinates]) -> Registry {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    registry
        .deployed(None, pom(), &bytes_of_a("pom"))
        .await
        .unwrap();
    for file in files {
        registry
            .deployed(None, file.clone(), &bytes_of_a(&file.extension))
            .await
            .unwrap();
    }
    registry
}

fn digest_of(bytes: &[u8]) -> String {
    format!("sha256:{}", hex(&Sha256::digest(bytes)))
}

/// A pom declaring `packaging` for `com.acme:app:1.0`.
fn pom_packaging(packaging: &str) -> Vec<u8> {
    format!(
        "<project><groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0</version>\
         <packaging>{packaging}</packaging><!-- {} --></project>",
        uuid::Uuid::now_v7()
    )
    .into_bytes()
}

/// A registry enforcing policy whose repository holds `files` of one release, each with bytes of
/// its own: the registry, and each file's bytes.
async fn enforcing_a_release_of(files: &[(MavenCoordinates, Vec<u8>)]) -> Registry {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    for (file, bytes) in files {
        registry.deployed(None, file.clone(), bytes).await.unwrap();
    }
    registry.enforcing_policy().await;
    registry
}

#[tokio::test]
async fn judges_every_file_of_a_war_release_by_its_war() {
    let war = bytes_of_a("war");
    let registry =
        enforcing_a_release_of(&[(pom(), bytes_of_a("pom")), (file(None, "war"), war.clone())])
            .await;
    let policy = Deciding::always(PullDecision::Serve);

    for downloaded in [file(None, "war"), pom()] {
        registry
            .maven_downloaded(None, &downloaded, policy.clone())
            .await;
    }

    assert_eq!(policy.asked(), vec![digest_of(&war); 2]);
}

#[tokio::test]
async fn judges_the_other_files_of_a_release_of_several_main_archives_by_the_one_its_pom_packages()
{
    let war = bytes_of_a("war");
    let registry = enforcing_a_release_of(&[
        (pom(), pom_packaging("war")),
        (jar(), bytes_of_a("jar")),
        (file(None, "war"), war.clone()),
    ])
    .await;
    let policy = Deciding::always(PullDecision::Serve);

    registry
        .maven_downloaded(None, &pom(), policy.clone())
        .await;

    assert_eq!(policy.asked(), vec![digest_of(&war)]);
}

#[tokio::test]
async fn judges_a_main_archive_its_pom_does_not_package_by_its_own_verdict() {
    let jar_bytes = bytes_of_a("jar");
    let registry = enforcing_a_release_of(&[
        (pom(), pom_packaging("war")),
        (jar(), jar_bytes.clone()),
        (file(None, "war"), bytes_of_a("war")),
    ])
    .await;
    let policy = Deciding::always(PullDecision::Serve);

    registry
        .maven_downloaded(None, &jar(), policy.clone())
        .await;

    assert_eq!(policy.asked(), vec![digest_of(&jar_bytes)]);
}

#[tokio::test]
async fn refuses_the_other_files_of_a_release_of_several_main_archives_its_pom_packages_none_of() {
    let registry = enforcing_a_release_of(&[
        (pom(), pom_packaging("ear")),
        (jar(), bytes_of_a("jar")),
        (file(None, "war"), bytes_of_a("war")),
    ])
    .await;
    let policy = Deciding::always(PullDecision::Serve);

    let downloaded = registry
        .maven_downloaded(None, &pom(), policy.clone())
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Unjudgeable(UnjudgedRelease::SeveralMainArchives)
    ));
    assert_eq!(policy.asked().len(), 0);
}

#[tokio::test]
async fn refuses_the_other_files_of_a_release_of_several_main_archives_without_a_pom() {
    let registry = enforcing_a_release_of(&[
        (jar(), bytes_of_a("jar")),
        (file(None, "war"), bytes_of_a("war")),
        (sources(), bytes_of_a("sources jar")),
    ])
    .await;

    let downloaded = registry
        .maven_downloaded(None, &sources(), Deciding::always(PullDecision::Serve))
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Unjudgeable(UnjudgedRelease::SeveralMainArchives)
    ));
}

#[tokio::test]
async fn refuses_a_release_holding_only_a_classified_jar_in_a_repository_that_enforces_policy() {
    let registry = holding_a_release_without_a_main_jar(&[sources()]).await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &sources(), Deciding::always(PullDecision::Serve))
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Unjudgeable(UnjudgedRelease::NoMainArchive)
    ));
}

#[tokio::test]
async fn serves_a_release_of_a_pom_and_its_signature_in_a_repository_that_enforces_policy() {
    let registry = holding_a_release_without_a_main_jar(&[file(None, "pom.asc")]).await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &pom(), Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Served(_)));
}

#[tokio::test]
async fn serves_unjudged_a_gradle_platform_of_a_pom_and_its_module_metadata_in_a_repository_that_enforces_policy()
 {
    let registry =
        holding_a_release_without_a_main_jar(&[module_metadata(), file(None, "module.asc")]).await;
    registry.enforcing_policy().await;
    let policy = Deciding::always(refused());

    let mut downloads = Vec::new();
    for downloaded in [pom(), module_metadata(), file(None, "module.asc")] {
        downloads.push(
            registry
                .maven_downloaded(None, &downloaded, policy.clone())
                .await,
        );
    }

    assert!(
        downloads
            .iter()
            .all(|downloaded| matches!(downloaded, MavenDownloaded::Served(_)))
    );
    assert_eq!(policy.asked(), Vec::<String>::new());
}

#[tokio::test]
async fn refuses_any_other_file_of_a_release_beside_its_module_metadata_and_no_main_jar() {
    let registry = holding_a_release_without_a_main_jar(&[module_metadata(), sources()]).await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(
            None,
            &module_metadata(),
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Unjudgeable(UnjudgedRelease::NoMainArchive)
    ));
}

#[tokio::test]
async fn serves_a_war_release_in_a_repository_that_does_not_enforce_policy() {
    let registry = holding_a_release_without_a_main_jar(&[file(None, "war")]).await;

    let downloaded = registry
        .maven_downloaded(None, &file(None, "war"), Deciding::always(refused()))
        .await;

    assert!(matches!(downloaded, MavenDownloaded::Served(_)));
}

#[tokio::test]
async fn leaves_undecided_a_file_policy_is_still_judging_in_a_repository_that_enforces_it() {
    let (registry, _) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(None, &jar(), Deciding::always(PullDecision::RefuseUnjudged))
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Undecided(Undecided::BeingEvaluated)
    ));
}

#[tokio::test]
async fn leaves_undecided_a_release_whose_main_jar_s_composition_is_not_recorded_yet() {
    let (registry, _) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(
            None,
            &pom(),
            Deciding::always(PullDecision::RefuseCompositionNotRecorded),
        )
        .await;

    assert!(matches!(
        downloaded,
        MavenDownloaded::Undecided(Undecided::BeingEvaluated)
    ));
}

#[tokio::test]
async fn serves_a_file_no_verdict_judges_yet() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry.enforcing_policy().await;

    let downloaded = registry
        .maven_downloaded(
            None,
            &jar(),
            Deciding::always(PullDecision::ServeUnevaluated),
        )
        .await;

    assert_eq!(bytes_of(downloaded).await, Some(jar_bytes));
}

#[tokio::test]
async fn asks_no_policy_of_a_repository_that_does_not_enforce_it() {
    let (registry, jar_bytes) = holding_a_release().await;
    let policy = Deciding::always(refused());

    let downloaded = registry
        .maven_downloaded(None, &jar(), policy.clone())
        .await;

    assert_eq!(
        (bytes_of(downloaded).await, policy.asked().len()),
        (Some(jar_bytes), 0)
    );
}

#[tokio::test]
async fn serves_no_file_when_authorisation_cannot_answer_as_no_pull_is_served() {
    let (open, _) = holding_a_release().await;
    let undecided = open.deciding(crate::oci::Readable::Undecidable);

    let downloaded = undecided
        .maven_download(None, &jar(), Deciding::always(PullDecision::Serve))
        .await;

    assert!(matches!(
        downloaded,
        Err(PackageReadingUnavailable::Unavailable(_))
    ));
}

#[tokio::test]
async fn tells_the_size_of_a_deployed_file_without_asking_policy() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry.enforcing_policy().await;
    let policy = Deciding::always(refused());

    let size = registry.maven_size(None, &jar(), policy.clone()).await;

    assert_eq!(
        (size, policy.asked().len()),
        (Some(jar_bytes.len() as u64), 0)
    );
}

#[tokio::test]
async fn tells_no_size_to_a_caller_who_may_not_read_the_repository() {
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &bytes_of_a("jar"))
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let size = registry
        .maven_size(
            Some(&stranger),
            &jar(),
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert_eq!(size, None);
}

#[tokio::test]
async fn serves_a_file_s_checksum_without_asking_policy() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry.enforcing_policy().await;
    let policy = Deciding::always(refused());

    let checksum = registry
        .maven_checksum(None, &jar(), MavenChecksum::Sha1, policy.clone())
        .await;

    assert_eq!(
        (checksum, policy.asked().len()),
        (Some(hex(&Sha1::digest(&jar_bytes))), 0)
    );
}

#[tokio::test]
async fn keeps_no_checksum_of_a_file_never_deployed() {
    let (registry, _) = holding_a_release().await;

    let checksum = registry
        .maven_checksum(
            None,
            &file(Some("javadoc"), "jar"),
            MavenChecksum::Sha1,
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert_eq!(checksum, None);
}

#[tokio::test]
async fn keeps_no_checksum_for_a_caller_who_may_not_read_the_repository() {
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &bytes_of_a("jar"))
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    let checksum = registry
        .maven_checksum(
            Some(&stranger),
            &jar(),
            MavenChecksum::Sha1,
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert_eq!(checksum, None);
}

/// The schema's owner, which alone may rewrite a held file's deploy time.
async fn owner_of_the_schema() -> sqlx::PgPool {
    let url = std::env::var("VAUBAN_MIGRATION_DATABASE_URL")
        .expect("the migration database `just up` starts");
    sqlx::PgPool::connect(&url)
        .await
        .expect("the migration database answers")
}

fn version(version: &str) -> MavenCoordinates {
    MavenCoordinates {
        version: version.to_owned(),
        ..jar()
    }
}

async fn versions_in(registry: &Registry, bearer: Option<&str>) -> Option<Vec<String>> {
    registry
        .maven_versions(
            bearer,
            "com.acme",
            "app",
            Deciding::always(PullDecision::Serve),
        )
        .await
        .map(|listed| listed.versions)
}

#[tokio::test]
async fn lists_an_artifact_s_versions_in_the_order_they_were_first_deployed() {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    registry
        .deployed(None, version("1.1"), &bytes_of_a("jar"))
        .await
        .unwrap();
    registry
        .deployed(None, version("1.0"), &bytes_of_a("jar"))
        .await
        .unwrap();
    registry
        .deployed(None, file(None, "pom"), &bytes_of_a("pom"))
        .await
        .unwrap();

    assert_eq!(
        versions_in(&registry, None).await,
        Some(vec!["1.1".to_owned(), "1.0".to_owned()])
    );
}

#[tokio::test]
async fn dates_an_artifact_by_the_last_file_of_it_deployed() {
    let (registry, _) = holding_a_release().await;

    let listed = registry
        .maven_versions(
            None,
            "com.acme",
            "app",
            Deciding::always(PullDecision::Serve),
        )
        .await
        .expect("the artifact is held");

    assert_eq!(
        Some(listed.last_updated),
        registry.deployed_at(&pom()).await
    );
}

#[tokio::test]
async fn lists_no_versions_of_an_artifact_never_deployed() {
    let (registry, _) = holding_a_release().await;

    let listed = registry
        .maven_versions(
            None,
            "com.acme",
            "other",
            Deciding::always(PullDecision::Serve),
        )
        .await;

    assert_eq!(listed, None);
}

#[tokio::test]
async fn lists_no_versions_to_a_caller_who_may_not_read_the_repository() {
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &bytes_of_a("jar"))
        .await
        .unwrap();
    let stranger = registry.holder(&[], &[]).await;

    assert_eq!(versions_in(&registry, Some(&stranger)).await, None);
}

#[tokio::test]
async fn lists_versions_first_deployed_at_the_same_instant_by_their_text() {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    registry
        .deployed(None, version("1.1"), &bytes_of_a("jar"))
        .await
        .unwrap();
    registry
        .deployed(None, version("1.0"), &bytes_of_a("jar"))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE maven_file SET deployed_at = '2026-12-01T09:00:00Z'
         WHERE repository_id = (SELECT id FROM repository WHERE name = $1)",
    )
    .bind(registry.repository().to_string())
    .execute(&owner_of_the_schema().await)
    .await
    .expect("the deploys are dated alike");

    assert_eq!(
        versions_in(&registry, None).await,
        Some(vec!["1.0".to_owned(), "1.1".to_owned()])
    );
}

#[tokio::test]
async fn lists_no_versions_of_an_artifact_whose_files_were_all_withdrawn() {
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await;
    let jar_bytes = bytes_of_a("jar");
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let wrong_sha1 = hex(&Sha1::digest(b"other bytes"));
    let _ = registry
        .verified(None, &jar(), MavenChecksum::Sha1, Some(&wrong_sha1))
        .await;

    assert_eq!(versions_in(&registry, None).await, None);
}

/// The refused pulls `registry` accounted for so far.
fn refused_pulls(registry: &Registry) -> Vec<crate::oci::Accounted> {
    registry
        .accounted()
        .into_iter()
        .filter(|accounted| matches!(accounted, crate::oci::Accounted::PullRefused { .. }))
        .collect()
}

#[tokio::test]
async fn accounts_for_a_file_policy_refuses_naming_its_release_s_main_archive_and_its_refusal() {
    let (registry, jar_bytes) = holding_a_release().await;
    registry.enforcing_policy().await;

    registry
        .maven_downloaded(None, &pom(), Deciding::always(refused()))
        .await;

    assert_eq!(
        refused_pulls(&registry),
        [crate::oci::Accounted::PullRefused {
            repository: registry.name.clone(),
            digest: format!("sha256:{}", hex(&Sha256::digest(&jar_bytes))),
            refusal: "dn_0000".to_owned(),
        }]
    );
}
