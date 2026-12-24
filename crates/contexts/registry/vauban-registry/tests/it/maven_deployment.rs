//! A Maven file deployed into the repository that holds it, by digest, with the checksums Maven
//! writes beside it verified against its bytes.

use crate::oci::Registry;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha512};
use vauban_identity_contract::Action;
use vauban_registry::application::{ChecksumRefused, DeployRefused, Deployed};
use vauban_registry::contract::{HeldMediaTypes, MAVEN_JAR, ReferencedBlobs};
use vauban_registry::domain::{FileChecksums, MavenChecksum, MavenCoordinates};
use vauban_registry::infrastructure::postgres::{PostgresPlacements, PostgresReferencedBlobs};
use vauban_storage::contract::Digest;

/// A jar's bytes, of this spec's own, so no other spec holds its blob.
fn jar_bytes() -> Vec<u8> {
    format!("a jar {}", uuid::Uuid::now_v7()).into_bytes()
}

fn maven_repository() -> String {
    format!("java/{}", uuid::Uuid::now_v7().simple())
}

async fn maven_registry() -> Registry {
    Registry::declaring_all(&[format!("{};ecosystem=maven", maven_repository())]).await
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn checksums_of(bytes: &[u8]) -> FileChecksums {
    FileChecksums {
        sha1: hex(&Sha1::digest(bytes)),
        md5: hex(&Md5::digest(bytes)),
        sha256: hex(&Sha256::digest(bytes)),
        sha512: hex(&Sha512::digest(bytes)),
    }
}

#[tokio::test]
async fn answers_a_first_deploy_as_held() {
    let registry = maven_registry().await;

    let deployed = registry.deployed(None, jar(), &jar_bytes()).await;

    assert!(matches!(deployed, Ok(Deployed::Held)), "{deployed:?}");
}

#[tokio::test]
async fn holds_a_deployed_file_with_its_bytes_checksums() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn counts_a_reference_on_the_deployed_file_s_blob() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    assert_eq!(registry.reference_count(&digest).await, Some(1));
}

#[tokio::test]
async fn refuses_other_bytes_deployed_under_a_released_coordinate() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let refused = registry.deployed(None, jar(), b"other bytes").await;

    assert!(matches!(refused, Err(DeployRefused::Taken)), "{refused:?}");
    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn accepts_the_same_bytes_deployed_again_under_a_released_coordinate() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let retried = registry.deployed(None, jar(), &jar_bytes).await;

    assert!(matches!(retried, Ok(Deployed::AlreadyHeld)), "{retried:?}");
}

#[tokio::test]
async fn keeps_the_first_deploy_of_bytes_deployed_again() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let deployed_at = registry.deployed_at(&jar()).await;

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    assert_eq!(registry.deployed_at(&jar()).await, deployed_at);
}

#[tokio::test]
async fn counts_bytes_deployed_again_once_in_usage_and_on_their_blob() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    assert_eq!(
        (
            registry.usage().await,
            registry.reference_count(&digest).await
        ),
        (jar_bytes.len() as u64, Some(1))
    );
}

#[tokio::test]
async fn ingests_a_main_jar_deployed_again_with_the_same_bytes_once() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    assert_eq!(registry.ingested(&digest).await.len(), 1);
}

#[tokio::test]
async fn accepts_the_same_bytes_deployed_twice_at_once() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    let (first, second) = tokio::join!(
        registry.deployed(None, jar(), &jar_bytes),
        registry.deployed(None, jar(), &jar_bytes)
    );

    let mut outcomes = [first.unwrap(), second.unwrap()];
    outcomes.sort_by_key(|outcome| *outcome == Deployed::AlreadyHeld);
    assert_eq!(outcomes, [Deployed::Held, Deployed::AlreadyHeld]);
}

#[tokio::test]
async fn refuses_a_file_that_would_take_the_repository_past_its_quota_and_keeps_nothing() {
    let jar_bytes = jar_bytes();
    let registry =
        Registry::declaring_all(&[format!("{};ecosystem=maven;quota=4", maven_repository())]).await;

    let refused = registry.deployed(None, jar(), &jar_bytes).await;

    assert!(
        matches!(refused, Err(DeployRefused::QuotaExceeded)),
        "{refused:?}"
    );
    assert_eq!(registry.kept_file(&jar()).await, None);
}

#[tokio::test]
async fn counts_a_deployed_file_in_its_repository_s_usage() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    assert_eq!(registry.usage().await, jar_bytes.len() as u64);
}

#[tokio::test]
async fn refuses_a_file_larger_than_a_repository_takes_and_keeps_nothing() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    let refused = registry
        .deployed_at_most(None, jar(), &jar_bytes, jar_bytes.len() as u64 - 1)
        .await;

    assert!(
        matches!(refused, Err(DeployRefused::TooLarge)),
        "{refused:?}"
    );
    assert_eq!(registry.kept_file(&jar()).await, None);
}

#[tokio::test]
async fn refuses_a_caller_who_may_only_read_the_repository() {
    let jar_bytes = jar_bytes();
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry.deployed(Some(&reader), jar(), &jar_bytes).await;

    assert!(
        matches!(refused, Err(DeployRefused::NotPermitted(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn refuses_a_caller_who_may_only_read_the_repository_the_bytes_it_holds() {
    let jar_bytes = jar_bytes();
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &jar_bytes)
        .await
        .unwrap();

    let refused = registry.deployed(Some(&reader), jar(), &jar_bytes).await;

    assert!(
        matches!(refused, Err(DeployRefused::NotPermitted(_))),
        "{refused:?}"
    );
}

/// A virtual Maven repository over a local one, both guarded, and its name.
async fn a_guarded_virtual_repository() -> (Registry, String) {
    let (name, member) = (maven_repository(), maven_repository());
    let declared = [
        format!("{name}=[{member}];ecosystem=maven"),
        format!("{member};ecosystem=maven"),
    ];
    (Registry::guarded(&declared, &[]).await, name)
}

/// A remote Maven repository, guarded, and its name.
async fn a_guarded_remote_repository() -> (Registry, String) {
    let name = maven_repository();
    let declared = [format!("{name}=http://127.0.0.1:9/maven2;ecosystem=maven")];
    (Registry::guarded(&declared, &[]).await, name)
}

#[tokio::test]
async fn tells_a_reader_that_a_virtual_repository_takes_no_deploy() {
    let (registry, name) = a_guarded_virtual_repository().await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry.deployed(Some(&reader), jar(), &jar_bytes()).await;

    assert!(
        matches!(refused, Err(DeployRefused::Virtual(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn tells_a_reader_that_a_remote_repository_takes_no_deploy() {
    let (registry, name) = a_guarded_remote_repository().await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry.deployed(Some(&reader), jar(), &jar_bytes()).await;

    assert!(
        matches!(refused, Err(DeployRefused::Remote(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn tells_a_caller_who_may_not_read_a_virtual_or_remote_repository_only_that_it_may_not_deploy()
 {
    for (registry, name) in [
        a_guarded_virtual_repository().await,
        a_guarded_remote_repository().await,
    ] {
        let stranger = registry.holder(&[Action::Promote], &[&name]).await;

        let refused = registry
            .deployed(Some(&stranger), jar(), &jar_bytes())
            .await;

        assert!(
            matches!(refused, Err(DeployRefused::NotPermitted(_))),
            "{refused:?}"
        );
    }
}

#[tokio::test]
async fn refuses_a_file_deployed_into_a_retired_repository() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.retire().await;

    let refused = registry.deployed(None, jar(), &jar_bytes).await;

    assert!(
        matches!(refused, Err(DeployRefused::Retired(_))),
        "{refused:?}"
    );
}

#[tokio::test]
async fn ingests_a_release_s_main_jar_as_a_java_archive() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let ingested = registry
        .ingested(&format!("sha256:{}", checksums_of(&jar_bytes).sha256))
        .await;
    assert_eq!(
        ingested
            .iter()
            .map(|event| event["media_type"].clone())
            .collect::<Vec<_>>(),
        vec![serde_json::json!(MAVEN_JAR)]
    );
}

#[tokio::test]
async fn ingests_a_snapshot_build_s_main_jar_as_held_at_its_base_version() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    let build = MavenCoordinates {
        version: "1.0-20261223.021500-1".to_owned(),
        ..jar()
    };

    registry.deployed(None, build, &jar_bytes).await.unwrap();

    let ingested = registry
        .ingested(&format!("sha256:{}", checksums_of(&jar_bytes).sha256))
        .await;
    assert_eq!(
        ingested
            .iter()
            .map(|event| event["held_as"]["version"].clone())
            .collect::<Vec<_>>(),
        vec![serde_json::json!("1.0-SNAPSHOT")]
    );
}

#[tokio::test]
async fn ingests_a_release_s_main_war_ear_or_aar_as_a_java_archive() {
    let registry = maven_registry().await;
    let mut media_types = Vec::new();
    for extension in ["war", "ear", "aar"] {
        let bytes = format!("a {extension} {}", uuid::Uuid::now_v7()).into_bytes();
        let release = MavenCoordinates {
            version: format!("1.0-{extension}"),
            ..file(None, extension)
        };
        registry.deployed(None, release, &bytes).await.unwrap();
        let ingested = registry
            .ingested(&format!("sha256:{}", checksums_of(&bytes).sha256))
            .await;
        media_types.extend(ingested.iter().map(|event| event["media_type"].clone()));
    }

    assert_eq!(media_types, vec![serde_json::json!(MAVEN_JAR); 3]);
}

#[tokio::test]
async fn ingests_nothing_for_a_pom_or_a_classified_jar() {
    let registry = maven_registry().await;
    let (pom, sources) = (b"a pom".as_slice(), b"its sources".as_slice());

    registry
        .deployed(None, file(None, "pom"), pom)
        .await
        .unwrap();
    registry
        .deployed(None, file(Some("sources"), "jar"), sources)
        .await
        .unwrap();

    let ingested = [
        registry
            .ingested(&format!("sha256:{}", checksums_of(pom).sha256))
            .await,
        registry
            .ingested(&format!("sha256:{}", checksums_of(sources).sha256))
            .await,
    ];
    assert_eq!(ingested, [Vec::<serde_json::Value>::new(), Vec::new()]);
}

#[tokio::test]
async fn accepts_each_checksum_matching_the_file() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let checksums = checksums_of(&jar_bytes);

    for algorithm in [
        MavenChecksum::Sha1,
        MavenChecksum::Md5,
        MavenChecksum::Sha256,
        MavenChecksum::Sha512,
    ] {
        let verified = registry
            .verified(None, &jar(), algorithm, Some(checksums.by(algorithm)))
            .await;
        assert!(verified.is_ok(), "{algorithm:?}: {verified:?}");
    }
}

#[tokio::test]
async fn withdraws_a_file_its_deployer_sends_a_wrong_checksum_for_as_the_deploy_goes() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let refused = registry
        .verified(
            None,
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(b"other").sha1),
        )
        .await;

    assert!(
        matches!(refused, Err(ChecksumRefused::Withdrawn)),
        "{refused:?}"
    );
    assert_eq!(registry.kept_file(&jar()).await, None);
}

#[tokio::test]
async fn keeps_a_file_another_writer_sends_a_wrong_checksum_for() {
    let jar_bytes = jar_bytes();
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let deployer = registry.holder(&[Action::Write], &[&name]).await;
    let other = registry.holder(&[Action::Write], &[&name]).await;
    registry
        .deployed(Some(&deployer), jar(), &jar_bytes)
        .await
        .unwrap();

    let refused = registry
        .verified(
            Some(&other),
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(b"other").sha1),
        )
        .await;

    assert!(
        matches!(refused, Err(ChecksumRefused::Mismatch)),
        "{refused:?}"
    );
    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn keeps_a_file_its_deployer_sends_a_wrong_checksum_for_once_the_deploy_is_past() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let refused = registry
        .verified_within(
            None,
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(b"other").sha1),
            time::Duration::ZERO,
        )
        .await;

    assert!(
        matches!(refused, Err(ChecksumRefused::Mismatch)),
        "{refused:?}"
    );
    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn keeps_a_file_whose_checksum_states_no_digest() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    let refused = registry
        .verified(None, &jar(), MavenChecksum::Sha1, None)
        .await;

    assert!(
        matches!(refused, Err(ChecksumRefused::Mismatch)),
        "{refused:?}"
    );
    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn takes_a_corrected_deploy_once_a_mismatched_file_is_withdrawn() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), b"corrupted").await.unwrap();
    registry
        .verified(
            None,
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(&jar_bytes).sha1),
        )
        .await
        .unwrap_err();

    let deployed = registry.deployed(None, jar(), &jar_bytes).await;

    assert!(deployed.is_ok(), "{deployed:?}");
}

#[tokio::test]
async fn releases_the_withdrawn_file_s_reference_on_its_blob() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    registry
        .verified(
            None,
            &jar(),
            MavenChecksum::Md5,
            Some(&checksums_of(b"other").md5),
        )
        .await
        .unwrap_err();

    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    assert_eq!(registry.reference_count(&digest).await, Some(0));
}

#[tokio::test]
async fn releases_a_file_s_blob_once_when_two_wrong_checksums_withdraw_it_at_once() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let (jar, wrong) = (jar(), checksums_of(b"other"));

    let _ = tokio::join!(
        registry.verified(None, &jar, MavenChecksum::Sha1, Some(&wrong.sha1)),
        registry.verified(None, &jar, MavenChecksum::Md5, Some(&wrong.md5))
    );

    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    assert_eq!(
        (
            registry.kept_file(&jar).await,
            registry.reference_count(&digest).await,
            registry.usage().await
        ),
        (None, Some(0), 0)
    );
}

#[tokio::test]
async fn keeps_a_corrected_deploy_when_bytes_no_longer_held_are_withdrawn() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), b"corrupted").await.unwrap();
    let corrupted = format!("sha256:{}", checksums_of(b"corrupted").sha256);
    registry.withdrawn(&jar(), &corrupted).await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();

    registry.withdrawn(&jar(), &corrupted).await;

    assert_eq!(
        registry.kept_file(&jar()).await,
        Some(checksums_of(&jar_bytes))
    );
}

#[tokio::test]
async fn answers_a_checksum_of_a_file_not_deployed_as_not_deployed() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;

    let refused = registry
        .verified(
            None,
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(&jar_bytes).sha1),
        )
        .await;

    assert!(
        matches!(refused, Err(ChecksumRefused::NotDeployed)),
        "{refused:?}"
    );
}

#[tokio::test]
async fn refuses_a_checksum_from_a_caller_who_may_only_read_the_repository() {
    let jar_bytes = jar_bytes();
    let name = maven_repository();
    let registry = Registry::guarded(&[format!("{name};ecosystem=maven")], &[]).await;
    let reader = registry.holder(&[Action::Read], &[&name]).await;

    let refused = registry
        .verified(
            Some(&reader),
            &jar(),
            MavenChecksum::Sha1,
            Some(&checksums_of(&jar_bytes).sha1),
        )
        .await;

    assert!(
        matches!(
            refused,
            Err(ChecksumRefused::Refused(DeployRefused::NotPermitted(_)))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn holds_a_release_s_main_jar_as_a_java_archive_and_its_classified_jar_as_nothing() {
    let registry = maven_registry().await;
    let (main, sources) = (jar_bytes(), jar_bytes());
    registry.deployed(None, jar(), &main).await.unwrap();
    registry
        .deployed(None, file(Some("sources"), "jar"), &sources)
        .await
        .unwrap();
    let placements = PostgresPlacements::new(registry.pool());
    let digest = |bytes: &[u8]| -> Digest {
        format!("sha256:{}", checksums_of(bytes).sha256)
            .parse()
            .expect("a digest")
    };

    let held = [
        placements.media_types_of(&digest(&main)).await,
        placements.media_types_of(&digest(&sources)).await,
    ]
    .map(|held| held.expect("readable"));

    assert_eq!(held, [vec![MAVEN_JAR.to_owned()], Vec::<String>::new()]);
}

#[tokio::test]
async fn names_the_repository_a_deployed_file_is_held_in_as_its_blob_s_holder_whatever_its_count() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    sqlx::query("UPDATE blob SET reference_count = 0 WHERE digest = $1")
        .bind(&digest)
        .execute(&registry.pool())
        .await
        .expect("the count is set");

    let holders = PostgresReferencedBlobs::new(registry.pool())
        .holders(&digest.parse().expect("a digest"))
        .await
        .expect("the references are readable");

    assert_eq!(holders, vec![registry.name.clone()]);
}

#[tokio::test]
async fn raises_the_count_of_a_blob_a_deployed_file_holds_back_to_one() {
    let jar_bytes = jar_bytes();
    let registry = maven_registry().await;
    registry.deployed(None, jar(), &jar_bytes).await.unwrap();
    let digest = format!("sha256:{}", checksums_of(&jar_bytes).sha256);
    sqlx::query("UPDATE blob SET reference_count = 0 WHERE digest = $1")
        .bind(&digest)
        .execute(&registry.pool())
        .await
        .expect("the count is set");

    PostgresReferencedBlobs::new(registry.pool())
        .raise_low_counts()
        .await
        .expect("the references are readable");

    assert_eq!(registry.reference_count(&digest).await, Some(1));
}
