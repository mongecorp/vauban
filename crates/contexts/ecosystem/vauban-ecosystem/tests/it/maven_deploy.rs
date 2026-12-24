//! `mvn deploy`'s writes: each file, the checksums Maven writes beside it, and the artifact's
//! metadata, which Vauban generates itself.

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use vauban_ecosystem::application::port::MavenDeployRefused;
use vauban_ecosystem::domain::{ChecksumAlgorithm, MavenPath};
use vauban_ecosystem::infrastructure::http::maven::{Maven, router};

use crate::maven::Declared;
use crate::support::{Answer, Deployments, Downloads, TOKEN, Tokens, answered};

const JAR: &str = "/maven/team/java/com/acme/app/1.0/app-1.0.jar";
const SHA1: &str = "A9993E364706816ABA3E25717850C26C9CD0D89D";

async fn put(deployments: Deployments, path: &str, token: Option<&str>, body: &str) -> Answer {
    let mut request = Request::builder().method(Method::PUT).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    answered(
        router(Maven::new(
            Tokens,
            Tokens,
            Declared,
            deployments,
            Downloads::default(),
        )),
        request
            .body(Body::from(body.to_owned()))
            .expect("a request"),
    )
    .await
}

fn jar() -> MavenPath {
    "com/acme/app/1.0/app-1.0.jar"
        .parse()
        .expect("a Maven path")
}

#[tokio::test]
async fn deploys_a_file_with_the_bytes_it_was_sent() {
    let deployments = Deployments::default();

    let answer = put(deployments.clone(), JAR, Some(TOKEN), "a jar's bytes").await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(
        deployments.deployed.lock().unwrap().clone(),
        vec![(jar(), b"a jar's bytes".to_vec())]
    );
}

#[tokio::test]
async fn answers_the_same_bytes_deployed_again_as_already_held() {
    let deployments = Deployments::default();
    put(deployments.clone(), JAR, Some(TOKEN), "a jar's bytes").await;

    let answer = put(deployments, JAR, Some(TOKEN), "a jar's bytes").await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn checks_a_checksum_beside_a_file_as_its_body_states_it() {
    let deployments = Deployments::default();

    let answer = put(
        deployments.clone(),
        &format!("{JAR}.sha1"),
        Some(TOKEN),
        &format!("{SHA1}  app-1.0.jar\n"),
    )
    .await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(
        deployments.verified.lock().unwrap().clone(),
        vec![(
            jar(),
            ChecksumAlgorithm::Sha1,
            Some(SHA1.to_ascii_lowercase())
        )]
    );
}

#[tokio::test]
async fn accepts_the_artifact_s_metadata_and_deploys_nothing_of_it() {
    let deployments = Deployments::default();

    let answers = [
        put(
            deployments.clone(),
            "/maven/team/java/com/acme/app/maven-metadata.xml",
            Some(TOKEN),
            "<metadata/>",
        )
        .await,
        put(
            deployments.clone(),
            "/maven/team/java/com/acme/app/maven-metadata.xml.sha1",
            Some(TOKEN),
            SHA1,
        )
        .await,
    ];

    assert_eq!(
        answers.map(|answer| answer.status),
        [StatusCode::CREATED, StatusCode::CREATED]
    );
    assert!(deployments.deployed.lock().unwrap().is_empty());
    assert!(deployments.verified.lock().unwrap().is_empty());
}

#[tokio::test]
async fn deploys_a_snapshot_build_s_file_under_the_build_s_version() {
    let deployments = Deployments::default();

    let answer = put(
        deployments.clone(),
        "/maven/team/java/com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar",
        Some(TOKEN),
        "a build's bytes",
    )
    .await;

    let build: MavenPath = "com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar"
        .parse()
        .expect("a Maven path");
    assert_eq!(answer.status, StatusCode::CREATED);
    assert_eq!(
        deployments.deployed.lock().unwrap().clone(),
        vec![(build, b"a build's bytes".to_vec())]
    );
}

#[tokio::test]
async fn accepts_a_snapshot_s_metadata_and_deploys_nothing_of_it() {
    let deployments = Deployments::default();

    let answer = put(
        deployments.clone(),
        "/maven/team/java/com/acme/app/1.0-SNAPSHOT/maven-metadata.xml",
        Some(TOKEN),
        "<metadata/>",
    )
    .await;

    assert_eq!(answer.status, StatusCode::CREATED);
    assert!(deployments.deployed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refuses_a_snapshot_file_named_for_no_build() {
    let deployments = Deployments::default();

    let answer = put(
        deployments.clone(),
        "/maven/team/java/com/acme/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar",
        Some(TOKEN),
        "bytes",
    )
    .await;

    assert_eq!(
        (answer.status, answer.text.as_str()),
        (
            StatusCode::BAD_REQUEST,
            "A snapshot is deployed under its build's timestamp and number; this file names none\n"
        )
    );
    assert!(deployments.deployed.lock().unwrap().is_empty());
}

#[tokio::test]
async fn refuses_a_write_to_a_path_maven_s_layout_does_not_name() {
    let answer = put(
        Deployments::default(),
        "/maven/team/java/com/acme/app/1.0/other-1.0.jar",
        Some(TOKEN),
        "bytes",
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn asks_an_anonymous_deployer_to_sign_in() {
    let answer = put(
        Deployments::refusing(|| MavenDeployRefused::NotPermitted),
        "/maven/open/com/acme/app/1.0/app-1.0.jar",
        None,
        "bytes",
    )
    .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
}

/// The status each refusal is answered with, for a signed-in deployer.
async fn answered_with(refusal: fn() -> MavenDeployRefused, path: &str) -> StatusCode {
    put(Deployments::refusing(refusal), path, Some(TOKEN), "bytes")
        .await
        .status
}

#[tokio::test]
async fn answers_each_refusal_of_a_file_with_its_status() {
    let answers = [
        answered_with(|| MavenDeployRefused::NotPermitted, JAR).await,
        answered_with(|| MavenDeployRefused::Retired, JAR).await,
        answered_with(|| MavenDeployRefused::Virtual("team/java".to_owned()), JAR).await,
        answered_with(|| MavenDeployRefused::Remote("team/java".to_owned()), JAR).await,
        answered_with(|| MavenDeployRefused::Taken, JAR).await,
        answered_with(|| MavenDeployRefused::QuotaExceeded, JAR).await,
        answered_with(|| MavenDeployRefused::TooLarge, JAR).await,
        answered_with(|| MavenDeployRefused::Unavailable("down".into()), JAR).await,
    ];

    assert_eq!(
        answers,
        [
            StatusCode::FORBIDDEN,
            StatusCode::FORBIDDEN,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::CONFLICT,
            StatusCode::FORBIDDEN,
            StatusCode::PAYLOAD_TOO_LARGE,
            StatusCode::SERVICE_UNAVAILABLE,
        ]
    );
}

#[tokio::test]
async fn says_where_to_deploy_instead_of_a_virtual_or_remote_repository() {
    let said = |refusal: fn() -> MavenDeployRefused| async move {
        let answer = put(Deployments::refusing(refusal), JAR, Some(TOKEN), "bytes").await;
        answer.text.trim_end().to_owned()
    };

    assert_eq!(
        [
            said(|| MavenDeployRefused::Virtual("team/java".to_owned())).await,
            said(|| MavenDeployRefused::Remote("central".to_owned())).await,
        ],
        [
            "team/java is a virtual repository: it takes no deploy. \
             Deploy to a local repository it lists.",
            "central is a remote repository: it takes no deploy. Deploy to a local repository.",
        ]
    );
}

#[tokio::test]
async fn answers_each_refusal_of_a_checksum_with_its_status() {
    let checksum = format!("{JAR}.sha1");

    let answers = [
        answered_with(|| MavenDeployRefused::Mismatch, &checksum).await,
        answered_with(|| MavenDeployRefused::NotDeployed, &checksum).await,
    ];

    assert_eq!(answers, [StatusCode::BAD_REQUEST, StatusCode::NOT_FOUND]);
}

#[tokio::test]
async fn refuses_the_artifact_s_metadata_from_a_caller_who_may_not_deploy() {
    let answer = answered_with(
        || MavenDeployRefused::NotPermitted,
        "/maven/team/java/com/acme/app/maven-metadata.xml",
    )
    .await;

    assert_eq!(answer, StatusCode::FORBIDDEN);
}
