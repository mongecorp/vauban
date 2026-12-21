//! Every registry request asks who it is and what they may do: reads need read, writes need write, and a client without a token is sent for one.

use crate::oci;

use axum::http::{Method, StatusCode};
use oci::{Readable, Registry};
use vauban_identity_contract::Action;

fn named(prefix: &str) -> String {
    format!("{prefix}/{}", uuid::Uuid::now_v7().simple())
}

const HOST: (&str, &str) = ("host", "registry.example");

/// A guarded repository holding one image tagged `1.0`, pushed by a writer; nobody else may read.
async fn guarded() -> (Registry, String, String) {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let writer = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let (pushed, digest) = registry.pushed_manifest_as(&writer, &name, "1.0").await;
    assert_eq!(pushed.status, StatusCode::CREATED);
    (registry, name, digest)
}

fn bearing(bearer: &str) -> String {
    format!("Bearer {bearer}")
}

#[tokio::test]
async fn sends_a_reader_without_a_token_for_one() {
    let (registry, name, _) = guarded().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[HOST],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(answer.error_code().as_deref(), Some("UNAUTHORIZED"));
    assert_eq!(
        answer.header("www-authenticate"),
        Some(
            format!(
                "Bearer realm=\"http://registry.example/v2/token\",service=\"vauban\",scope=\"repository:{name}:pull\""
            )
            .as_str()
        )
    );
}

#[tokio::test]
async fn sends_a_pusher_without_a_token_for_one_that_may_push() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;

    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            &[HOST],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(answer
        .header("www-authenticate")
        .unwrap()
        .contains(&format!("realm=\"http://registry.example/v2/token\",service=\"vauban\",scope=\"repository:{name}:pull,push\"")));
}

#[tokio::test]
async fn a_principal_who_may_write_pushes() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let writer = registry.holder(&[Action::Write], &[name.as_str()]).await;

    let (answer, _) = registry.pushed_manifest_as(&writer, &name, "1.0").await;

    assert_eq!(answer.status, StatusCode::CREATED);
}

#[tokio::test]
async fn a_principal_who_may_only_read_is_denied_a_push() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let reader = registry.holder(&[Action::Read], &[name.as_str()]).await;

    let (answer, _) = registry.pushed_manifest_as(&reader, &name, "1.0").await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
    assert_eq!(answer.error_code().as_deref(), Some("DENIED"));
}

#[tokio::test]
async fn a_write_permission_binds_to_its_repository_alone() {
    let (team, other) = (named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[team.clone(), other.clone()], &[]).await;
    let writer = registry.holder(&[Action::Write], &[team.as_str()]).await;

    let (answer, _) = registry.pushed_manifest_as(&writer, &other, "1.0").await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_principal_who_may_read_pulls() {
    let (registry, name, _) = guarded().await;
    let reader = registry.holder(&[Action::Read], &[name.as_str()]).await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[("authorization", &bearing(&reader))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_principal_who_may_not_read_is_denied_a_pull() {
    let (registry, name, _) = guarded().await;
    let stranger = registry.holder(&[], &[]).await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[("authorization", &bearing(&stranger))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_token_that_names_nobody_is_sent_for_another() {
    let (registry, name, _) = guarded().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[HOST, ("authorization", "Bearer revoked-or-forged")],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert!(answer.header("www-authenticate").is_some());
}

#[tokio::test]
async fn a_refusal_never_repeats_the_token() {
    let (registry, name, _) = guarded().await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[("authorization", "Bearer secret-looking-token-value")],
            Vec::new(),
        )
        .await;

    let text = String::from_utf8_lossy(&answer.body).into_owned();
    assert!(!text.contains("secret-looking-token-value"));
    assert!(
        !answer
            .header("www-authenticate")
            .unwrap()
            .contains("secret-looking")
    );
}

#[tokio::test]
async fn the_base_sends_a_client_without_a_token_for_one() {
    let registry = Registry::start().await;

    let answer = registry
        .send(Method::GET, "/v2/", &[HOST], Vec::new())
        .await;

    assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        answer.header("www-authenticate"),
        Some("Bearer realm=\"http://registry.example/v2/token\",service=\"vauban\"")
    );
}

#[tokio::test]
async fn the_base_answers_a_client_holding_a_token() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let holder = registry.holder(&[], &[]).await;

    let answer = registry
        .send(
            Method::GET,
            "/v2/",
            &[("authorization", &bearing(&holder))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_deletion_is_accounted_to_the_principal_who_deleted() {
    let (registry, name, digest) = guarded().await;
    let deleter = registry.holder(&[Action::Write], &[name.as_str()]).await;

    let answer = registry
        .send(
            Method::DELETE,
            &format!("/v2/{name}/manifests/{digest}"),
            &[("authorization", &bearing(&deleter))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::ACCEPTED);
    let actors = registry.accounted_actors();
    assert_eq!(actors.len(), 1);
    assert_ne!(
        actors[0].principal(),
        vauban_identity_contract::PrincipalId::ANONYMOUS
    );
}

#[tokio::test]
async fn a_deletion_is_accounted_with_the_token_its_deleter_presented() {
    let (registry, name, digest) = guarded().await;
    let deleter = registry.holder(&[Action::Write], &[name.as_str()]).await;

    registry
        .send(
            Method::DELETE,
            &format!("/v2/{name}/manifests/{digest}"),
            &[("authorization", &bearing(&deleter))],
            Vec::new(),
        )
        .await;

    assert_ne!(registry.accounted_actors()[0].token(), None);
}

#[tokio::test]
async fn a_blob_is_mounted_only_from_a_repository_the_pusher_may_read() {
    let (hidden, mine) = (named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[hidden.clone(), mine.clone()], &[]).await;
    let (blob, _) = registry.stored_blob(128).await;
    let writer = registry.holder(&[Action::Write], &[mine.as_str()]).await;

    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{mine}/blobs/uploads/?mount={blob}&from={hidden}"),
            &[("authorization", &bearing(&writer))],
            Vec::new(),
        )
        .await;

    assert_eq!(
        answer.status,
        StatusCode::ACCEPTED,
        "an upload starts instead"
    );
}

#[tokio::test]
async fn a_blob_is_mounted_from_a_repository_the_pusher_may_read() {
    let (shared, mine) = (named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[shared.clone(), mine.clone()], &[]).await;
    let (blob, _) = registry.stored_blob(128).await;
    let reader_writer = registry
        .holder(
            &[Action::Write, Action::Read],
            &[mine.as_str(), shared.as_str()],
        )
        .await;

    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{mine}/blobs/uploads/?mount={blob}&from={shared}"),
            &[("authorization", &bearing(&reader_writer))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::CREATED);
}

#[tokio::test]
async fn refuses_a_pull_when_authorisation_cannot_answer() {
    let name = named("guarded");
    let open = Registry::declaring_all(std::slice::from_ref(&name)).await;
    open.pushed_manifest_into(&name, "1.0").await;
    let undecided = open.deciding(Readable::Undecidable);

    let answer = undecided
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_a_pull_when_who_is_asking_cannot_be_told() {
    let name = named("guarded");
    let open = Registry::declaring_all(std::slice::from_ref(&name)).await;
    open.pushed_manifest_into(&name, "1.0").await;
    let undecided = open.deciding(Readable::Undecidable);

    let answer = undecided
        .send(
            Method::GET,
            &format!("/v2/{name}/manifests/1.0"),
            &[("authorization", &bearing("some-token"))],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn refuses_a_push_when_authorisation_cannot_answer() {
    let name = named("guarded");
    let undecided = Registry::declaring_all(std::slice::from_ref(&name))
        .await
        .deciding(Readable::Undecidable);

    let answer = undecided
        .send(
            Method::POST,
            &format!("/v2/{name}/blobs/uploads/"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn asks_on_every_read() {
    let (registry, name, _) = guarded().await;
    let reader = registry.holder(&[Action::Read], &[name.as_str()]).await;
    let uri = format!("/v2/{name}/manifests/1.0");
    let authorization = bearing(&reader);
    let before = registry.read_checks();

    registry
        .send(
            Method::GET,
            &uri,
            &[("authorization", &authorization)],
            Vec::new(),
        )
        .await;
    registry
        .send(
            Method::GET,
            &uri,
            &[("authorization", &authorization)],
            Vec::new(),
        )
        .await;

    assert_eq!(registry.read_checks() - before, 2);
}

#[tokio::test]
async fn a_virtual_repository_resolves_only_through_members_the_reader_may_read() {
    let prefix = named("group");
    let declarations = [
        format!("{prefix}/all=[{prefix}/first+{prefix}/second]"),
        format!("{prefix}/first/app"),
        format!("{prefix}/second/app"),
    ];
    let readable = [format!("{prefix}/all"), format!("{prefix}/second/app")];
    let registry = Registry::guarded(
        &declarations,
        &readable.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .await;
    let (first, second) = (
        format!("{prefix}/first/app"),
        format!("{prefix}/second/app"),
    );
    let writer = registry
        .holder(&[Action::Write], &[first.as_str(), second.as_str()])
        .await;
    registry.pushed_manifest_as(&writer, &first, "1.0").await;
    let (_, digest) = registry.pushed_manifest_as(&writer, &second, "1.0").await;

    let answer = registry
        .send(
            Method::GET,
            &format!("/v2/{prefix}/all/app/manifests/1.0"),
            &[],
            Vec::new(),
        )
        .await;

    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.header("docker-content-digest"),
        Some(digest.as_str())
    );
}

/// A fresh blob uploaded into `repository` in one request, as `bearer`; returns its digest.
async fn uploaded_as(registry: &Registry, bearer: &str, repository: &str, size: usize) -> String {
    let (digest, content) = oci::blob(size);
    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{repository}/blobs/uploads/?digest={digest}"),
            &[("authorization", &bearing(bearer))],
            content,
        )
        .await;
    assert_eq!(answer.status, StatusCode::CREATED);
    digest
}

/// Pushes an image over a fresh layer into `repository` as a writer of it; returns the layer
/// and the manifest's digest.
async fn image_pushed_into(registry: &Registry, repository: &str) -> (String, String) {
    let writer = registry.holder(&[Action::Write], &[repository]).await;
    let config = uploaded_as(registry, &writer, repository, 64).await;
    let layer = uploaded_as(registry, &writer, repository, 512).await;
    let manifest = oci::image_manifest(&config, &[&layer]);
    let digest = oci::blob_digest(&manifest);
    let pushed = registry
        .send(
            Method::PUT,
            &format!("/v2/{repository}/manifests/1.0"),
            &[
                ("content-type", oci::OCI_MANIFEST),
                ("authorization", &bearing(&writer)),
            ],
            manifest,
        )
        .await;
    assert_eq!(pushed.status, StatusCode::CREATED);
    (layer, digest)
}

/// Two guarded repositories, an image pushed into the first. Returns the registry, both names,
/// the image's layer and its manifest's digest.
async fn held_by_one_of_two() -> (Registry, String, String, String, String) {
    let (holding, other) = (named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[holding.clone(), other.clone()], &[]).await;
    let (layer, digest) = image_pushed_into(&registry, &holding).await;
    (registry, holding, other, layer, digest)
}

async fn blob_read_as_reader_of(
    registry: &Registry,
    repository: &str,
    digest: &str,
) -> oci::Response {
    let reader = registry.holder(&[Action::Read], &[repository]).await;
    registry
        .send(
            Method::GET,
            &format!("/v2/{repository}/blobs/{digest}"),
            &[("authorization", &bearing(&reader))],
            Vec::new(),
        )
        .await
}

#[tokio::test]
async fn a_repository_serves_a_layer_it_holds() {
    let (registry, holding, _, layer, _) = held_by_one_of_two().await;

    let answer = blob_read_as_reader_of(&registry, &holding, &layer).await;

    assert_eq!(answer.status, StatusCode::OK);
}

#[tokio::test]
async fn a_repository_refuses_a_layer_only_another_repository_holds() {
    let (registry, _, other, layer, _) = held_by_one_of_two().await;

    let answer = blob_read_as_reader_of(&registry, &other, &layer).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.error_code().as_deref(), Some("BLOB_UNKNOWN"));
}

#[tokio::test]
async fn a_repository_refuses_as_a_blob_a_manifest_only_another_repository_holds() {
    let (registry, _, other, _, manifest) = held_by_one_of_two().await;

    let answer = blob_read_as_reader_of(&registry, &other, &manifest).await;

    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.error_code().as_deref(), Some("BLOB_UNKNOWN"));
}

#[tokio::test]
async fn a_manifest_over_a_layer_only_another_repository_holds_is_refused() {
    let (registry, _, other, layer, _) = held_by_one_of_two().await;
    let (config, _) = registry.stored_blob(64).await;
    let writer = registry.holder(&[Action::Write], &[other.as_str()]).await;

    let answer = registry
        .send(
            Method::PUT,
            &format!("/v2/{other}/manifests/1.0"),
            &[
                ("content-type", oci::OCI_MANIFEST),
                ("authorization", &bearing(&writer)),
            ],
            oci::image_manifest(&config, &[&layer]),
        )
        .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer.error_code().as_deref(),
        Some("MANIFEST_BLOB_UNKNOWN")
    );
}

#[tokio::test]
async fn a_blob_is_mounted_only_from_a_repository_that_holds_it() {
    let (holding, other, mine) = (named("guarded"), named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[holding.clone(), other.clone(), mine.clone()], &[]).await;
    let (layer, _) = image_pushed_into(&registry, &holding).await;
    let reader_writer = registry
        .holder(
            &[Action::Write, Action::Read],
            &[mine.as_str(), other.as_str()],
        )
        .await;

    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{mine}/blobs/uploads/?mount={layer}&from={other}"),
            &[("authorization", &bearing(&reader_writer))],
            Vec::new(),
        )
        .await;

    assert_eq!(
        answer.status,
        StatusCode::ACCEPTED,
        "an upload starts instead"
    );
}

/// An upload `bearer` starts in `repository`, answering its id.
async fn upload_started_as(registry: &Registry, bearer: &str, repository: &str) -> String {
    let answer = registry
        .send(
            Method::POST,
            &format!("/v2/{repository}/blobs/uploads/"),
            &[("authorization", &bearing(bearer))],
            Vec::new(),
        )
        .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);
    answer
        .header("location")
        .and_then(|location| location.rsplit('/').next())
        .expect("an upload's location ends in its id")
        .to_owned()
}

async fn appended_as(
    registry: &Registry,
    bearer: &str,
    repository: &str,
    upload: &str,
) -> oci::Response {
    registry
        .send(
            Method::PATCH,
            &format!("/v2/{repository}/blobs/uploads/{upload}"),
            &[("authorization", &bearing(bearer))],
            b"more bytes".to_vec(),
        )
        .await
}

#[tokio::test]
async fn an_upload_is_continued_only_by_whoever_started_it() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let starter = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let other = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let upload = upload_started_as(&registry, &starter, &name).await;

    let answer = appended_as(&registry, &other, &name, &upload).await;

    assert_eq!(
        (answer.status, answer.error_code()),
        (
            StatusCode::NOT_FOUND,
            Some("BLOB_UPLOAD_UNKNOWN".to_owned())
        )
    );
}

#[tokio::test]
async fn an_upload_is_continued_only_in_the_repository_it_started_in() {
    let (started_in, other) = (named("guarded"), named("guarded"));
    let registry = Registry::guarded(&[started_in.clone(), other.clone()], &[]).await;
    let starter = registry
        .holder(&[Action::Write], &[started_in.as_str(), other.as_str()])
        .await;
    let upload = upload_started_as(&registry, &starter, &started_in).await;

    let answer = appended_as(&registry, &starter, &other, &upload).await;

    assert_eq!(
        (answer.status, answer.error_code()),
        (
            StatusCode::NOT_FOUND,
            Some("BLOB_UPLOAD_UNKNOWN".to_owned())
        )
    );
}

#[tokio::test]
async fn an_upload_is_finished_only_by_whoever_started_it() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let starter = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let other = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let upload = upload_started_as(&registry, &starter, &name).await;
    let (digest, content) = oci::blob(64);

    let answer = registry
        .send(
            Method::PUT,
            &format!("/v2/{name}/blobs/uploads/{upload}?digest={digest}"),
            &[("authorization", &bearing(&other))],
            content,
        )
        .await;

    assert_eq!(
        (answer.status, answer.error_code()),
        (
            StatusCode::NOT_FOUND,
            Some("BLOB_UPLOAD_UNKNOWN".to_owned())
        )
    );
}

#[tokio::test]
async fn whoever_started_an_upload_continues_it() {
    let name = named("guarded");
    let registry = Registry::guarded(std::slice::from_ref(&name), &[]).await;
    let starter = registry.holder(&[Action::Write], &[name.as_str()]).await;
    let upload = upload_started_as(&registry, &starter, &name).await;

    let answer = appended_as(&registry, &starter, &name, &upload).await;

    assert_eq!(answer.status, StatusCode::ACCEPTED);
}
