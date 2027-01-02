//! The Cargo protocol `serve` answers at `/cargo`, for the Cargo repositories the registry keeps.

use crate::served_registry::{Answer, ServedRegistry};

/// The registry with `declaration` applied to it.
async fn declaring(declaration: &str) -> ServedRegistry {
    let registry = ServedRegistry::holding(&[]).await;
    let output = registry
        .database
        .vauban("maintain")
        .arg("--apply-declaration")
        .env("VAUBAN_REPOSITORIES", declaration)
        .output()
        .expect("vauban maintain runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    registry
}

fn ecosystem_and_kind(repository: Answer) -> (serde_json::Value, serde_json::Value) {
    let repository = repository.json();
    (repository["ecosystem"].clone(), repository["kind"].clone())
}

#[tokio::test]
async fn a_declared_cargo_repository_is_read_through_the_api() {
    let registry = declaring(
        "team/crates;ecosystem=cargo;anonymous-read,\
         crates-io=index.crates.io;ecosystem=cargo;anonymous-read",
    )
    .await;

    let read = ["team/crates", "crates-io"].map(|name| {
        ecosystem_and_kind(registry.reads_signed_in(&format!("/api/repositories/{name}")))
    });

    assert_eq!(
        read,
        [
            ("cargo".into(), "local".into()),
            ("cargo".into(), "remote".into())
        ]
    );
}

#[tokio::test]
async fn a_cargo_repository_tells_cargo_where_its_crates_are() {
    let registry = declaring("team/crates;ecosystem=cargo;anonymous-read").await;

    let config = registry
        .reads_anonymously("/cargo/team/crates/config.json")
        .json();

    let crates = config["dl"].as_str().expect("where crates are downloaded");
    assert!(
        crates.starts_with("http://127.0.0.1:")
            && crates.ends_with("/cargo/team/crates/api/v1/crates"),
        "{crates}"
    );
}

#[tokio::test]
async fn a_client_of_another_ecosystem_reaches_no_cargo_repository_nor_cargo_one_of_theirs() {
    let registry = declaring(
        "team/crates;ecosystem=cargo;anonymous-read,team/js;ecosystem=npm;anonymous-read",
    )
    .await;

    let answered = [
        "/v2/team/crates/tags/list",
        "/npm/team/crates/serde",
        "/maven/team/crates/org/acme/app/maven-metadata.xml",
    ]
    .map(|path| registry.asks("GET", path, "application/json", b"").status);
    let as_cargo = registry.reads_as_cargo("/cargo/team/js/config.json").status;

    assert_eq!((answered, as_cargo), ([404; 3], 404));
}

#[tokio::test]
async fn a_cargo_repository_the_holder_may_not_read_is_answered_as_one_nobody_declared() {
    let registry = declaring("team/crates;ecosystem=cargo").await;

    let answered = ["team/crates", "team/undeclared"]
        .map(|name| registry.reads_as_cargo(&format!("/cargo/{name}/config.json")))
        .map(|answer| (answer.status, answer.body));

    assert_eq!((answered[0].0, &answered[0]), (404, &answered[1]));
}

#[tokio::test]
async fn cargo_sending_its_token_alone_is_told_to_send_it_with_every_request() {
    let registry = declaring("team/crates;ecosystem=cargo;read=holder").await;

    let config = registry.reads_as_cargo("/cargo/team/crates/config.json");

    assert_eq!(config.json()["auth-required"], true, "{}", config.body);
}

#[tokio::test]
async fn cargo_is_asked_for_no_token_by_a_repository_anyone_may_read() {
    let registry = declaring("team/crates;ecosystem=cargo;anonymous-read").await;

    let asked = [
        registry.reads_anonymously("/cargo/team/crates/config.json"),
        registry.reads_as_cargo("/cargo/team/crates/config.json"),
    ]
    .map(|config| config.json()["auth-required"].clone());

    assert_eq!(asked, [false, false]);
}

#[tokio::test]
async fn cargo_without_a_live_token_is_told_where_to_make_one() {
    let registry = declaring("team/crates;ecosystem=cargo;read=holder").await;

    let refused = registry.reads_anonymously("/cargo/team/crates/config.json");

    let told = refused
        .head
        .lines()
        .find_map(|line| line.strip_prefix("www-authenticate: "))
        .unwrap_or_default();
    assert!(
        refused.status == 401
            && told.starts_with("Cargo login_url=\"http://127.0.0.1:")
            && told.ends_with("/tokens\""),
        "{}",
        refused.head
    );
}
