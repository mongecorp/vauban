//! The verdict asked of an image named through a virtual repository is the one a pull of it there
//! meets: the refusal of the member that enforces policy, naming that member, and otherwise the
//! virtual repository's own verdict.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vauban_identity::application::{Holder, declare_repository_grants};
use vauban_identity::infrastructure::postgres::{PostgresGrants, PostgresPrincipals};
use vauban_identity_contract::{Action, Resource};

use crate::served_registry::{Answer, ServedRegistry};

const MEMBER: &str = "team/app";
const VIRTUAL: &str = "all";
const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";

/// One Debian package, installed: a composition Vauban reads whole, and finds nothing against.
const INSTALLED: &str = "Package: left-pad\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\nMaintainer: a\nDescription: b\n\n";
const DEBIAN: &str = "ID=debian\nVERSION_ID=\"12\"\n";

fn layer(files: &[(&str, &str)]) -> Vec<u8> {
    let mut archive = tar::Builder::new(Vec::new());
    for (path, content) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        archive
            .append_data(&mut header, path, content.as_bytes())
            .expect("a file is archived");
    }
    archive.into_inner().expect("a layer")
}

/// Pushes into the member an image holding `files`, under `tag`.
fn pushed(registry: &ServedRegistry, tag: &str, files: &[(&str, &str)]) {
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } });
    let (config, layer) = (config.to_string(), layer(files));
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(MEMBER, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(MEMBER, &layer), "size": layer.len(),
        }],
    })
    .to_string();
    let path = format!("/v2/{MEMBER}/manifests/{tag}");
    let answer = registry.asks("PUT", &path, IMAGE, manifest.as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// The member enforces policy; `all`, over it alone, does not, and the holder may read it.
async fn grouped() -> ServedRegistry {
    let registry = ServedRegistry::holding(&[MEMBER]).await;
    let pool = registry.database.pool().await;
    sqlx::query("UPDATE repository SET is_enforcement_enabled = true WHERE name = $1")
        .bind(MEMBER)
        .execute(&pool)
        .await
        .expect("the member enforces policy");
    let group = uuid::Uuid::now_v7();
    sqlx::query(
        "INSERT INTO repository (id, name, kind, ecosystem, is_immutable, members)
         VALUES ($1, $2, 'virtual', 'oci', false, $3)",
    )
    .bind(group)
    .bind(VIRTUAL)
    .bind(vec![MEMBER])
    .execute(&pool)
    .await
    .expect("the virtual repository is kept");
    declare_repository_grants(
        &PostgresPrincipals::new(pool.clone()),
        &PostgresGrants::new(pool.clone()),
        Resource::repository(group),
        &[(Action::Read, Holder::Named("holder".to_owned()))],
    )
    .await
    .expect("the grants are declared");
    registry
}

/// What a pull of `tag` through `all` is answered, and the verdict asked of it there, once
/// `work` has evaluated it.
fn pulled_and_asked(registry: &ServedRegistry, tag: &str) -> (Answer, Value) {
    let asked = Instant::now();
    loop {
        let pull = registry.asks("GET", &format!("/v2/{VIRTUAL}/manifests/{tag}"), IMAGE, b"");
        let is_awaited = [
            "composition-not-recorded",
            "findings-not-matched",
            "being evaluated",
        ]
        .iter()
        .any(|awaited| pull.body.contains(awaited))
            || pull.status == 503;
        if !is_awaited || asked.elapsed() > Duration::from_secs(20) {
            let verdict = registry.asks(
                "GET",
                &format!("/api/verdict?repository={VIRTUAL}&reference={tag}"),
                "application/json",
                b"",
            );
            return (pull, verdict.json());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test]
async fn a_refusal_by_the_member_shows_in_the_verdict_asked_through_the_virtual_repository() {
    let registry = grouped().await;
    pushed(
        &registry,
        "refused",
        &[("app/server", "nothing Vauban recognises")],
    );

    let (pull, verdict) = pulled_and_asked(&registry, "refused");

    assert_eq!(
        (pull.status, &verdict["repository"], &verdict["verdict"]),
        (403, &json!(MEMBER), &json!("non-compliant")),
        "{}",
        pull.body
    );
}

#[tokio::test]
async fn an_image_the_member_admits_is_answered_with_the_virtual_repository_s_verdict() {
    let registry = grouped().await;
    pushed(
        &registry,
        "clean",
        &[
            ("var/lib/dpkg/status", INSTALLED),
            ("etc/os-release", DEBIAN),
        ],
    );

    let (pull, verdict) = pulled_and_asked(&registry, "clean");

    assert_eq!(
        (pull.status, &verdict["repository"], &verdict["verdict"]),
        (200, &json!(VIRTUAL), &json!("compliant")),
        "{}",
        pull.body
    );
}
