//! A rule on a finding's score refuses an image, an npm package and a Maven artefact alike,
//! through `serve` and `work` as they run, naming the advisory and its score; and acts on an advisory
//! kept before it was scored only once `maintain` has scored it.

use std::io::Write;
use std::time::{Duration, Instant};

use base64::Engine;
use flate2::Compression;
use flate2::write::GzEncoder;
use serde_json::json;
use sha2::{Digest as _, Sha512};
use time::OffsetDateTime;
use uuid::Uuid;
use vauban_policy::application::port::Policies;
use vauban_policy::domain::{AuthoredRule, Policy, Rule};
use vauban_policy::infrastructure::postgres::PostgresPolicies;

use crate::served_registry::{Answer, ServedRegistry};

pub(crate) const REPOSITORY: &str = "team/app";
const JUDGED_WITHIN: Duration = Duration::from_secs(60);
pub(crate) const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
const JSON: &str = "application/json";
pub(crate) const LEFT_PAD: &str = r#"{ "id": "GHSA-1", "modified": "2026-11-30T10:00:00Z",
    "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" },
                   "ranges": [{ "type": "SEMVER",
                                "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }] }] }"#;
const UNSCORED_LEFT_PAD: &str = r#"{ "id": "GHSA-3", "modified": "2026-11-30T10:00:00Z",
    "affected": [{ "package": { "ecosystem": "npm", "name": "left-pad" },
                   "ranges": [{ "type": "SEMVER",
                                "events": [{ "introduced": "0" }, { "fixed": "2.0.0" }] }] }] }"#;
const ACME_APP: &str = r#"{ "id": "GHSA-2", "modified": "2026-11-30T10:00:00Z",
    "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
    "affected": [{ "package": { "ecosystem": "Maven", "name": "com.acme:app" },
                   "ranges": [{ "type": "ECOSYSTEM",
                                "events": [{ "introduced": "0" }, { "fixed": "2.0" }] }] }] }"#;

/// A repository of `ecosystem` enforcing a policy that refuses a score of 9.0 or above, on an
/// install that knows one advisory of `feed`.
pub(crate) async fn scored_from_nine(
    ecosystem: &str,
    feed: &str,
    advisory: &str,
) -> ServedRegistry {
    let registry = ServedRegistry::holding(&[REPOSITORY]).await;
    let pool = registry.database.pool().await;
    sqlx::query("UPDATE repository SET ecosystem = $1, is_enforcement_enabled = true")
        .bind(ecosystem)
        .execute(&pool)
        .await
        .expect("the repository enforces policy");
    imported(&registry, feed, advisory);
    let policies = PostgresPolicies::new(pool);
    let (version, _) = policies.current().await.expect("a policy is in force");
    let refusing = Policy::new(vec![AuthoredRule {
        id: "below-nine".to_owned(),
        author: "alice".to_owned(),
        modified_at: OffsetDateTime::now_utc(),
        disabled_for: vec![],
        rule: Rule::ScoreThreshold { minimum: 9.0 },
    }])
    .expect("one rule");
    policies
        .supersede(version, &refusing)
        .await
        .expect("the policy is in force");
    registry
}

fn imported(registry: &ServedRegistry, feed: &str, advisory: &str) {
    let mirror = tempfile::tempdir().expect("a temporary directory");
    std::fs::create_dir(mirror.path().join(feed)).expect("a feed directory");
    let file = std::fs::File::create(mirror.path().join(feed).join("all.zip"));
    let mut archive = zip::ZipWriter::new(file.expect("an archive"));
    archive
        .start_file("record.json", zip::write::SimpleFileOptions::default())
        .and_then(|()| Ok(archive.write_all(advisory.as_bytes())?))
        .expect("a record");
    archive.finish().expect("a finished archive");
    let maintained = registry
        .database
        .vauban("maintain")
        .env("VAUBAN_ADVISORY_FEEDS", feed)
        .env("VAUBAN_ADVISORY_MIRROR", mirror.path())
        .output()
        .expect("vauban maintain runs");
    assert!(maintained.status.success(), "{maintained:?}");
}

/// The answer to a GET of `path` once policy has judged it, asked again while it is evaluated.
pub(crate) fn judged(registry: &ServedRegistry, path: &str, media_type: &str) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = registry.asks("GET", path, media_type, b"");
        let is_awaited = answer.status == 503
            || ["composition-not-recorded", "findings-not-matched"]
                .iter()
                .any(|awaited| answer.body.contains(awaited));
        if !is_awaited {
            return answer;
        }
        assert!(
            asked.elapsed() < JUDGED_WITHIN,
            "never judged: {}",
            answer.body
        );
        std::thread::sleep(Duration::from_millis(200));
    }
}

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

/// Pushes an image holding `left-pad@1.0.0` under `tag`.
pub(crate) fn pushed_holding_left_pad(registry: &ServedRegistry, tag: &str) {
    let package = json!({ "name": "left-pad", "version": "1.0.0" }).to_string();
    let layer = layer(&[
        ("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n"),
        ("app/node_modules/left-pad/package.json", &package),
    ]);
    let config = json!({ "architecture": "amd64", "os": "linux", "rootfs": { "type": "layers", "diff_ids": [] } });
    let config = config.to_string();
    let manifest = json!({
        "schemaVersion": 2, "mediaType": IMAGE,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": registry.uploads(REPOSITORY, config.as_bytes()), "size": config.len(),
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": registry.uploads(REPOSITORY, &layer), "size": layer.len(),
        }],
    })
    .to_string();
    let path = format!("/v2/{REPOSITORY}/manifests/{tag}");
    let answer = registry.asks("PUT", &path, IMAGE, manifest.as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// A tarball of this spec's own naming `left-pad@1.0.0`.
fn left_pad() -> Vec<u8> {
    let manifest = format!(
        r#"{{"name":"left-pad","version":"1.0.0","description":"{}"}}"#,
        Uuid::now_v7()
    );
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    let mut builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
    builder
        .append_data(&mut header, "package/package.json", manifest.as_bytes())
        .expect("appending to memory");
    let tarball = builder.into_inner().expect("a finished archive");
    tarball.finish().expect("a finished gzip stream")
}

fn published(registry: &ServedRegistry, tarball: &[u8]) {
    let integrity = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(Sha512::digest(tarball))
    );
    let publication = json!({
        "name": "left-pad",
        "versions": { "1.0.0": {
            "name": "left-pad",
            "version": "1.0.0",
            "dist": { "integrity": integrity }
        }},
        "_attachments": { "left-pad-1.0.0.tgz": {
            "data": base64::engine::general_purpose::STANDARD.encode(tarball),
            "length": tarball.len()
        }}
    });
    let path = format!("/npm/{REPOSITORY}/left-pad");
    let answer = registry.asks("PUT", &path, JSON, publication.to_string().as_bytes());
    assert_eq!(answer.status, 201, "{}", answer.body);
}

/// A jar of this spec's own naming `com.acme:app:1.0`.
fn acme_app() -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    writer
        .start_file("META-INF/maven/com.acme/app/pom.properties", options)
        .expect("an entry");
    write!(
        writer,
        "groupId=com.acme\nartifactId=app\nversion=1.0\n# {}\n",
        Uuid::now_v7()
    )
    .expect("the properties");
    writer.finish().expect("a finished jar").into_inner()
}

/// Whether `refused` is a refusal by the score rule naming `advisory` and its score.
fn is_refused_naming(refused: &Answer, advisory: &str) -> bool {
    refused.status == 403
        && refused.body.contains("below-nine")
        && refused
            .body
            .contains(&format!("{advisory}, whose CVSS base score is 9.8"))
}

#[tokio::test]
async fn a_score_rule_refuses_an_image_with_a_finding_at_its_minimum_naming_the_advisory_and_its_score()
 {
    let registry = scored_from_nine("oci", "npm", LEFT_PAD).await;
    pushed_holding_left_pad(&registry, "scored");

    let pull = judged(
        &registry,
        &format!("/v2/{REPOSITORY}/manifests/scored"),
        IMAGE,
    );

    assert!(is_refused_naming(&pull, "GHSA-1"), "{}", pull.body);
}

#[tokio::test]
async fn a_score_rule_refuses_an_npm_package_with_a_finding_at_its_minimum_naming_the_advisory_and_its_score()
 {
    let registry = scored_from_nine("npm", "npm", LEFT_PAD).await;
    published(&registry, &left_pad());

    let path = format!("/npm/{REPOSITORY}/left-pad/-/left-pad-1.0.0.tgz");
    let download = judged(&registry, &path, JSON);

    assert!(is_refused_naming(&download, "GHSA-1"), "{}", download.body);
}

#[tokio::test]
async fn a_score_rule_refuses_a_maven_artefact_with_a_finding_at_its_minimum_naming_the_advisory_and_its_score()
 {
    let registry = scored_from_nine("maven", "Maven", ACME_APP).await;
    let jar = format!("/maven/{REPOSITORY}/com/acme/app/1.0/app-1.0.jar");
    let deployed = registry.asks("PUT", &jar, "application/java-archive", &acme_app());
    assert_eq!(deployed.status, 201, "{}", deployed.body);

    let download = judged(&registry, &jar, "application/java-archive");

    assert!(is_refused_naming(&download, "GHSA-2"), "{}", download.body);
}

/// The answer to a GET of `path` once it is `status`, asked again while `work` judges it again.
fn answered(registry: &ServedRegistry, path: &str, media_type: &str, status: u16) -> Answer {
    let asked = Instant::now();
    loop {
        let answer = registry.asks("GET", path, media_type, b"");
        if answer.status == status || asked.elapsed() > JUDGED_WITHIN {
            return answer;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[tokio::test]
async fn a_package_served_before_its_advisory_was_scored_is_refused_once_maintain_reads_no_score_stated()
 {
    let registry = scored_from_nine("npm", "npm", UNSCORED_LEFT_PAD).await;
    let kept_before = "UPDATE vauban.advisory SET is_scored = false, score = NULL;
                       INSERT INTO vauban.advisory_scoring DEFAULT VALUES;";
    registry.database.as_superuser(kept_before).await;
    published(&registry, &left_pad());
    let path = format!("/npm/{REPOSITORY}/left-pad/-/left-pad-1.0.0.tgz");
    let served = judged(&registry, &path, JSON);
    assert_eq!(served.status, 200, "{}", served.body);

    imported(&registry, "npm", UNSCORED_LEFT_PAD);

    let download = answered(&registry, &path, JSON, 403);
    assert!(download.body.contains("below-nine"), "{}", download.body);
}
