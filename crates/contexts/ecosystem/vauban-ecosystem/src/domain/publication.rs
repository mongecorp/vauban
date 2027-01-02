use std::borrow::Cow;
use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::{Integrity, InvalidIntegrity, InvalidTagName, TagName};

/// The longest version npm's semver reads, in characters.
const MAX_VERSION_CHARS: usize = 256;

/// One version of a package, as `npm publish` sends it: its metadata, and the tarball its
/// integrity was computed from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Publication {
    pub package: String,
    pub version: String,
    pub metadata: Value,
    pub integrity: Integrity,
    pub tarball: Vec<u8>,
    /// The dist-tags the publication points at its version.
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidPublication {
    #[error("the publication is not a package document")]
    NotADocument,
    #[error("the publication names `{0}`, not the package it was sent to")]
    AnotherPackage(String),
    #[error("a publication carries exactly one version")]
    NotOneVersion,
    #[error("a version is at most {MAX_VERSION_CHARS} characters: {0}")]
    VersionTooLong(String),
    /// What `npm deprecate` sends: the packument again, with no tarball, to read as a
    /// `Deprecation`.
    #[error("the document deprecates versions rather than publishing one")]
    Deprecation,
    #[error("a publication carries exactly one tarball")]
    NotOneTarball,
    #[error("the tarball is not the length the publication declares")]
    LengthMismatch,
    #[error(transparent)]
    Integrity(#[from] InvalidIntegrity),
    #[error(transparent)]
    Tag(#[from] InvalidTagName),
    #[error("the tarball does not match its integrity {0}")]
    IntegrityMismatch(String),
}

#[derive(Deserialize)]
struct Document<'a> {
    name: String,
    versions: Map<String, Value>,
    #[serde(rename = "_attachments", borrow)]
    attachments: Option<BTreeMap<String, Attachment<'a>>>,
    #[serde(rename = "dist-tags", default)]
    tags: Map<String, Value>,
}

#[derive(Deserialize)]
struct Attachment<'a> {
    /// Read in place: a copy of it would be as large as the document.
    #[serde(borrow)]
    data: Cow<'a, str>,
    length: usize,
}

impl Publication {
    /// The version `document` publishes to `package`, its tarball checked against its integrity.
    pub fn read(package: &str, document: &[u8]) -> Result<Self, InvalidPublication> {
        let document: Document =
            serde_json::from_slice(document).map_err(|_| InvalidPublication::NotADocument)?;
        if document.name != package {
            return Err(InvalidPublication::AnotherPackage(document.name));
        }
        let attachments = document
            .attachments
            .ok_or(InvalidPublication::Deprecation)?;
        let [(version, metadata)] =
            one(document.versions).ok_or(InvalidPublication::NotOneVersion)?;
        if version.chars().count() > MAX_VERSION_CHARS {
            return Err(InvalidPublication::VersionTooLong(version));
        }
        let [(_, attachment)] = one(attachments).ok_or(InvalidPublication::NotOneTarball)?;
        let tarball = tarball(attachment)?;
        let integrity: Integrity = metadata["dist"]["integrity"]
            .as_str()
            .unwrap_or_default()
            .parse()?;
        if !integrity.is_of(&tarball) {
            return Err(InvalidPublication::IntegrityMismatch(
                integrity.as_str().to_owned(),
            ));
        }
        let tags = tags_of(&document.tags, &version)?;
        Ok(Self {
            package: document.name,
            version,
            metadata,
            integrity,
            tarball,
            tags,
        })
    }
}

/// The tags `dist-tags` points at `version`, each a name npm allows.
fn tags_of(tags: &Map<String, Value>, version: &str) -> Result<Vec<String>, InvalidPublication> {
    tags.iter()
        .filter(|(_, tagged)| tagged.as_str() == Some(version))
        .map(|(tag, _)| Ok(tag.parse::<TagName>()?.to_string()))
        .collect()
}

fn one<T>(entries: impl IntoIterator<Item = T>) -> Option<[T; 1]> {
    let entries: Vec<_> = entries.into_iter().collect();
    entries.try_into().ok()
}

fn tarball(attachment: Attachment<'_>) -> Result<Vec<u8>, InvalidPublication> {
    let tarball = STANDARD
        .decode(attachment.data.as_bytes())
        .map_err(|_| InvalidPublication::NotADocument)?;
    match tarball.len() == attachment.length {
        true => Ok(tarball),
        false => Err(InvalidPublication::LengthMismatch),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const HELLO_INTEGRITY: &str = "sha512-m3HSJL1i83hdltRq0+o9czGb+8KJDKra4t/3JRlnPKcjI8PZm6XBHXx6zG4UuMXaDEZjR1wuXDre9G9zvN7AQw==";

    /// What `npm publish` sends for `left-pad@1.0.0`, whose tarball is `hello`.
    fn published() -> Value {
        json!({
            "_id": "left-pad",
            "name": "left-pad",
            "dist-tags": { "latest": "1.0.0" },
            "versions": {
                "1.0.0": {
                    "name": "left-pad",
                    "version": "1.0.0",
                    "dist": {
                        "integrity": HELLO_INTEGRITY,
                        "shasum": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
                        "tarball": "http://localhost/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
                    }
                }
            },
            "_attachments": {
                "left-pad-1.0.0.tgz": {
                    "content_type": "application/octet-stream",
                    "data": "aGVsbG8=",
                    "length": 5
                }
            }
        })
    }

    fn read(document: Value) -> Result<Publication, InvalidPublication> {
        Publication::read("left-pad", &serde_json::to_vec(&document).unwrap())
    }

    #[test]
    fn reads_the_version_its_metadata_integrity_and_tarball() {
        let publication = read(published()).unwrap();

        assert_eq!(
            (
                publication.package.as_str(),
                publication.version.as_str(),
                publication.integrity.as_str(),
                publication.tarball.as_slice(),
                &publication.metadata,
            ),
            (
                "left-pad",
                "1.0.0",
                HELLO_INTEGRITY,
                b"hello".as_slice(),
                &published()["versions"]["1.0.0"],
            )
        );
    }

    #[test]
    fn reads_the_tags_the_publication_points_at_its_version() {
        let mut document = published();
        document["dist-tags"] = json!({ "next": "1.0.0", "latest": "0.9.0" });

        let publication = read(document).unwrap();

        assert_eq!(publication.tags, ["next"]);
    }

    #[test]
    fn refuses_a_tag_npm_would_refuse() {
        let mut document = published();
        document["dist-tags"] = json!({ "1.0.0": "1.0.0" });

        assert!(matches!(read(document), Err(InvalidPublication::Tag(_))));
    }

    #[test]
    fn refuses_a_tarball_that_does_not_match_its_integrity() {
        let mut document = published();
        document["_attachments"]["left-pad-1.0.0.tgz"]["data"] = json!("aGVsbG8hIQ==");
        document["_attachments"]["left-pad-1.0.0.tgz"]["length"] = json!(7);

        assert_eq!(
            read(document),
            Err(InvalidPublication::IntegrityMismatch(
                HELLO_INTEGRITY.to_owned()
            ))
        );
    }

    #[test]
    fn refuses_a_version_without_a_sha512_integrity() {
        let mut document = published();
        document["versions"]["1.0.0"]["dist"]["integrity"] =
            json!("sha1-qvTGHdzF6KLavt4PO0gs2a6pQ00=");

        assert!(matches!(
            read(document),
            Err(InvalidPublication::Integrity(_))
        ));
    }

    #[test]
    fn refuses_a_publication_naming_another_package() {
        let mut document = published();
        document["name"] = json!("right-pad");

        assert_eq!(
            read(document),
            Err(InvalidPublication::AnotherPackage("right-pad".to_owned()))
        );
    }

    #[test]
    fn refuses_a_publication_of_more_than_one_version() {
        let mut document = published();
        document["versions"]["1.0.1"] = document["versions"]["1.0.0"].clone();

        assert_eq!(read(document), Err(InvalidPublication::NotOneVersion));
    }

    #[test]
    fn reads_a_document_without_attachments_as_a_deprecation() {
        let mut document = published();
        document.as_object_mut().unwrap().remove("_attachments");

        assert_eq!(read(document), Err(InvalidPublication::Deprecation));
    }

    #[test]
    fn reads_a_document_of_several_versions_without_attachments_as_a_deprecation() {
        let mut document = published();
        document.as_object_mut().unwrap().remove("_attachments");
        document["versions"]["1.0.1"] = document["versions"]["1.0.0"].clone();

        assert_eq!(read(document), Err(InvalidPublication::Deprecation));
    }

    /// The publication, its one version renamed `version`.
    fn published_as(version: &str) -> Value {
        let mut document = published();
        let metadata = document["versions"]["1.0.0"].clone();
        document["versions"] = json!({ version: metadata });
        document
    }

    #[test]
    fn refuses_a_version_longer_than_npm_allows() {
        let version = format!("1.0.0-{}", "a".repeat(251));

        assert_eq!(
            read(published_as(&version)),
            Err(InvalidPublication::VersionTooLong(version))
        );
    }

    #[test]
    fn reads_a_version_as_long_as_npm_allows() {
        let version = format!("1.0.0-{}", "a".repeat(250));

        assert_eq!(
            read(published_as(&version)).map(|read| read.version),
            Ok(version)
        );
    }

    #[test]
    fn refuses_a_publication_without_its_tarball() {
        let mut document = published();
        document["_attachments"] = json!({});

        assert_eq!(read(document), Err(InvalidPublication::NotOneTarball));
    }

    #[test]
    fn refuses_a_tarball_shorter_or_longer_than_declared() {
        let mut document = published();
        document["_attachments"]["left-pad-1.0.0.tgz"]["length"] = json!(6);

        assert_eq!(read(document), Err(InvalidPublication::LengthMismatch));
    }

    #[test]
    fn refuses_what_is_no_package_document() {
        assert_eq!(
            Publication::read("left-pad", b"not json"),
            Err(InvalidPublication::NotADocument)
        );
    }
}
