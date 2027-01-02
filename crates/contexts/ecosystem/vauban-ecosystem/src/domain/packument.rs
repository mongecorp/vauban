//! The packument: everything npm reads of a package, assembled from the versions kept.

use std::collections::BTreeMap;

use bytes::Bytes;
use serde::ser::{Error, SerializeMap};
use serde::{Serialize, Serializer};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::PackageName;

/// A version a repository keeps, as the packument serves it.
#[derive(Debug, Clone, PartialEq)]
pub struct NpmVersion {
    pub version: String,
    /// The version's metadata in JSON, exactly as it was published.
    pub metadata: Bytes,
    pub integrity: String,
    pub published_at: OffsetDateTime,
    /// The message the version is deprecated with; none while it is not.
    pub deprecated: Option<String>,
}

/// The fields of a version npm's abbreviated form keeps, as npm documents them.
const ABBREVIATED_FIELDS: [&str; 17] = [
    "name",
    "version",
    "dist",
    "dependencies",
    "optionalDependencies",
    "devDependencies",
    "bundleDependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "bin",
    "directories",
    "engines",
    "cpu",
    "os",
    "_hasShrinkwrap",
    "deprecated",
    "hasInstallScript",
];

/// A package's packument, each of its versions parsed only as it is written out.
#[derive(Serialize)]
pub struct Packument<'a> {
    name: String,
    #[serde(rename = "dist-tags")]
    dist_tags: Value,
    versions: Versions<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    time: Option<Map<String, Value>>,
}

/// The full packument of `package`, its dist-tags as kept and its tarballs under `tarballs`;
/// none without a version.
/// `versions` come in the order they were published.
pub fn packument<'a>(
    package: &'a PackageName,
    versions: &'a [NpmVersion],
    tags: &BTreeMap<String, String>,
    tarballs: &'a str,
) -> Option<Packument<'a>> {
    let (first, latest) = (versions.first()?, versions.last()?);
    let mut time = Map::new();
    time.insert("created".to_owned(), json!(written(first.published_at)));
    time.insert("modified".to_owned(), json!(written(latest.published_at)));
    for kept in versions {
        time.insert(kept.version.clone(), json!(written(kept.published_at)));
    }
    Some(Packument {
        name: package.to_string(),
        dist_tags: dist_tags(tags, latest),
        versions: Versions {
            package,
            kept: versions,
            tarballs,
            is_abbreviated: false,
        },
        modified: None,
        time: Some(time),
    })
}

/// The abbreviated packument `npm install` asks for, from the same versions.
pub fn abbreviated_packument<'a>(
    package: &'a PackageName,
    versions: &'a [NpmVersion],
    tags: &BTreeMap<String, String>,
    tarballs: &'a str,
) -> Option<Packument<'a>> {
    let latest = versions.last()?;
    Some(Packument {
        name: package.to_string(),
        dist_tags: dist_tags(tags, latest),
        versions: Versions {
            package,
            kept: versions,
            tarballs,
            is_abbreviated: true,
        },
        modified: Some(written(latest.published_at)),
        time: None,
    })
}

struct Versions<'a> {
    package: &'a PackageName,
    kept: &'a [NpmVersion],
    tarballs: &'a str,
    is_abbreviated: bool,
}

impl Serialize for Versions<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut versions = serializer.serialize_map(Some(self.kept.len()))?;
        for kept in self.kept {
            let mut served = served(self.package, kept, self.tarballs).map_err(S::Error::custom)?;
            if let (true, Value::Object(fields)) = (self.is_abbreviated, &mut served) {
                fields.retain(|field, _| ABBREVIATED_FIELDS.contains(&field.as_str()));
            }
            versions.serialize_entry(&kept.version, &served)?;
        }
        versions.end()
    }
}

/// The tags kept for the package; `latest` names the most recently published version where none
/// is kept, as for versions published before tags were.
fn dist_tags(tags: &BTreeMap<String, String>, latest: &NpmVersion) -> Value {
    match tags.is_empty() {
        true => json!({ "latest": latest.version }),
        false => json!(tags),
    }
}

/// The version's metadata as published, its tarball at Vauban, and its integrity and deprecation
/// as kept.
fn served(package: &PackageName, kept: &NpmVersion, tarballs: &str) -> serde_json::Result<Value> {
    let mut served: Value = serde_json::from_slice(&kept.metadata)?;
    let tarball = format!(
        "{tarballs}/{package}/-/{}-{}.tgz",
        package.name(),
        kept.version
    );
    served["dist"]["tarball"] = json!(tarball);
    served["dist"]["integrity"] = json!(kept.integrity);
    if let Value::Object(fields) = &mut served {
        match &kept.deprecated {
            Some(message) => fields.insert("deprecated".to_owned(), json!(message)),
            None => fields.remove("deprecated"),
        };
    }
    Ok(served)
}

fn written(moment: OffsetDateTime) -> String {
    moment
        .format(&Rfc3339)
        .expect("a timestamp from the database is RFC 3339")
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const TARBALLS: &str = "https://vauban.example/npm/team/js";

    fn packument(
        package: &PackageName,
        versions: &[NpmVersion],
        tags: &BTreeMap<String, String>,
        tarballs: &str,
    ) -> Option<Value> {
        super::packument(package, versions, tags, tarballs).map(|packument| json!(packument))
    }

    fn abbreviated_packument(
        package: &PackageName,
        versions: &[NpmVersion],
        tags: &BTreeMap<String, String>,
        tarballs: &str,
    ) -> Option<Value> {
        super::abbreviated_packument(package, versions, tags, tarballs)
            .map(|packument| json!(packument))
    }

    fn no_tags() -> BTreeMap<String, String> {
        BTreeMap::new()
    }

    #[test]
    fn names_the_dist_tags_kept_for_the_package() {
        let tags = BTreeMap::from([
            ("latest".to_owned(), "1.0.0".to_owned()),
            ("next".to_owned(), "1.1.0".to_owned()),
        ]);

        let packument = packument(&left_pad_named(), &kept(), &tags, TARBALLS).unwrap();

        assert_eq!(
            packument["dist-tags"],
            json!({ "latest": "1.0.0", "next": "1.1.0" })
        );
    }

    #[test]
    fn names_the_latest_published_version_latest_when_no_tag_is_kept() {
        let packument = packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        assert_eq!(packument["dist-tags"], json!({ "latest": "1.1.0" }));
    }

    #[test]
    fn serves_a_deprecated_version_s_message_in_both_forms() {
        let deprecated = vec![NpmVersion {
            deprecated: Some("use right-pad".to_owned()),
            ..left_pad("1.0.0", datetime!(2026-12-01 10:00 UTC))
        }];

        let full = packument(&left_pad_named(), &deprecated, &no_tags(), TARBALLS).unwrap();
        let abbreviated =
            abbreviated_packument(&left_pad_named(), &deprecated, &no_tags(), TARBALLS).unwrap();

        assert_eq!(
            (
                &full["versions"]["1.0.0"]["deprecated"],
                &abbreviated["versions"]["1.0.0"]["deprecated"]
            ),
            (&json!("use right-pad"), &json!("use right-pad"))
        );
    }

    #[test]
    fn serves_no_deprecation_for_a_version_not_deprecated_whatever_it_was_published_with() {
        let mut published = left_pad("1.0.0", datetime!(2026-12-01 10:00 UTC));
        published.metadata = std::str::from_utf8(&published.metadata)
            .unwrap()
            .replacen('{', r#"{"deprecated":"published deprecated","#, 1)
            .into();

        let full = packument(&left_pad_named(), &[published], &no_tags(), TARBALLS).unwrap();

        assert_eq!(full["versions"]["1.0.0"].get("deprecated"), None);
    }

    fn left_pad_named() -> PackageName {
        "left-pad".parse().unwrap()
    }

    fn left_pad(version: &str, published_at: OffsetDateTime) -> NpmVersion {
        NpmVersion {
            version: version.to_owned(),
            metadata: json!({
                "name": "left-pad",
                "version": version,
                "description": "Pads a string on the left",
                "dependencies": { "pad-core": "^1.0.0" },
                "scripts": { "test": "node test.js" },
                "dist": {
                    "integrity": format!("sha512-of/{version}+=="),
                    "shasum": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
                    "tarball": "http://elsewhere.example/left-pad.tgz"
                }
            })
            .to_string()
            .into(),
            integrity: format!("sha512-of/{version}+=="),
            published_at,
            deprecated: None,
        }
    }

    fn kept() -> Vec<NpmVersion> {
        vec![
            left_pad("1.0.0", datetime!(2026-12-01 10:00 UTC)),
            left_pad("1.1.0", datetime!(2026-12-02 10:00 UTC)),
        ]
    }

    #[test]
    fn points_each_version_s_tarball_at_vauban() {
        let packument = packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        assert_eq!(
            packument["versions"]["1.0.0"]["dist"]["tarball"],
            "https://vauban.example/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
        );
    }

    #[test]
    fn points_a_scoped_version_s_tarball_under_its_scope_named_without_it() {
        let packument = packument(
            &"@team/left-pad".parse().unwrap(),
            &kept(),
            &no_tags(),
            TARBALLS,
        )
        .unwrap();

        assert_eq!(
            packument["versions"]["1.0.0"]["dist"]["tarball"],
            "https://vauban.example/npm/team/js/@team/left-pad/-/left-pad-1.0.0.tgz"
        );
    }

    #[test]
    fn keeps_each_version_s_integrity_exactly_as_published() {
        let packument = packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        assert_eq!(
            packument["versions"]["1.1.0"]["dist"]["integrity"],
            "sha512-of/1.1.0+=="
        );
    }

    #[test]
    fn serves_each_version_s_metadata_as_published_but_for_its_tarball() {
        let packument = packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        let mut served = packument["versions"]["1.0.0"].clone();
        let mut published: Value = serde_json::from_slice(&kept()[0].metadata).unwrap();
        served["dist"]["tarball"] = Value::Null;
        published["dist"]["tarball"] = Value::Null;
        assert_eq!(served, published);
    }

    #[test]
    fn names_the_package_its_latest_version_and_when_each_was_published() {
        let packument = packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        assert_eq!(
            (
                &packument["name"],
                &packument["dist-tags"],
                &packument["time"]
            ),
            (
                &json!("left-pad"),
                &json!({ "latest": "1.1.0" }),
                &json!({
                    "created": "2026-12-01T10:00:00Z",
                    "modified": "2026-12-02T10:00:00Z",
                    "1.0.0": "2026-12-01T10:00:00Z",
                    "1.1.0": "2026-12-02T10:00:00Z"
                })
            )
        );
    }

    #[test]
    fn serves_no_packument_for_a_package_without_a_version() {
        assert_eq!(
            packument(&left_pad_named(), &[], &no_tags(), TARBALLS),
            None
        );
    }

    #[test]
    fn abbreviates_each_version_to_what_installing_it_needs() {
        let abbreviated =
            abbreviated_packument(&left_pad_named(), &kept(), &no_tags(), TARBALLS).unwrap();

        assert_eq!(
            abbreviated,
            json!({
                "name": "left-pad",
                "modified": "2026-12-02T10:00:00Z",
                "dist-tags": { "latest": "1.1.0" },
                "versions": {
                    "1.0.0": {
                        "name": "left-pad",
                        "version": "1.0.0",
                        "dependencies": { "pad-core": "^1.0.0" },
                        "dist": {
                            "integrity": "sha512-of/1.0.0+==",
                            "shasum": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
                            "tarball": "https://vauban.example/npm/team/js/left-pad/-/left-pad-1.0.0.tgz"
                        }
                    },
                    "1.1.0": {
                        "name": "left-pad",
                        "version": "1.1.0",
                        "dependencies": { "pad-core": "^1.0.0" },
                        "dist": {
                            "integrity": "sha512-of/1.1.0+==",
                            "shasum": "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d",
                            "tarball": "https://vauban.example/npm/team/js/left-pad/-/left-pad-1.1.0.tgz"
                        }
                    }
                }
            })
        );
    }

    #[test]
    fn serves_no_abbreviated_packument_for_a_package_without_a_version() {
        assert_eq!(
            abbreviated_packument(&left_pad_named(), &[], &no_tags(), TARBALLS),
            None
        );
    }
}
