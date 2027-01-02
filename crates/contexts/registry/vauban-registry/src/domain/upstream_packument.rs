//! A package's document as an npm upstream serves it: the versions it lists, each with its
//! tarball and integrity, and its dist-tags.

use std::collections::BTreeMap;

use bytes::Bytes;
use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::UpstreamIntegrity;

/// Kept as the JSON it is written in: parsed, a large one takes several times the memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPackument(Bytes);

/// The fields read of a document, each still to be parsed.
#[derive(Default, Deserialize)]
struct Fields<'a> {
    #[serde(borrow)]
    versions: Option<&'a RawValue>,
    #[serde(borrow, rename = "dist-tags")]
    dist_tags: Option<&'a RawValue>,
    #[serde(borrow)]
    time: Option<&'a RawValue>,
}

/// One version an upstream lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamVersion {
    pub version: String,
    /// The version's document in JSON, as upstream serves it: a slice of its package's.
    pub metadata: Bytes,
    /// Where upstream serves its tarball.
    pub tarball: String,
    pub integrity: UpstreamIntegrity,
    /// The message upstream deprecates it with.
    pub deprecated: Option<String>,
    /// When upstream says it was published.
    pub published_at: Option<OffsetDateTime>,
}

impl UpstreamPackument {
    pub fn new(document: impl Into<Bytes>) -> Self {
        Self(document.into())
    }

    pub fn document(&self) -> &[u8] {
        &self.0
    }

    /// Each version listed with a tarball, in the order of their names.
    pub fn versions(&self) -> Vec<UpstreamVersion> {
        let fields = self.fields();
        let published = entries::<Value>(fields.time);
        entries::<&RawValue>(fields.versions)
            .into_iter()
            .filter_map(|(version, metadata)| {
                let published_at = published.get(&version).and_then(moment);
                self.listed(version, metadata, published_at)
            })
            .collect()
    }

    pub fn version(&self, version: &str) -> Option<UpstreamVersion> {
        let fields = self.fields();
        let metadata = *entries::<&RawValue>(fields.versions).get(version)?;
        let published_at = entries::<Value>(fields.time).get(version).and_then(moment);
        self.listed(version.to_owned(), metadata, published_at)
    }

    /// Each dist-tag and the version it names.
    pub fn dist_tags(&self) -> Vec<(String, String)> {
        entries::<Value>(self.fields().dist_tags)
            .into_iter()
            .filter_map(|(tag, version)| Some((tag, version.as_str()?.to_owned())))
            .collect()
    }

    fn fields(&self) -> Fields<'_> {
        serde_json::from_slice(&self.0).unwrap_or_default()
    }

    fn listed(
        &self,
        version: String,
        metadata: &RawValue,
        published_at: Option<OffsetDateTime>,
    ) -> Option<UpstreamVersion> {
        let document: Value = serde_json::from_str(metadata.get()).ok()?;
        let dist = &document["dist"];
        Some(UpstreamVersion {
            version,
            metadata: self.0.slice_ref(metadata.get().as_bytes()),
            tarball: dist["tarball"].as_str()?.to_owned(),
            integrity: UpstreamIntegrity::listed(
                dist["integrity"].as_str(),
                dist["shasum"].as_str(),
            ),
            deprecated: document["deprecated"].as_str().map(str::to_owned),
            published_at,
        })
    }
}

/// The entries of `object`; none when it is absent or no object.
fn entries<'a, T: Deserialize<'a>>(object: Option<&'a RawValue>) -> BTreeMap<String, T> {
    object
        .and_then(|object| serde_json::from_str(object.get()).ok())
        .unwrap_or_default()
}

fn moment(time: &Value) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(time.as_str()?, &Rfc3339).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::macros::datetime;

    use super::*;

    fn left_pad() -> UpstreamPackument {
        UpstreamPackument::new(
            json!({
            "name": "left-pad",
            "dist-tags": { "latest": "1.1.0", "next": "2.0.0-rc.1" },
            "versions": {
                "1.0.0": {
                    "name": "left-pad",
                    "version": "1.0.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz",
                        "shasum": "aa"
                    }
                },
                "1.1.0": {
                    "name": "left-pad",
                    "version": "1.1.0",
                    "dist": {
                        "tarball": "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
                        "integrity": "sha512-AAAA"
                    }
                },
                "2.0.0-rc.1": { "name": "left-pad", "version": "2.0.0-rc.1", "dist": {} }
            },
            "time": { "1.1.0": "2016-03-23T19:20:17.000Z" }
            })
            .to_string(),
        )
    }

    #[test]
    fn lists_each_version_that_names_a_tarball() {
        let versions: Vec<String> = left_pad()
            .versions()
            .into_iter()
            .map(|listed| listed.version)
            .collect();

        assert_eq!(versions, ["1.0.0", "1.1.0"]);
    }

    #[test]
    fn reads_a_version_with_its_tarball_integrity_and_publication_time() {
        let version = left_pad().version("1.1.0").expect("a listed version");

        assert_eq!(
            (
                version.tarball.as_str(),
                version.integrity.served(),
                version.published_at
            ),
            (
                "https://registry.npmjs.org/left-pad/-/left-pad-1.1.0.tgz",
                Some("sha512-AAAA".to_owned()),
                Some(datetime!(2016-03-23 19:20:17 UTC))
            )
        );
    }

    #[test]
    fn names_each_dist_tag_and_its_version() {
        let mut tags = left_pad().dist_tags();
        tags.sort();

        assert_eq!(
            tags,
            [
                ("latest".to_owned(), "1.1.0".to_owned()),
                ("next".to_owned(), "2.0.0-rc.1".to_owned())
            ]
        );
    }

    #[test]
    fn lists_nothing_of_a_document_that_names_no_versions_or_tags() {
        for document in ["{}", "[]", r#"{"versions": [], "dist-tags": 1}"#] {
            let packument = UpstreamPackument::new(document.to_owned());

            assert_eq!(
                (packument.versions(), packument.dist_tags()),
                (vec![], vec![])
            );
        }
    }
}
