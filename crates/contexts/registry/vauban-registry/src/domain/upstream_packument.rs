//! A package's document as an npm upstream serves it: the versions it lists, each with its
//! tarball and integrity, and its dist-tags.

use serde_json::Value;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::UpstreamIntegrity;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamPackument(Value);

/// One version an upstream lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpstreamVersion {
    pub version: String,
    /// The version's document, as upstream serves it.
    pub metadata: Value,
    /// Where upstream serves its tarball.
    pub tarball: String,
    pub integrity: UpstreamIntegrity,
    /// When upstream says it was published.
    pub published_at: Option<OffsetDateTime>,
}

impl UpstreamPackument {
    pub fn new(document: Value) -> Self {
        Self(document)
    }

    pub fn document(&self) -> &Value {
        &self.0
    }

    /// Each version listed with a tarball, in the order upstream lists them.
    pub fn versions(&self) -> Vec<UpstreamVersion> {
        self.0["versions"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(version, metadata)| self.listed(version, metadata))
            .collect()
    }

    pub fn version(&self, version: &str) -> Option<UpstreamVersion> {
        self.listed(version, self.0["versions"].get(version)?)
    }

    /// Each dist-tag and the version it names.
    pub fn dist_tags(&self) -> Vec<(String, String)> {
        self.0["dist-tags"]
            .as_object()
            .into_iter()
            .flatten()
            .filter_map(|(tag, version)| Some((tag.clone(), version.as_str()?.to_owned())))
            .collect()
    }

    fn listed(&self, version: &str, metadata: &Value) -> Option<UpstreamVersion> {
        let dist = &metadata["dist"];
        Some(UpstreamVersion {
            version: version.to_owned(),
            metadata: metadata.clone(),
            tarball: dist["tarball"].as_str()?.to_owned(),
            integrity: UpstreamIntegrity::listed(
                dist["integrity"].as_str(),
                dist["shasum"].as_str(),
            ),
            published_at: self.0["time"][version]
                .as_str()
                .and_then(|time| OffsetDateTime::parse(time, &Rfc3339).ok()),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use time::macros::datetime;

    use super::*;

    fn left_pad() -> UpstreamPackument {
        UpstreamPackument::new(json!({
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
        }))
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
}
