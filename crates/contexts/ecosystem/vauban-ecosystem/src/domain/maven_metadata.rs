//! The `maven-metadata.xml` Maven's resolver writes on deploy: an artifact's, listing its versions
//! in the order they were first deployed, and a snapshot's, mapping each of its files to the newest
//! build that holds it.

use time::OffsetDateTime;
use time::macros::format_description;

/// What a snapshot's metadata states: its newest build, and each of its files' newest build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotVersions {
    /// `yyyyMMdd.HHmmss`, in UTC.
    pub timestamp: String,
    pub build_number: u32,
    pub files: Vec<SnapshotFile>,
    pub last_updated: OffsetDateTime,
}

/// A file of a snapshot, by classifier and extension, and the newest build that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFile {
    pub classifier: Option<String>,
    pub extension: String,
    /// The build's version: `1.0-20261223.021500-1`.
    pub version: String,
    pub updated: OffsetDateTime,
}

/// A plugin a group's metadata maps a prefix to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenPlugin {
    pub prefix: String,
    pub artifact_id: String,
    pub name: String,
}

/// The document for the snapshot `version` of `group`'s `artifact`.
pub fn version_metadata(
    group: &str,
    artifact: &str,
    version: &str,
    snapshot: &SnapshotVersions,
) -> String {
    let mut document = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata modelVersion=\"1.1.0\">\n",
    );
    element(&mut document, 1, "groupId", group);
    element(&mut document, 1, "artifactId", artifact);
    element(&mut document, 1, "version", version);
    document.push_str("  <versioning>\n    <snapshot>\n");
    element(&mut document, 3, "timestamp", &snapshot.timestamp);
    element(
        &mut document,
        3,
        "buildNumber",
        &snapshot.build_number.to_string(),
    );
    document.push_str("    </snapshot>\n");
    element(
        &mut document,
        2,
        "lastUpdated",
        &timestamp(snapshot.last_updated),
    );
    document.push_str("    <snapshotVersions>\n");
    for file in &snapshot.files {
        document.push_str("      <snapshotVersion>\n");
        if let Some(classifier) = &file.classifier {
            element(&mut document, 4, "classifier", classifier);
        }
        element(&mut document, 4, "extension", &file.extension);
        element(&mut document, 4, "value", &file.version);
        element(&mut document, 4, "updated", &timestamp(file.updated));
        document.push_str("      </snapshotVersion>\n");
    }
    document.push_str("    </snapshotVersions>\n  </versioning>\n</metadata>\n");
    document
}

/// The document for `group`'s `artifact`, holding `versions` and last updated at `last_updated`,
/// and for the group `group.artifact`, mapping prefixes to `plugins`.
pub fn artifact_metadata(
    group: &str,
    artifact: &str,
    versions: &[String],
    plugins: &[MavenPlugin],
    last_updated: OffsetDateTime,
) -> String {
    let mut document = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<metadata>\n");
    if !versions.is_empty() {
        versioning(&mut document, group, artifact, versions, last_updated);
    }
    if !plugins.is_empty() {
        plugin_prefixes(&mut document, plugins);
    }
    document.push_str("</metadata>\n");
    document
}

fn versioning(
    document: &mut String,
    group: &str,
    artifact: &str,
    versions: &[String],
    last_updated: OffsetDateTime,
) {
    element(document, 1, "groupId", group);
    element(document, 1, "artifactId", artifact);
    document.push_str("  <versioning>\n");
    if let Some(last) = versions.last() {
        element(document, 2, "latest", last);
    }
    let release = versions
        .iter()
        .rfind(|version| !version.ends_with("-SNAPSHOT"));
    if let Some(release) = release {
        element(document, 2, "release", release);
    }
    document.push_str("    <versions>\n");
    for version in versions {
        element(document, 3, "version", version);
    }
    document.push_str("    </versions>\n");
    element(document, 2, "lastUpdated", &timestamp(last_updated));
    document.push_str("  </versioning>\n");
}

fn plugin_prefixes(document: &mut String, plugins: &[MavenPlugin]) {
    document.push_str("  <plugins>\n");
    for plugin in plugins {
        document.push_str("    <plugin>\n");
        element(document, 3, "name", &plugin.name);
        element(document, 3, "prefix", &plugin.prefix);
        element(document, 3, "artifactId", &plugin.artifact_id);
        document.push_str("    </plugin>\n");
    }
    document.push_str("  </plugins>\n");
}

fn element(document: &mut String, depth: usize, name: &str, text: &str) {
    let indent = "  ".repeat(depth);
    document.push_str(&format!("{indent}<{name}>{}</{name}>\n", escaped(text)));
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn timestamp(instant: OffsetDateTime) -> String {
    instant
        .to_offset(time::UtcOffset::UTC)
        .format(format_description!(
            "[year][month][day][hour][minute][second]"
        ))
        .expect("a UTC instant formats as digits")
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn lists_the_versions_with_the_last_one_as_latest_and_release() {
        let versions = ["1.0".to_owned(), "1.1".to_owned()];

        let document = artifact_metadata(
            "com.acme",
            "app",
            &versions,
            &[],
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert_eq!(
            document,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <metadata>\n\
             \x20 <groupId>com.acme</groupId>\n\
             \x20 <artifactId>app</artifactId>\n\
             \x20 <versioning>\n\
             \x20   <latest>1.1</latest>\n\
             \x20   <release>1.1</release>\n\
             \x20   <versions>\n\
             \x20     <version>1.0</version>\n\
             \x20     <version>1.1</version>\n\
             \x20   </versions>\n\
             \x20   <lastUpdated>20261222090507</lastUpdated>\n\
             \x20 </versioning>\n\
             </metadata>\n"
        );
    }

    #[test]
    fn names_the_last_version_latest_and_the_last_release_release() {
        let versions = ["1.0".to_owned(), "1.1-SNAPSHOT".to_owned()];

        let document = artifact_metadata(
            "com.acme",
            "app",
            &versions,
            &[],
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert!(
            document.contains("<latest>1.1-SNAPSHOT</latest>\n    <release>1.0</release>"),
            "{document}"
        );
    }

    #[test]
    fn names_no_release_of_an_artifact_holding_only_snapshots() {
        let document = artifact_metadata(
            "com.acme",
            "app",
            &["1.0-SNAPSHOT".to_owned()],
            &[],
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert!(!document.contains("<release>"), "{document}");
    }

    #[test]
    fn maps_each_prefix_of_a_group_to_its_plugin_with_the_name_escaped() {
        let plugins = [MavenPlugin {
            prefix: "dependency".to_owned(),
            artifact_id: "maven-dependency-plugin".to_owned(),
            name: "<Deps> & Co".to_owned(),
        }];

        let document = artifact_metadata(
            "org.apache.maven",
            "plugins",
            &[],
            &plugins,
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert_eq!(
            document,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <metadata>\n\
             \x20 <plugins>\n\
             \x20   <plugin>\n\
             \x20     <name>&lt;Deps&gt; &amp; Co</name>\n\
             \x20     <prefix>dependency</prefix>\n\
             \x20     <artifactId>maven-dependency-plugin</artifactId>\n\
             \x20   </plugin>\n\
             \x20 </plugins>\n\
             </metadata>\n"
        );
    }

    #[test]
    fn maps_each_file_of_a_snapshot_to_the_newest_build_that_holds_it() {
        let snapshot = SnapshotVersions {
            timestamp: "20261224.000000".to_owned(),
            build_number: 2,
            files: vec![
                SnapshotFile {
                    classifier: None,
                    extension: "jar".to_owned(),
                    version: "1.0-20261223.021500-1".to_owned(),
                    updated: datetime!(2026-12-23 02:15:00 UTC),
                },
                SnapshotFile {
                    classifier: Some("sources".to_owned()),
                    extension: "jar".to_owned(),
                    version: "1.0-20261224.000000-2".to_owned(),
                    updated: datetime!(2026-12-24 00:00:01 UTC),
                },
            ],
            last_updated: datetime!(2026-12-24 00:00:01 UTC),
        };

        let document = version_metadata("com.acme", "app", "1.0-SNAPSHOT", &snapshot);

        assert_eq!(
            document,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <metadata modelVersion=\"1.1.0\">\n\
             \x20 <groupId>com.acme</groupId>\n\
             \x20 <artifactId>app</artifactId>\n\
             \x20 <version>1.0-SNAPSHOT</version>\n\
             \x20 <versioning>\n\
             \x20   <snapshot>\n\
             \x20     <timestamp>20261224.000000</timestamp>\n\
             \x20     <buildNumber>2</buildNumber>\n\
             \x20   </snapshot>\n\
             \x20   <lastUpdated>20261224000001</lastUpdated>\n\
             \x20   <snapshotVersions>\n\
             \x20     <snapshotVersion>\n\
             \x20       <extension>jar</extension>\n\
             \x20       <value>1.0-20261223.021500-1</value>\n\
             \x20       <updated>20261223021500</updated>\n\
             \x20     </snapshotVersion>\n\
             \x20     <snapshotVersion>\n\
             \x20       <classifier>sources</classifier>\n\
             \x20       <extension>jar</extension>\n\
             \x20       <value>1.0-20261224.000000-2</value>\n\
             \x20       <updated>20261224000001</updated>\n\
             \x20     </snapshotVersion>\n\
             \x20   </snapshotVersions>\n\
             \x20 </versioning>\n\
             </metadata>\n"
        );
    }

    #[test]
    fn escapes_what_xml_would_read_as_markup() {
        let document = artifact_metadata(
            "com.acme",
            "app",
            &["1.0&<2>".to_owned()],
            &[],
            datetime!(2026-12-22 09:05:07 UTC),
        );

        assert!(document.contains("<version>1.0&amp;&lt;2&gt;</version>"));
    }
}
