use std::str::FromStr;

/// A file in a Maven repository, by the coordinates its path spells in Maven's repository layout:
/// `<groupId as directories>/<artifactId>/<version>/<artifactId>-<version>[-<classifier>].<extension>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenPath {
    /// Dotted, as a POM writes it: `com.acme`.
    pub group: String,
    pub artifact: String,
    pub version: String,
    pub classifier: Option<String>,
    /// Everything after the first dot past the version or classifier: `jar`, `tar.gz`, `jar.sha1`.
    pub extension: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a file of a Maven repository: {0}")]
pub struct MalformedMavenPath(pub String);

impl FromStr for MavenPath {
    type Err = MalformedMavenPath;

    fn from_str(path: &str) -> Result<Self, Self::Err> {
        let malformed = || MalformedMavenPath(path.to_owned());
        let segments: Vec<&str> = path.split('/').collect();
        if segments.len() < 4 || !segments.iter().all(|segment| is_coordinate(segment)) {
            return Err(malformed());
        }
        let [group @ .., artifact, version, file] = segments.as_slice() else {
            return Err(malformed());
        };
        let (version, named) = match file.strip_prefix(&format!("{artifact}-{version}")) {
            Some(named) => ((*version).to_owned(), named),
            None => built(artifact, version, file).ok_or_else(malformed)?,
        };
        let (classifier, extension) = match named.strip_prefix('-') {
            Some(classified) => {
                let (classifier, extension) = classified.split_once('.').ok_or_else(malformed)?;
                (Some(classifier), extension)
            }
            None => (None, named.strip_prefix('.').ok_or_else(malformed)?),
        };
        if classifier.is_some_and(str::is_empty) || extension.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            group: group.join("."),
            artifact: (*artifact).to_owned(),
            version,
            classifier: classifier.map(str::to_owned),
            extension: extension.to_owned(),
        })
    }
}

/// The version of the snapshot build `file` is named for in `snapshot`'s directory, and what its
/// name holds past it: `app-1.0-20261223.021500-1.jar` names the build `1.0-20261223.021500-1`.
fn built<'a>(artifact: &str, snapshot: &str, file: &'a str) -> Option<(String, &'a str)> {
    let base = snapshot.strip_suffix("SNAPSHOT")?;
    let stamped = file.strip_prefix(&format!("{artifact}-{base}"))?;
    let (timestamp, rest) = stamped.split_at_checked(15)?;
    let (date, time) = timestamp.split_once('.')?;
    let build_number_length = rest.strip_prefix('-')?.find(['-', '.'])?;
    let (build_number, named) = rest[1..].split_at(build_number_length);
    let is_build = date.len() == 8
        && time.len() == 6
        && [date, time, build_number]
            .iter()
            .all(|digits| !digits.is_empty() && digits.chars().all(|digit| digit.is_ascii_digit()));
    is_build.then(|| (format!("{base}{timestamp}-{build_number}"), named))
}

/// A non-empty segment of Maven's coordinate characters, never `.` or `..`.
pub(super) fn is_coordinate(segment: &str) -> bool {
    !segment.is_empty()
        && segment != "."
        && segment != ".."
        && segment
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str) -> MavenPath {
        path.parse().expect("a Maven path")
    }

    fn coordinates(path: &str) -> (String, String, String, Option<String>, String) {
        let read = read(path);
        (
            read.group,
            read.artifact,
            read.version,
            read.classifier,
            read.extension,
        )
    }

    fn spelled(
        group: &str,
        artifact: &str,
        version: &str,
        classifier: Option<&str>,
        extension: &str,
    ) -> (String, String, String, Option<String>, String) {
        (
            group.to_owned(),
            artifact.to_owned(),
            version.to_owned(),
            classifier.map(str::to_owned),
            extension.to_owned(),
        )
    }

    fn is_refused(path: &str) -> bool {
        path.parse::<MavenPath>().is_err()
    }

    #[test]
    fn reads_each_coordinate_of_an_artifact_s_file() {
        assert_eq!(
            coordinates("com/acme/app/1.0/app-1.0.jar"),
            spelled("com.acme", "app", "1.0", None, "jar")
        );
    }

    #[test]
    fn reads_a_group_of_one_directory() {
        assert_eq!(
            coordinates("acme/app/1.0/app-1.0.pom"),
            spelled("acme", "app", "1.0", None, "pom")
        );
    }

    #[test]
    fn reads_a_classifier() {
        assert_eq!(
            coordinates("com/acme/app/1.0/app-1.0-sources.jar"),
            spelled("com.acme", "app", "1.0", Some("sources"), "jar")
        );
    }

    #[test]
    fn reads_a_compound_extension() {
        assert_eq!(
            coordinates("com/acme/app/1.0/app-1.0.tar.gz"),
            spelled("com.acme", "app", "1.0", None, "tar.gz")
        );
    }

    #[test]
    fn reads_a_checksum_s_extension_whole() {
        assert_eq!(
            coordinates("com/acme/app/1.0/app-1.0-sources.jar.sha1"),
            spelled("com.acme", "app", "1.0", Some("sources"), "jar.sha1")
        );
    }

    #[test]
    fn reads_a_version_with_hyphens() {
        assert_eq!(
            coordinates("com/acme/app/1.0-beta-1/app-1.0-beta-1.jar"),
            spelled("com.acme", "app", "1.0-beta-1", None, "jar")
        );
    }

    #[test]
    fn reads_a_snapshot_build_s_file_under_the_build_s_version() {
        assert_eq!(
            coordinates("com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar"),
            spelled("com.acme", "app", "1.0-20261223.021500-1", None, "jar")
        );
    }

    #[test]
    fn reads_a_snapshot_build_s_classifier() {
        assert_eq!(
            coordinates("com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-12-sources.jar"),
            spelled(
                "com.acme",
                "app",
                "1.0-20261223.021500-12",
                Some("sources"),
                "jar"
            )
        );
    }

    #[test]
    fn reads_a_snapshot_s_file_named_for_its_base_version() {
        assert_eq!(
            coordinates("com/acme/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar"),
            spelled("com.acme", "app", "1.0-SNAPSHOT", None, "jar")
        );
    }

    #[test]
    fn refuses_a_snapshot_s_file_named_for_no_build() {
        assert!(is_refused("com/acme/app/1.0-SNAPSHOT/app-1.0-2026-1.jar"));
        assert!(is_refused(
            "com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-.jar"
        ));
    }

    #[test]
    fn refuses_a_path_without_a_group() {
        assert!(is_refused("app/1.0/app-1.0.jar"));
    }

    #[test]
    fn refuses_a_file_not_named_for_its_artifact_and_version() {
        assert!(is_refused("com/acme/app/1.0/other-1.0.jar"));
        assert!(is_refused("com/acme/app/1.0/app-1.1.jar"));
    }

    #[test]
    fn refuses_a_file_without_an_extension() {
        assert!(is_refused("com/acme/app/1.0/app-1.0"));
        assert!(is_refused("com/acme/app/1.0/app-1.0-sources"));
        assert!(is_refused("com/acme/app/1.0/app-1.0."));
    }

    #[test]
    fn refuses_an_empty_classifier() {
        assert!(is_refused("com/acme/app/1.0/app-1.0-.jar"));
    }

    #[test]
    fn refuses_an_empty_segment() {
        assert!(is_refused("com//app/1.0/app-1.0.jar"));
        assert!(is_refused("com/acme/app/1.0/app-1.0.jar/"));
    }

    #[test]
    fn refuses_a_segment_that_names_a_directory_relatively() {
        assert!(is_refused("com/../app/1.0/app-1.0.jar"));
        assert!(is_refused("com/./app/1.0/app-1.0.jar"));
    }

    #[test]
    fn refuses_a_character_outside_maven_s_coordinates() {
        assert!(is_refused("com/ac me/app/1.0/app-1.0.jar"));
        assert!(is_refused("com/acme/app/1.0/app-1.0.jar%00"));
        assert!(is_refused("com/acme\\app/1.0/app-1.0.jar"));
    }

    #[test]
    fn refuses_maven_metadata_until_it_is_served() {
        assert!(is_refused("com/acme/app/maven-metadata.xml"));
    }
}
