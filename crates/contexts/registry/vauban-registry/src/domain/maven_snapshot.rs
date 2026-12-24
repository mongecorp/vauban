//! A Maven snapshot's builds: each deploy of `1.0-SNAPSHOT` is held under a version of its own,
//! `1.0-20261223.021500-1`, its UTC timestamp then its build number.

use time::OffsetDateTime;

use super::MavenCoordinates;

/// A build of a snapshot, as its version names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotBuild {
    /// `1.0-SNAPSHOT`.
    pub base_version: String,
    /// `yyyyMMdd.HHmmss`, in UTC.
    pub timestamp: String,
    pub build_number: u32,
}

impl SnapshotBuild {
    /// The build `version` names, if it names one.
    pub fn of(version: &str) -> Option<Self> {
        let (rest, build_number) = version.rsplit_once('-')?;
        let (base, timestamp) = rest.rsplit_once('-')?;
        let (date, time) = timestamp.split_once('.')?;
        let is_timestamp = date.len() == 8
            && time.len() == 6
            && date
                .chars()
                .chain(time.chars())
                .all(|digit| digit.is_ascii_digit());
        let is_build_number = build_number.chars().all(|digit| digit.is_ascii_digit());
        if !is_timestamp || !is_build_number || base.is_empty() {
            return None;
        }
        Some(Self {
            base_version: format!("{base}-SNAPSHOT"),
            timestamp: timestamp.to_owned(),
            build_number: build_number.parse().ok()?,
        })
    }

    /// The order builds were made in: by timestamp, then by build number.
    fn order(&self) -> (&str, u32) {
        (&self.timestamp, self.build_number)
    }
}

/// The version a held version stands for: a build's base version, so advisories match a build as
/// coming before the release it leads to and metadata lists it once; any other version itself.
pub fn base_version_of(version: &str) -> String {
    SnapshotBuild::of(version).map_or_else(|| version.to_owned(), |build| build.base_version)
}

/// A file held for a build of a snapshot, and when it was deployed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldSnapshotFile {
    pub coordinates: MavenCoordinates,
    pub deployed_at: OffsetDateTime,
}

/// What a snapshot's `maven-metadata.xml` states: its newest build, and for each file its builds
/// hold, by extension then classifier, the newest build that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotVersions {
    pub newest: SnapshotBuild,
    pub files: Vec<HeldSnapshotFile>,
    pub last_updated: OffsetDateTime,
}

impl SnapshotVersions {
    /// What `held` states of the snapshot; none when it holds no build of it.
    pub fn of(held: &[HeldSnapshotFile]) -> Option<Self> {
        let mut files: Vec<HeldSnapshotFile> = Vec::new();
        for file in held {
            let coordinates = &file.coordinates;
            let is_listed = files.iter().any(|listed| {
                listed.coordinates.classifier == coordinates.classifier
                    && listed.coordinates.extension == coordinates.extension
            });
            if is_listed {
                continue;
            }
            let classifier = coordinates.classifier.as_deref();
            if let Some(newest) = newest_holding(held, classifier, &coordinates.extension) {
                files.push(newest.clone());
            }
        }
        files.sort_by(|one, other| {
            let file = |held: &HeldSnapshotFile| {
                (
                    held.coordinates.extension.clone(),
                    held.coordinates.classifier.clone(),
                )
            };
            file(one).cmp(&file(other))
        });
        let newest = held
            .iter()
            .filter_map(|file| SnapshotBuild::of(&file.coordinates.version))
            .max_by(|one, other| one.order().cmp(&other.order()))?;
        let last_updated = files.iter().map(|file| file.deployed_at).max()?;
        Some(Self {
            newest,
            files,
            last_updated,
        })
    }
}

/// Of the files held for a snapshot's builds, the newest build's that holds a file with
/// `classifier` and `extension`.
pub fn newest_holding<'a>(
    files: &'a [HeldSnapshotFile],
    classifier: Option<&str>,
    extension: &str,
) -> Option<&'a HeldSnapshotFile> {
    files
        .iter()
        .filter(|file| {
            file.coordinates.classifier.as_deref() == classifier
                && file.coordinates.extension == extension
        })
        .filter_map(|file| Some((SnapshotBuild::of(&file.coordinates.version)?, file)))
        .max_by(|(one, _), (other, _)| one.order().cmp(&other.order()))
        .map(|(_, file)| file)
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    const DEPLOYED_AT: OffsetDateTime = datetime!(2026-12-23 02:15 UTC);

    fn file(version: &str, classifier: Option<&str>, extension: &str) -> HeldSnapshotFile {
        HeldSnapshotFile {
            coordinates: MavenCoordinates {
                group: "com.acme".to_owned(),
                artifact: "app".to_owned(),
                version: version.to_owned(),
                classifier: classifier.map(str::to_owned),
                extension: extension.to_owned(),
            },
            deployed_at: DEPLOYED_AT,
        }
    }

    #[test]
    fn reads_a_build_s_base_version_timestamp_and_number() {
        assert_eq!(
            SnapshotBuild::of("1.0-20261223.021500-12"),
            Some(SnapshotBuild {
                base_version: "1.0-SNAPSHOT".to_owned(),
                timestamp: "20261223.021500".to_owned(),
                build_number: 12,
            })
        );
    }

    #[test]
    fn reads_no_build_from_a_release_or_a_base_version() {
        assert_eq!(
            ["1.0", "1.0-SNAPSHOT", "1.0-beta-1", "1.0-2026.1-1"].map(SnapshotBuild::of),
            [None, None, None, None]
        );
    }

    #[test]
    fn matches_a_build_as_its_base_version_and_a_release_as_itself() {
        assert_eq!(
            [
                base_version_of("1.0-20261223.021500-1"),
                base_version_of("1.0")
            ],
            ["1.0-SNAPSHOT".to_owned(), "1.0".to_owned()]
        );
    }

    #[test]
    fn takes_the_newest_build_by_timestamp_then_build_number() {
        let files = [
            file("1.0-20261223.021500-2", None, "jar"),
            file("1.0-20261224.000000-1", None, "jar"),
            file("1.0-20261224.000000-3", None, "jar"),
        ];

        assert_eq!(
            newest_holding(&files, None, "jar"),
            Some(&file("1.0-20261224.000000-3", None, "jar"))
        );
    }

    #[test]
    fn takes_a_build_number_as_a_number_not_as_text() {
        let files = [
            file("1.0-20261223.021500-10", None, "jar"),
            file("1.0-20261223.021500-9", None, "jar"),
        ];

        assert_eq!(
            newest_holding(&files, None, "jar"),
            Some(&file("1.0-20261223.021500-10", None, "jar"))
        );
    }

    #[test]
    fn takes_the_newest_build_that_holds_the_file_asked_for() {
        let files = [
            file("1.0-20261223.021500-1", None, "jar"),
            file("1.0-20261223.021500-1", None, "pom"),
            file("1.0-20261224.000000-2", None, "pom"),
        ];

        assert_eq!(
            [
                newest_holding(&files, None, "jar"),
                newest_holding(&files, None, "pom"),
            ],
            [
                Some(&file("1.0-20261223.021500-1", None, "jar")),
                Some(&file("1.0-20261224.000000-2", None, "pom")),
            ]
        );
    }

    #[test]
    fn tells_a_file_apart_by_its_classifier() {
        let files = [
            file("1.0-20261223.021500-1", Some("sources"), "jar"),
            file("1.0-20261224.000000-2", None, "jar"),
        ];

        assert_eq!(
            newest_holding(&files, Some("sources"), "jar"),
            Some(&file("1.0-20261223.021500-1", Some("sources"), "jar"))
        );
    }

    #[test]
    fn takes_no_file_that_is_not_a_build() {
        let files = [file("1.0", None, "jar"), file("1.0-SNAPSHOT", None, "jar")];

        assert_eq!(newest_holding(&files, None, "jar"), None);
    }

    #[test]
    fn states_the_newest_build_and_for_each_file_the_newest_build_that_holds_it() {
        let held = [
            file("1.0-20261223.021500-1", None, "jar"),
            file("1.0-20261223.021500-1", None, "pom"),
            file("1.0-20261224.000000-2", None, "pom"),
        ];

        assert_eq!(
            SnapshotVersions::of(&held),
            Some(SnapshotVersions {
                newest: SnapshotBuild {
                    base_version: "1.0-SNAPSHOT".to_owned(),
                    timestamp: "20261224.000000".to_owned(),
                    build_number: 2,
                },
                files: vec![
                    file("1.0-20261223.021500-1", None, "jar"),
                    file("1.0-20261224.000000-2", None, "pom"),
                ],
                last_updated: DEPLOYED_AT,
            })
        );
    }

    #[test]
    fn states_each_file_in_one_order_whatever_order_its_builds_are_held_in() {
        let held = [
            file("1.0-20261224.000000-2", None, "pom"),
            file("1.0-20261223.021500-1", Some("sources"), "jar"),
            file("1.0-20261223.021500-1", None, "jar"),
        ];

        let stated = SnapshotVersions::of(&held).map(|stated| stated.files);

        assert_eq!(
            stated,
            Some(vec![
                file("1.0-20261223.021500-1", None, "jar"),
                file("1.0-20261223.021500-1", Some("sources"), "jar"),
                file("1.0-20261224.000000-2", None, "pom"),
            ])
        );
    }

    #[test]
    fn states_nothing_of_files_held_for_no_build() {
        assert_eq!(SnapshotVersions::of(&[file("1.0", None, "jar")]), None);
    }
}
