use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::maven_path::is_coordinate;
use super::{MalformedMavenPath, MavenPath};

const METADATA: &str = "maven-metadata.xml";

/// What a write to a Maven repository's path is, as `mvn deploy` sends them: a file, a checksum
/// vouching for one, or the artifact's `maven-metadata.xml` and its checksums.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MavenWrite {
    File(MavenPath),
    Checksum {
        file: MavenPath,
        algorithm: ChecksumAlgorithm,
    },
    ArtifactMetadata {
        group: String,
        artifact: String,
        checksum: Option<ChecksumAlgorithm>,
    },
    /// A snapshot's `maven-metadata.xml`, in its base version's directory, or its checksums.
    VersionMetadata {
        group: String,
        artifact: String,
        version: String,
        checksum: Option<ChecksumAlgorithm>,
    },
}

/// The checksums Maven writes beside a file, by their extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Sha1,
    Md5,
    Sha256,
    Sha512,
}

impl MavenWrite {
    pub fn read(path: &str) -> Result<Self, MalformedMavenPath> {
        if let Some(metadata) = version_metadata(path).or_else(|| artifact_metadata(path)) {
            return Ok(metadata);
        }
        let read: MavenPath = path.parse()?;
        let checksum = ChecksumAlgorithm::ALL.into_iter().find_map(|algorithm| {
            let extension = read.extension.strip_suffix(algorithm.extension())?;
            let extension = extension
                .strip_suffix('.')
                .filter(|base| !base.is_empty())?;
            Some((algorithm, extension.to_owned()))
        });
        Ok(match checksum {
            Some((algorithm, extension)) => Self::Checksum {
                file: MavenPath { extension, ..read },
                algorithm,
            },
            None => Self::File(read),
        })
    }
}

impl ChecksumAlgorithm {
    /// The checksum a body states: its first word, hex of this algorithm's length, lowercased.
    pub fn stated(self, body: &str) -> Option<String> {
        let word = body.split_whitespace().next()?;
        let is_hex = word.chars().all(|character| character.is_ascii_hexdigit());
        (is_hex && word.len() == self.hex_length()).then(|| word.to_ascii_lowercase())
    }

    /// The checksum of `bytes`, in lowercase hex.
    pub fn digest(self, bytes: &[u8]) -> String {
        let digest = match self {
            Self::Sha1 => Sha1::digest(bytes).to_vec(),
            Self::Md5 => Md5::digest(bytes).to_vec(),
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
            Self::Sha512 => Sha512::digest(bytes).to_vec(),
        };
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    const ALL: [Self; 4] = [Self::Sha1, Self::Md5, Self::Sha256, Self::Sha512];

    fn extension(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    fn hex_length(self) -> usize {
        match self {
            Self::Sha1 => 40,
            Self::Md5 => 32,
            Self::Sha256 => 64,
            Self::Sha512 => 128,
        }
    }
}

impl MavenPath {
    /// Whether the file is named for its snapshot's base version rather than for a build of it,
    /// as only a deploy that keeps no timestamp names it.
    pub fn is_a_snapshot_without_its_build(&self) -> bool {
        self.version.ends_with("-SNAPSHOT")
    }
}

/// `<groupId as directories>/<artifactId>/maven-metadata.xml`, or one of its checksums.
fn artifact_metadata(path: &str) -> Option<MavenWrite> {
    let segments: Vec<&str> = path.split('/').collect();
    let [group @ .., artifact, file] = segments.as_slice() else {
        return None;
    };
    let checksum = metadata_checksum(file)?;
    is_coordinates(group, &[*artifact]).then(|| MavenWrite::ArtifactMetadata {
        group: group.join("."),
        artifact: (*artifact).to_owned(),
        checksum,
    })
}

/// `<groupId as directories>/<artifactId>/<baseVersion>/maven-metadata.xml` for a snapshot's
/// base version, or one of its checksums.
fn version_metadata(path: &str) -> Option<MavenWrite> {
    let segments: Vec<&str> = path.split('/').collect();
    let [group @ .., artifact, version, file] = segments.as_slice() else {
        return None;
    };
    let checksum = metadata_checksum(file)?;
    let is_snapshot = version.ends_with("-SNAPSHOT");
    (is_snapshot && is_coordinates(group, &[*artifact, *version])).then(|| {
        MavenWrite::VersionMetadata {
            group: group.join("."),
            artifact: (*artifact).to_owned(),
            version: (*version).to_owned(),
            checksum,
        }
    })
}

/// Whether `file` is `maven-metadata.xml`, and by which algorithm when it is a checksum of it.
fn metadata_checksum(file: &str) -> Option<Option<ChecksumAlgorithm>> {
    match file.strip_prefix(METADATA)? {
        "" => Some(None),
        suffix => ChecksumAlgorithm::ALL
            .into_iter()
            .find(|algorithm| suffix == format!(".{}", algorithm.extension()))
            .map(Some),
    }
}

fn is_coordinates(group: &[&str], named: &[&str]) -> bool {
    !group.is_empty()
        && group
            .iter()
            .chain(named)
            .all(|segment| is_coordinate(segment))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str) -> MavenPath {
        path.parse().expect("a Maven path")
    }

    #[test]
    fn reads_a_file() {
        assert_eq!(
            MavenWrite::read("com/acme/app/1.0/app-1.0.jar"),
            Ok(MavenWrite::File(file("com/acme/app/1.0/app-1.0.jar")))
        );
    }

    #[test]
    fn reads_each_checksum_beside_a_file_as_vouching_for_it() {
        let read = ["sha1", "md5", "sha256", "sha512"].map(|suffix| {
            MavenWrite::read(&format!("com/acme/app/1.0/app-1.0-sources.jar.{suffix}"))
        });

        let vouching = |algorithm| {
            Ok(MavenWrite::Checksum {
                file: file("com/acme/app/1.0/app-1.0-sources.jar"),
                algorithm,
            })
        };
        assert_eq!(
            read,
            [
                vouching(ChecksumAlgorithm::Sha1),
                vouching(ChecksumAlgorithm::Md5),
                vouching(ChecksumAlgorithm::Sha256),
                vouching(ChecksumAlgorithm::Sha512),
            ]
        );
    }

    #[test]
    fn reads_the_artifact_s_metadata_and_its_checksums_as_naming_group_and_artifact() {
        let metadata = |checksum| {
            Ok(MavenWrite::ArtifactMetadata {
                group: "com.acme".to_owned(),
                artifact: "app".to_owned(),
                checksum,
            })
        };
        assert_eq!(
            [
                MavenWrite::read("com/acme/app/maven-metadata.xml"),
                MavenWrite::read("com/acme/app/maven-metadata.xml.sha1"),
            ],
            [metadata(None), metadata(Some(ChecksumAlgorithm::Sha1))]
        );
    }

    #[test]
    fn reads_a_snapshot_s_metadata_and_its_checksums_as_naming_its_base_version() {
        let metadata = |checksum| {
            Ok(MavenWrite::VersionMetadata {
                group: "com.acme".to_owned(),
                artifact: "app".to_owned(),
                version: "1.0-SNAPSHOT".to_owned(),
                checksum,
            })
        };
        assert_eq!(
            [
                MavenWrite::read("com/acme/app/1.0-SNAPSHOT/maven-metadata.xml"),
                MavenWrite::read("com/acme/app/1.0-SNAPSHOT/maven-metadata.xml.md5"),
            ],
            [metadata(None), metadata(Some(ChecksumAlgorithm::Md5))]
        );
    }

    #[test]
    fn refuses_metadata_without_a_group() {
        assert!(MavenWrite::read("app/maven-metadata.xml").is_err());
    }

    #[test]
    fn refuses_metadata_with_a_segment_that_names_a_directory_relatively() {
        assert!(MavenWrite::read("com/../app/maven-metadata.xml").is_err());
    }

    #[test]
    fn refuses_a_path_maven_s_layout_does_not_name() {
        assert!(MavenWrite::read("com/acme/app/1.0/other-1.0.jar").is_err());
    }

    #[test]
    fn reads_a_checksum_s_first_word_lowercased() {
        let sha1 = "A9993E364706816ABA3E25717850C26C9CD0D89D";

        assert_eq!(
            ChecksumAlgorithm::Sha1.stated(&format!("{sha1}  app-1.0.jar\n")),
            Some(sha1.to_ascii_lowercase())
        );
    }

    #[test]
    fn digests_bytes_as_the_lowercase_hex_of_each_algorithm() {
        let digests = ChecksumAlgorithm::ALL.map(|algorithm| algorithm.digest(b"abc"));

        assert_eq!(
            digests,
            [
                "a9993e364706816aba3e25717850c26c9cd0d89d".to_owned(),
                "900150983cd24fb0d6963f7d28e17f72".to_owned(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned(),
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f".to_owned(),
            ]
        );
    }

    #[test]
    fn states_no_checksum_of_another_length_or_not_hex() {
        assert_eq!(
            (
                ChecksumAlgorithm::Md5.stated("a9993e364706816aba3e25717850c26c9cd0d89d"),
                ChecksumAlgorithm::Md5.stated("zz000000000000000000000000000000"),
                ChecksumAlgorithm::Md5.stated(""),
            ),
            (None, None, None)
        );
    }

    #[test]
    fn a_file_named_for_its_snapshot_s_base_version_names_no_build() {
        assert_eq!(
            (
                file("com/acme/app/1.0-SNAPSHOT/app-1.0-SNAPSHOT.jar")
                    .is_a_snapshot_without_its_build(),
                file("com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar")
                    .is_a_snapshot_without_its_build(),
                file("com/acme/app/1.0/app-1.0.jar").is_a_snapshot_without_its_build(),
            ),
            (true, false, false)
        );
    }
}
