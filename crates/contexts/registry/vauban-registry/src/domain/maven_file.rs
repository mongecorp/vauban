use vauban_identity_contract::PrincipalId;
use vauban_storage::contract::Digest;

use super::{MavenPlugin, RepositoryName, base_version_of};

/// A file of a Maven release, by the coordinates its path spells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MavenCoordinates {
    /// Dotted, as a POM writes it: `com.acme`.
    pub group: String,
    pub artifact: String,
    pub version: String,
    pub classifier: Option<String>,
    pub extension: String,
}

/// What a file's bytes digest to by each algorithm Maven checksums with, in lowercase hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileChecksums {
    pub sha1: String,
    pub md5: String,
    pub sha256: String,
    pub sha512: String,
}

/// The checksums Maven writes beside a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MavenChecksum {
    Sha1,
    Md5,
    Sha256,
    Sha512,
}

impl MavenChecksum {
    /// The extension of the checksum file beside the file it digests.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

impl FileChecksums {
    /// The file's digest by `algorithm`.
    pub fn by(&self, algorithm: MavenChecksum) -> &str {
        match algorithm {
            MavenChecksum::Sha1 => &self.sha1,
            MavenChecksum::Md5 => &self.md5,
            MavenChecksum::Sha256 => &self.sha256,
            MavenChecksum::Sha512 => &self.sha512,
        }
    }
}

/// A held file: its bytes, their checksums, who deployed it and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptMavenFile {
    /// The blob its bytes are stored as.
    pub digest: Digest,
    pub size: u64,
    pub checksums: FileChecksums,
    pub deployed_by: PrincipalId,
    pub deployed_at: time::OffsetDateTime,
}

/// The versions of an artifact a repository holds, in the order they were first deployed, and
/// when a file of it was last deployed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactVersions {
    pub versions: Vec<String>,
    /// For a group, the plugins its prefixes name.
    pub plugins: Vec<MavenPlugin>,
    pub last_updated: time::OffsetDateTime,
}

impl ArtifactVersions {
    /// The versions as the artifact's metadata lists them: each snapshot's builds once, under its
    /// base version, where its first build was deployed.
    pub fn listed(self) -> Self {
        let mut versions: Vec<String> = Vec::new();
        for version in self.versions.iter().map(|version| base_version_of(version)) {
            if !versions.contains(&version) {
                versions.push(version);
            }
        }
        Self { versions, ..self }
    }
}

/// A deployed file to hold: its bytes stored as the blob `digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldMavenFile {
    pub repository: RepositoryName,
    pub coordinates: MavenCoordinates,
    pub digest: Digest,
    pub size: u64,
    pub checksums: FileChecksums,
    pub deployed_by: PrincipalId,
}

/// Why a release an enforced repository holds has no main archive for policy to judge it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnjudgedRelease {
    /// It holds files besides its pom, yet no main archive.
    NoMainArchive,
    /// It holds more than one, and its pom packages none of them.
    SeveralMainArchives,
}

/// The extensions of the archives a release's packaging makes its main one.
pub const MAIN_ARCHIVES: [&str; 4] = ["jar", "war", "ear", "aar"];

impl MavenCoordinates {
    /// Whether the file is a release's main archive, the one whose composition is the release's.
    pub fn is_main_archive(&self) -> bool {
        self.classifier.is_none() && MAIN_ARCHIVES.contains(&self.extension.as_str())
    }

    /// Whether the file is the CycloneDX SBOM a release's deployer supplies beside its archives.
    pub fn is_supplied_sbom(&self) -> bool {
        self.classifier.as_deref() == Some("cyclonedx") && self.extension == "json"
    }

    /// Whether the file is a release's pom or its Gradle module metadata, or a signature of
    /// either: no code for policy to judge.
    pub fn holds_no_code(&self) -> bool {
        self.classifier.is_none()
            && matches!(
                self.extension.as_str(),
                "pom" | "pom.asc" | "module" | "module.asc"
            )
    }

    /// Where a Maven repository lays the file out: `com/acme/app/1.0/app-1.0-sources.jar`, a
    /// snapshot build's in its snapshot's directory.
    pub fn path(&self) -> String {
        let (artifact, version) = (&self.artifact, &self.version);
        let classifier = self
            .classifier
            .as_ref()
            .map_or(String::new(), |classifier| format!("-{classifier}"));
        format!(
            "{}/{artifact}/{}/{artifact}-{version}{classifier}.{}",
            self.group.replace('.', "/"),
            base_version_of(version),
            self.extension
        )
    }

    /// Whether the file is named for a snapshot's base version, `1.0-SNAPSHOT`, rather than for one
    /// of its builds or a release.
    pub fn names_a_snapshot(&self) -> bool {
        self.version.ends_with("-SNAPSHOT")
    }

    /// The pom of the release this file belongs to.
    pub fn pom(&self) -> Self {
        Self {
            classifier: None,
            extension: "pom".to_owned(),
            ..self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(classifier: Option<&str>, extension: &str) -> MavenCoordinates {
        MavenCoordinates {
            group: "com.acme".to_owned(),
            artifact: "app".to_owned(),
            version: "1.0".to_owned(),
            classifier: classifier.map(str::to_owned),
            extension: extension.to_owned(),
        }
    }

    #[test]
    fn takes_a_classifier_less_jar_war_ear_or_aar_for_a_release_s_main_archive() {
        assert_eq!(
            ["jar", "war", "ear", "aar"].map(|extension| file(None, extension).is_main_archive()),
            [true; 4]
        );
    }

    #[test]
    fn takes_no_classified_archive_pom_or_other_file_for_a_release_s_main_archive() {
        let others = [
            file(Some("sources"), "jar"),
            file(Some("classes"), "war"),
            file(None, "pom"),
            file(None, "zip"),
            file(None, "jar.asc"),
        ];

        assert_eq!(others.map(|file| file.is_main_archive()), [false; 5]);
    }

    #[test]
    fn counts_a_pom_its_module_metadata_and_their_signatures_as_holding_no_code() {
        assert_eq!(
            [
                file(None, "pom"),
                file(None, "pom.asc"),
                file(None, "module"),
                file(None, "module.asc"),
            ]
            .map(|file| file.holds_no_code()),
            [true; 4]
        );
    }

    #[test]
    fn counts_any_other_file_as_holding_code() {
        let others = [
            file(None, "war"),
            file(None, "aar"),
            file(None, "zip"),
            file(None, "jar.asc"),
            file(Some("sources"), "jar"),
            file(Some("cyclonedx"), "pom"),
            file(Some("fast"), "module"),
        ];

        assert!(others.iter().all(|file| !file.holds_no_code()));
    }

    #[test]
    fn spells_a_file_s_path_as_a_maven_repository_lays_it_out() {
        assert_eq!(
            [file(None, "jar"), file(Some("sources"), "jar")].map(|file| file.path()),
            [
                "com/acme/app/1.0/app-1.0.jar",
                "com/acme/app/1.0/app-1.0-sources.jar"
            ]
        );
    }

    #[test]
    fn spells_a_snapshot_build_s_path_in_its_snapshot_s_directory() {
        let build = MavenCoordinates {
            version: "1.0-20261223.021500-1".to_owned(),
            ..file(None, "jar")
        };

        assert_eq!(
            build.path(),
            "com/acme/app/1.0-SNAPSHOT/app-1.0-20261223.021500-1.jar"
        );
    }

    #[test]
    fn names_each_checksum_file_by_its_algorithm() {
        assert_eq!(
            [
                MavenChecksum::Sha512,
                MavenChecksum::Sha256,
                MavenChecksum::Sha1,
                MavenChecksum::Md5
            ]
            .map(MavenChecksum::extension),
            ["sha512", "sha256", "sha1", "md5"]
        );
    }
}
