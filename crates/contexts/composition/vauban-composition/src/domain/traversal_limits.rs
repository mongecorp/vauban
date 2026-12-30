use std::time::Duration;

use super::LanguageManifest;

/// The hard limits on one image's traversal; crossing any of them ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalLimits {
    pub inflated_bytes_per_layer: u64,
    pub inflated_bytes_per_image: u64,
    pub entries: usize,
    pub path_depth: usize,
    /// The most bytes of package databases an image's reading holds.
    pub package_database_bytes: u64,
    /// The largest executable read whole, for the list it embeds.
    pub executable_bytes: u64,
    pub duration: Duration,
}

/// The largest Java archive read whole, deployed or found in a layer, so a reading stays within
/// `work`'s memory.
const LARGEST_JAVA_ARCHIVE: u64 = 128 << 20;

const LARGEST_PACKAGE_MANIFEST: u64 = 4 << 20;

impl TraversalLimits {
    /// The largest Java archive read whole, and the largest jar inside it.
    pub fn java_archive_bytes(&self) -> u64 {
        self.package_database_bytes.min(LARGEST_JAVA_ARCHIVE)
    }

    /// The largest `manifest` found in a layer that is read whole.
    pub fn language_manifest_bytes(&self, manifest: LanguageManifest) -> u64 {
        match manifest {
            LanguageManifest::JavaArchive => self.java_archive_bytes(),
            LanguageManifest::NpmPackage | LanguageManifest::Crate => LARGEST_PACKAGE_MANIFEST,
        }
    }
}

impl Default for TraversalLimits {
    fn default() -> Self {
        Self {
            inflated_bytes_per_layer: 8 << 30,
            inflated_bytes_per_image: 16 << 30,
            entries: 1_000_000,
            path_depth: 64,
            package_database_bytes: 128 << 20,
            executable_bytes: 512 << 20,
            duration: Duration::from_secs(120),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_deployed_jar_whole_up_to_128_mib() {
        assert_eq!(TraversalLimits::default().java_archive_bytes(), 128 << 20);
    }

    #[test]
    fn reads_a_jar_in_a_layer_under_the_same_limit_as_a_deployed_one() {
        let limits = TraversalLimits::default();

        assert_eq!(
            limits.language_manifest_bytes(LanguageManifest::JavaArchive),
            limits.java_archive_bytes()
        );
    }

    #[test]
    fn reads_an_npm_manifest_in_a_layer_up_to_4_mib() {
        assert_eq!(
            TraversalLimits::default().language_manifest_bytes(LanguageManifest::NpmPackage),
            4 << 20
        );
    }

    #[test]
    fn reads_a_deployed_jar_no_larger_than_any_file_read_whole() {
        let limits = TraversalLimits {
            package_database_bytes: 1 << 20,
            ..TraversalLimits::default()
        };

        assert_eq!(limits.java_archive_bytes(), 1 << 20);
    }
}
