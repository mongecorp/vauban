use std::time::Duration;

/// The hard limits on one image's traversal; crossing any of them ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalLimits {
    pub inflated_bytes_per_layer: u64,
    pub inflated_bytes_per_image: u64,
    pub entries: usize,
    pub path_depth: usize,
    /// The largest file read whole: a package database, or an executable read for its list.
    pub package_database_bytes: u64,
    pub duration: Duration,
}

/// The largest jar deployed to a Maven repository that is read whole: with a nested jar and one of
/// its entries inflated beside it, a reading stays within `work`'s memory.
const LARGEST_DEPLOYED_JAR: u64 = 128 << 20;

impl TraversalLimits {
    /// The largest deployed jar read whole.
    pub fn deployed_jar_bytes(&self) -> u64 {
        self.package_database_bytes.min(LARGEST_DEPLOYED_JAR)
    }
}

impl Default for TraversalLimits {
    fn default() -> Self {
        Self {
            inflated_bytes_per_layer: 8 << 30,
            inflated_bytes_per_image: 16 << 30,
            entries: 1_000_000,
            path_depth: 64,
            package_database_bytes: 512 << 20,
            duration: Duration::from_secs(120),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_deployed_jar_up_to_128_mib_whatever_larger_file_a_layer_may_hold() {
        assert_eq!(TraversalLimits::default().deployed_jar_bytes(), 128 << 20);
    }

    #[test]
    fn reads_a_deployed_jar_no_larger_than_any_file_read_whole() {
        let limits = TraversalLimits {
            package_database_bytes: 1 << 20,
            ..TraversalLimits::default()
        };

        assert_eq!(limits.deployed_jar_bytes(), 1 << 20);
    }
}
