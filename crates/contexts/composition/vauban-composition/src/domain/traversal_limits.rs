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
