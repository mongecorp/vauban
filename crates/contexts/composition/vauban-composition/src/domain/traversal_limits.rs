use std::fmt;
use std::time::Duration;

/// The hard limits of SAD §8.3 T1 on one image's traversal; crossing any of them ends it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalLimits {
    pub inflated_bytes_per_layer: u64,
    pub entries: usize,
    pub path_depth: usize,
    pub package_database_bytes: u64,
    pub duration: Duration,
}

impl Default for TraversalLimits {
    fn default() -> Self {
        Self {
            inflated_bytes_per_layer: 8 << 30,
            entries: 1_000_000,
            path_depth: 64,
            package_database_bytes: 512 << 20,
            duration: Duration::from_secs(120),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    InflatedBytesPerLayer,
    Entries,
    PathDepth,
    PackageDatabaseBytes,
    Duration,
}

impl fmt::Display for Limit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InflatedBytesPerLayer => "inflated bytes per layer",
            Self::Entries => "entry count",
            Self::PathDepth => "path depth",
            Self::PackageDatabaseBytes => "package database size",
            Self::Duration => "duration",
        };
        formatter.write_str(name)
    }
}
