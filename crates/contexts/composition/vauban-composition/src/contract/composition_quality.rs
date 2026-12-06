use std::fmt;

use serde::{Deserialize, Serialize};

/// How much of an artefact its composition accounts for: never an empty list in place of
/// `Unknown` (VADR-014).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "quality", rename_all = "snake_case")]
pub enum CompositionQuality {
    Complete,
    Partial { reasons: Vec<PartialReason> },
    Unknown { reason: UnknownReason },
}

/// A record a package database holds but that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartialReason {
    pub path: String,
    pub detail: String,
}

/// Why nothing can be claimed about an artefact's composition; layers are named by digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnknownReason {
    NoPackageDatabase,
    UnreadableDatabase { path: String, detail: String },
    UnsupportedDatabase { path: String },
    LimitCrossed { layer: String, limit: Limit },
    EscapesRoot { layer: String, path: String },
    UnreadableLayer { layer: String, detail: String },
}

/// The hard limits of SAD §8.3 T1 on reading an artefact's layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
