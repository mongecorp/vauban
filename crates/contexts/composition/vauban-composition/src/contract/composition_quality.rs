use std::fmt;

use serde::{Deserialize, Serialize};

/// How much of an artefact its composition accounts for: never an empty list in place of
/// `Unknown`.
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
    UnreadableManifest { detail: String },
}

/// The hard limits on reading an artefact's layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Limit {
    InflatedBytesPerLayer,
    InflatedBytesPerImage,
    Entries,
    PathDepth,
    PackageDatabaseBytes,
    CompositionBytes,
    Duration,
    /// A limit a later release named, read by one that does not know it.
    #[serde(other)]
    Unrecognised,
}

impl fmt::Display for Limit {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::InflatedBytesPerLayer => "inflated bytes per layer",
            Self::InflatedBytesPerImage => "inflated bytes per image",
            Self::Entries => "entry count",
            Self::PathDepth => "path depth",
            Self::PackageDatabaseBytes => "package database size",
            Self::CompositionBytes => "composition size",
            Self::Duration => "duration",
            Self::Unrecognised => "unrecognised",
        };
        formatter.write_str(name)
    }
}
