use std::collections::BTreeMap;

use vauban_storage::contract::Digest;

/// A manifest attached to a subject digest — a signature, an SBOM, an attestation (VFR-1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referrer {
    pub digest: Digest,
    pub media_type: String,
    pub size: u64,
    pub artifact_type: Option<String>,
    pub annotations: BTreeMap<String, String>,
}
