use serde::{Deserialize, Deserializer};
use vauban_storage::contract::Digest;

/// An image's manifest as both specifications require it, read alike where it is pushed and
/// where it is composed.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ImageManifest {
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Descriptor {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(deserialize_with = "digest")]
    pub digest: Digest,
    pub size: u64,
}

/// What an image manifest leaves out of what it must name, or names wrongly.
#[derive(Debug, thiserror::Error)]
#[error("the image manifest cannot be read: {0}")]
pub struct UnreadableManifest(#[source] serde_json::Error);

impl ImageManifest {
    pub fn read(bytes: &[u8]) -> Result<Self, UnreadableManifest> {
        serde_json::from_slice(bytes).map_err(UnreadableManifest)
    }
}

fn digest<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Digest, D::Error> {
    String::deserialize(deserializer)?
        .parse()
        .map_err(serde::de::Error::custom)
}
