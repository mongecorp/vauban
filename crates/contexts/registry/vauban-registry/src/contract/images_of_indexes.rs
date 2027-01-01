use std::fmt;
use std::future::Future;

use vauban_identity_contract::Caller;
use vauban_storage::contract::Digest;

use super::PlacementsError;

/// The images an index lists, as far as a caller may read.
pub trait ImagesOfIndexes: Send + Sync {
    /// The images `digest` lists, its attestations left out, in the order it lists them; none when
    /// it is no index, or none the caller may read.
    fn images_of(
        &self,
        caller: &Caller,
        digest: &Digest,
    ) -> impl Future<Output = Result<Option<Vec<ListedImage>>, PlacementsError>> + Send;
}

/// An image an index lists, and the platform it lists it for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedImage {
    pub digest: Digest,
    pub platform: Option<ListedPlatform>,
    /// Whether a repository the caller may read holds it.
    pub is_held: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedPlatform {
    pub os: String,
    pub architecture: String,
    pub variant: Option<String>,
}

/// As clients write it: `linux/arm64/v8`.
impl fmt::Display for ListedPlatform {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.os, self.architecture)?;
        match &self.variant {
            Some(variant) => write!(formatter, "/{variant}"),
            None => Ok(()),
        }
    }
}
