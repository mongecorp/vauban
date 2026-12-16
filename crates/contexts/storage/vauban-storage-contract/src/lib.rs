//! What other contexts take from storage: the content identifier of a blob.

mod digest;

pub use digest::{Digest, DigestError, DigestMismatch};
