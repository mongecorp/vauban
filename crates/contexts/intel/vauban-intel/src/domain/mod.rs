mod advisory;
mod advisory_id;
mod finding;
mod matching;
mod version;

pub use advisory::{Advisory, AdvisoryRange, InvalidAdvisory, UpperBound};
pub use advisory_id::spelled_as_feeds_do;
pub use finding::Finding;
pub use matching::{Candidate, package_named};
pub use version::{PackageEcosystem, VersionOrdering};
