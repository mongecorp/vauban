use std::future::Future;
use std::time::SystemTime;

use time::OffsetDateTime;
use uuid::Uuid;
use vauban_identity_contract::Caller;

use super::CacheSignals;
use crate::contract::Digest;

/// The record of durable blobs and their reference counts.
pub trait BlobLedger: Send + Sync {
    /// Unreferenced since before `cutoff`, or claimed by a collection that did not finish.
    fn collectable(
        &self,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<Vec<Digest>, BlobLedgerError>> + Send;

    /// Re-checks under lock that the blob is still collectable, and marks it as being collected: from
    /// then on nothing can come to reference it.
    fn claim(
        &self,
        digest: &Digest,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<bool, BlobLedgerError>> + Send;

    /// Drops the record of a claimed blob once its bytes are gone.
    fn forget(&self, digest: &Digest) -> impl Future<Output = Result<(), BlobLedgerError>> + Send;

    /// Marked as being collected although something is counted to reference them.
    fn claimed_yet_counted(
        &self,
    ) -> impl Future<Output = Result<Vec<Digest>, BlobLedgerError>> + Send;

    /// Takes back the claim on a blob whose bytes are still there.
    fn release(&self, digest: &Digest) -> impl Future<Output = Result<(), BlobLedgerError>> + Send;
}

/// What references blobs, as whoever writes the references tells it.
pub trait BlobReferences: Send + Sync {
    /// The repositories something of which references the blob, none if nothing does.
    fn holders(
        &self,
        digest: &Digest,
    ) -> impl Future<Output = Result<Vec<String>, BlobReferencesError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("what references blobs cannot be told: {0}")]
pub struct BlobReferencesError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

#[derive(Debug, thiserror::Error)]
#[error("the blob ledger is unavailable: {0}")]
pub struct BlobLedgerError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Where each replica writes what its read cache did, by the hour.
pub trait CacheSignalLog: Send + Sync {
    /// Each hour's signals as this replica holds them now: writing an hour again replaces them.
    fn keep(
        &self,
        replica: Uuid,
        hours: &[(OffsetDateTime, CacheSignals)],
    ) -> impl Future<Output = Result<(), CacheSignalLogError>> + Send;

    /// Drops every hour that began before `moment`, whichever replica wrote it.
    fn forget_before(
        &self,
        moment: OffsetDateTime,
    ) -> impl Future<Output = Result<(), CacheSignalLogError>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the read cache's signals cannot be written: {0}")]
pub struct CacheSignalLogError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// What every replica's read cache did since a moment.
pub trait CacheSignalActivity: Send + Sync {
    fn signals_since(
        &self,
        since: OffsetDateTime,
    ) -> impl Future<Output = Result<CacheSignals, CacheSignalsUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("the read cache's signals cannot be read: {0}")]
pub struct CacheSignalsUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// Who may read how the install is operated: whoever administers it.
pub trait InstallAdministration: Send + Sync {
    fn is_administering(
        &self,
        caller: &Caller,
    ) -> impl Future<Output = Result<bool, AdministrationUndecidable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("whether the caller administers the install cannot be decided: {0}")]
pub struct AdministrationUndecidable(#[source] pub Box<dyn std::error::Error + Send + Sync>);

/// A setting naming a destination, and where it leads as `host:port`: never credentials, a
/// path or a query; empty where it is not set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundSetting {
    pub setting: &'static str,
    pub destinations: Vec<String>,
}

/// Every setting naming a destination Vauban connects to, and where each leads now.
pub trait OutboundSettings: Send + Sync {
    fn settings(
        &self,
    ) -> impl Future<Output = Result<Vec<OutboundSetting>, OutboundUnavailable>> + Send;
}

#[derive(Debug, thiserror::Error)]
#[error("where Vauban connects cannot be read: {0}")]
pub struct OutboundUnavailable(#[source] pub Box<dyn std::error::Error + Send + Sync>);
