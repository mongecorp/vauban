use std::future::Future;
use std::time::SystemTime;

use time::OffsetDateTime;
use uuid::Uuid;

use super::CacheSignals;
use crate::contract::Digest;

/// The record of durable blobs and their reference counts.
pub trait BlobLedger: Send + Sync {
    /// Unreferenced since before `cutoff`, or claimed by a collection that did not finish.
    fn collectable(
        &self,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<Vec<Digest>, BlobLedgerError>> + Send;

    /// Re-checks under lock that the blob is still collectable, and marks it as being collected.
    fn claim(
        &self,
        digest: &Digest,
        cutoff: SystemTime,
    ) -> impl Future<Output = Result<bool, BlobLedgerError>> + Send;

    /// Drops the record of a claimed blob once its bytes are gone.
    fn forget(&self, digest: &Digest) -> impl Future<Output = Result<(), BlobLedgerError>> + Send;
}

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
