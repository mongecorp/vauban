//! The outbox handlers that check signatures made with a key against the keys in force: from the
//! first page once a repository declared anew whom it trusts, then each page asked for.

use serde::Deserialize;
use serde_json::Value;
use vauban_outbox::{Failure, Handler, Handling};

use crate::application::check_with_keys;
use crate::application::port::{KeptDocuments, KeyCheckPages, KeySignatures, SignatureChecks};
use crate::contract::{KeyCheckedUpTo, KeyChecksPage, RepositoryTrustChanged};

/// How many signatures made with a key one page checks.
pub const KEY_CHECKS_PER_PAGE: usize = 100;

pub struct KeyChecks<R, D, S> {
    records: R,
    documents: D,
    signatures: S,
}

impl<R, D, S> KeyChecks<R, D, S> {
    pub fn new(records: R, documents: D, signatures: S) -> Self {
        Self {
            records,
            documents,
            signatures,
        }
    }
}

impl<R, D, S> KeyChecks<R, D, S>
where
    R: KeySignatures + KeyCheckPages,
    D: KeptDocuments,
    S: SignatureChecks,
{
    async fn check_after(&self, after: Option<&KeyCheckedUpTo>) -> Result<(), Failure> {
        check_with_keys(
            &self.records,
            &self.documents,
            &self.signatures,
            &self.records,
            after,
            KEY_CHECKS_PER_PAGE,
        )
        .await
        .map_err(|error| Failure::new(error.to_string()))
    }
}

/// Starts the key checks on `repository_trust.changed`.
pub struct TrustChangedKeyChecksHandler<R, D, S>(pub KeyChecks<R, D, S>);

impl<R, D, S> Handler for TrustChangedKeyChecksHandler<R, D, S>
where
    R: KeySignatures + KeyCheckPages,
    D: KeptDocuments,
    S: SignatureChecks,
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            RepositoryTrustChanged::deserialize(payload).map_err(|error| {
                Failure::permanent(format!("not a repository_trust.changed event: {error}"))
            })?;
            self.0.check_after(None).await
        })
    }
}

/// Goes on with the key checks on `key_checks.page`.
pub struct KeyChecksPageHandler<R, D, S>(pub KeyChecks<R, D, S>);

impl<R, D, S> Handler for KeyChecksPageHandler<R, D, S>
where
    R: KeySignatures + KeyCheckPages,
    D: KeptDocuments,
    S: SignatureChecks,
{
    fn handle<'a>(&'a self, payload: &'a Value) -> Handling<'a> {
        Box::pin(async move {
            let page = KeyChecksPage::deserialize(payload).map_err(|error| {
                Failure::permanent(format!("not a key_checks.page event: {error}"))
            })?;
            self.0.check_after(page.after.as_ref()).await
        })
    }
}
