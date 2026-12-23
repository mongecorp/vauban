//! `vauban maintain` rewrites the keys each trust kept before a declaration kept the public key
//! alone, into that form.

use super::port::{KeptKeys, KeptTrustKeys, TrustPoliciesError};
use crate::domain::described;

/// Rewrites, `batch` versions at a time, each version's keys as a declaration keeps them today:
/// the public key alone, and only the place of a key no signature can be verified with, so it is
/// still listed as unreadable. Answers how many versions it rewrote.
pub async fn rewrite_kept_keys(
    kept: &impl KeptTrustKeys,
    batch: usize,
) -> Result<u64, TrustPoliciesError> {
    let mut rewritten = 0;
    let mut after = None;
    loop {
        let page = kept.kept_keys(after.as_ref(), batch).await?;
        for version in &page {
            let keys: Vec<String> = version
                .keys
                .iter()
                .map(|key| described(key).map_or_else(String::new, |description| description.key))
                .collect();
            if keys != version.keys {
                kept.rewrite_keys(&KeptKeys {
                    keys,
                    ..version.clone()
                })
                .await?;
                rewritten += 1;
            }
        }
        if page.len() < batch {
            return Ok(rewritten);
        }
        after = page.into_iter().next_back();
    }
}
