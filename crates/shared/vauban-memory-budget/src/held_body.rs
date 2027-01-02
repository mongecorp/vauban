use std::ops::Deref;

use axum::body::{Body, HttpBody};
use futures_util::StreamExt;

use crate::{MemoryBudget, Share, ShareRefused};

/// A request's body held whole, and its share of the memory budget.
#[derive(Debug)]
pub struct HeldBody {
    bytes: Vec<u8>,
    _share: Share,
}

#[derive(Debug, thiserror::Error)]
pub enum BodyRefused {
    #[error("the body is larger than {0} bytes, or cut short")]
    Unreadable(usize),
    #[error(transparent)]
    OverBudget(#[from] ShareRefused),
}

impl Deref for HeldBody {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

impl MemoryBudget {
    /// Reads `body`, of at most `limit` bytes, once it has a share for what `handling` says one of
    /// its size takes.
    pub async fn hold(
        &self,
        body: Body,
        limit: usize,
        handling: impl FnOnce(usize) -> usize,
    ) -> Result<HeldBody, BodyRefused> {
        let size = match body.size_hint().exact() {
            Some(size) => usize::try_from(size).unwrap_or(usize::MAX),
            None => limit,
        };
        if size > limit {
            return Err(BodyRefused::Unreadable(limit));
        }
        let taken = handling(size).min(self.largest_to_store());
        let share = self.share_to_store(taken).await?;
        let mut bytes = Vec::with_capacity(body.size_hint().lower() as usize);
        let mut chunks = body.into_data_stream();
        while let Some(chunk) = chunks.next().await {
            let chunk = chunk.map_err(|_| BodyRefused::Unreadable(limit))?;
            if bytes.len() + chunk.len() > limit {
                return Err(BodyRefused::Unreadable(limit));
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(HeldBody {
            bytes,
            _share: share,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn in_chunks(content: &'static str) -> Body {
        Body::from_stream(futures_util::stream::iter([Ok::<_, std::io::Error>(
            content,
        )]))
    }

    #[tokio::test]
    async fn a_body_holds_a_share_of_what_handling_it_takes_until_it_is_dropped() {
        let budget = MemoryBudget::of(20);
        let held = budget.hold(Body::from("body"), 8, |size| size * 2).await;

        let held = held.expect("the budget is free");
        assert_eq!(&*held, b"body");
        assert_eq!(budget.left.available_permits(), 12);

        drop(held);
        assert_eq!(budget.left.available_permits(), 20);
    }

    #[tokio::test]
    async fn a_body_of_unknown_size_takes_the_share_of_the_largest() {
        let budget = MemoryBudget::of(20);

        let held = budget.hold(in_chunks("body"), 8, |size| size).await;

        assert_eq!(held.as_deref().expect("the budget is free"), b"body");
        assert_eq!(budget.left.available_permits(), 12);
    }

    #[tokio::test]
    async fn a_body_larger_than_the_limit_is_refused_whether_or_not_it_says_its_size() {
        let budget = MemoryBudget::of(20);

        for body in [Body::from("a body"), in_chunks("a body")] {
            let refused = budget.hold(body, 5, |size| size).await;
            assert!(matches!(refused, Err(BodyRefused::Unreadable(5))));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_is_refused_while_others_keep_the_budget() {
        let budget = MemoryBudget::of(20);
        let _held = budget.share(20).await.expect("the budget is free");

        let refused = budget.hold(Body::from("body"), 8, |size| size).await;

        assert!(matches!(
            refused,
            Err(BodyRefused::OverBudget(ShareRefused::StillTaken))
        ));
    }
}
