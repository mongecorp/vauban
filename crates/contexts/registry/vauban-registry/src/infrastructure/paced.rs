use std::io;
use std::time::Duration;

use futures_util::{Stream, StreamExt, stream};
use tokio::time::Instant;

/// The least an upstream sends over each stretch of time spent waiting for it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pace {
    pub least: usize,
    pub every: Duration,
}

/// `chunks`, ending in an error once they come slower than `pace`. Time their reader takes between
/// two of them is not held against the upstream.
pub(super) fn paced<C: AsRef<[u8]>>(
    chunks: impl Stream<Item = io::Result<C>> + Unpin,
    pace: Pace,
) -> impl Stream<Item = io::Result<C>> {
    let start = (chunks, Stretch::default());
    stream::try_unfold(start, move |(mut chunks, mut stretch)| async move {
        let asked = Instant::now();
        let Some(chunk) = chunks.next().await.transpose()? else {
            return Ok(None);
        };
        stretch.waited += asked.elapsed();
        stretch.received += chunk.as_ref().len();
        if stretch.waited >= pace.every {
            if stretch.received < pace.least {
                return Err(io::ErrorKind::TimedOut.into());
            }
            stretch = Stretch::default();
        }
        Ok(Some((chunk, (chunks, stretch))))
    })
}

/// What came since the pace was last checked, and how long it was waited for.
#[derive(Default)]
struct Stretch {
    waited: Duration,
    received: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACE: Pace = Pace {
        least: 10,
        every: Duration::from_millis(100),
    };

    /// `count` chunks of `size` bytes, each sent `apart` after the last is taken.
    fn sent(
        count: usize,
        size: usize,
        apart: Duration,
    ) -> impl Stream<Item = io::Result<Vec<u8>>> + Unpin {
        Box::pin(stream::iter(0..count).then(move |_| async move {
            tokio::time::sleep(apart).await;
            Ok(vec![0; size])
        }))
    }

    /// How many bytes were read of it, and whether to its end.
    async fn read(
        chunks: impl Stream<Item = io::Result<Vec<u8>>>,
        reader_takes: Duration,
    ) -> (usize, bool) {
        let mut chunks = Box::pin(chunks);
        let mut length = 0;
        while let Some(chunk) = chunks.next().await {
            match chunk {
                Ok(chunk) => length += chunk.len(),
                Err(_) => return (length, false),
            }
            tokio::time::sleep(reader_takes).await;
        }
        (length, true)
    }

    #[tokio::test]
    async fn gives_up_on_what_comes_byte_by_byte() {
        let trickle = sent(100, 1, Duration::from_millis(20));

        let (length, is_whole) = read(paced(trickle, PACE), Duration::ZERO).await;

        assert!(!is_whole);
        assert!(length < 10, "{length}");
    }

    #[tokio::test]
    async fn lets_a_slow_download_above_the_pace_finish() {
        let slow = sent(20, 10, Duration::from_millis(20));

        assert_eq!(read(paced(slow, PACE), Duration::ZERO).await, (200, true));
    }

    #[tokio::test]
    async fn blames_no_slow_reader_on_the_upstream() {
        let quick = sent(8, 1, Duration::ZERO);

        let read = read(paced(quick, PACE), Duration::from_millis(40)).await;

        assert_eq!(read, (8, true));
    }
}
