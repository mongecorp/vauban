//! A body held to the room its repository's quota leaves.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, ReadBuf};

/// Reads `body` until more than `room` bytes have come, then fails and marks the quota crossed;
/// what came before stays read.
pub(super) fn within(
    body: impl AsyncRead + Unpin + Send,
    room: u64,
) -> (impl AsyncRead + Unpin + Send, Crossing) {
    let crossing = Crossing(Arc::new(AtomicBool::new(false)));
    let within = WithinRoom {
        body,
        room,
        crossing: crossing.clone(),
    };
    (within, crossing)
}

/// Whether a body held [`within`] its room tried to pass it.
#[derive(Clone)]
pub(super) struct Crossing(Arc<AtomicBool>);

impl Crossing {
    pub(super) fn is_crossed(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

struct WithinRoom<R> {
    body: R,
    room: u64,
    crossing: Crossing,
}

impl<R: AsyncRead + Unpin> AsyncRead for WithinRoom<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        ready!(Pin::new(&mut self.body).poll_read(context, buffer))?;
        let read = (buffer.filled().len() - before) as u64;
        if read > self.room {
            buffer.set_filled(before);
            self.crossing.0.store(true, Ordering::Relaxed);
            return Poll::Ready(Err(io::Error::other(
                "the upload would pass its repository's quota",
            )));
        }
        self.room -= read;
        Poll::Ready(Ok(()))
    }
}
