//! Connections held to making progress: a read or a write left waiting on the client longer than
//! the limit without a byte moving fails, and the connection closes. The client is read only when
//! its bytes are needed.

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::Router;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::server::graceful::GracefulShutdown;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep, sleep};
use tower_service::Service;

/// How long `serve` keeps a connection that makes no progress, unless set otherwise.
pub const DEFAULT_STALL_LIMIT: Duration = Duration::from_secs(120);

/// The most bytes a connection holds of what it reads, and of what it has yet to send.
const CONNECTION_BUFFER: usize = 64 * 1024;

/// Serves `app` on `listener` until `stopping` resolves, then refuses new connections and lets the
/// open ones finish;
/// each connection closes once it stalls past `limit`, or takes longer to send a request's head.
pub async fn serve_until(
    listener: TcpListener,
    app: Router,
    limit: Duration,
    stopping: impl Future<Output = ()>,
) {
    let mut connected = app.into_make_service_with_connect_info::<SocketAddr>();
    let mut connections = http1::Builder::new();
    connections
        .half_close(true)
        .max_buf_size(CONNECTION_BUFFER)
        .timer(TokioTimer::new())
        .header_read_timeout(limit);
    let open = GracefulShutdown::new();
    tokio::pin!(stopping);
    loop {
        let (stream, address) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "a connection could not be accepted");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            },
            () = &mut stopping => break,
        };
        let Ok(service) = connected.call(address).await;
        let connection = connections.serve_connection(
            TokioIo::new(Progressing::new(stream, limit)),
            TowerToHyperService::new(service),
        );
        tokio::spawn(open.watch(connection));
    }
    drop(listener);
    open.shutdown().await;
}

/// A connection whose reads and writes each fail once they have waited on the peer longer than
/// the limit without a byte moving; time spent not waiting on the peer is not counted.
pub struct Progressing<S> {
    inner: S,
    limit: Duration,
    reading: Waiting,
    writing: Waiting,
    has_stopped_sending: bool,
}

/// A stream that can tell whether its peer has made room for more bytes before the runtime is
/// told so, which a socket's send buffer only does once much of it has drained.
pub trait SendsAtOnce {
    /// Sends what fits now without waiting, `WouldBlock` when nothing does.
    fn send_at_once(&self, bytes: &[u8]) -> io::Result<usize>;
}

impl SendsAtOnce for TcpStream {
    fn send_at_once(&self, bytes: &[u8]) -> io::Result<usize> {
        socket2::SockRef::from(self).send(bytes)
    }
}

/// How long one direction has waited on the peer, if it is waiting.
struct Waiting {
    deadline: Pin<Box<Sleep>>,
    is_waiting: bool,
}

impl Waiting {
    fn new() -> Self {
        Self {
            deadline: Box::pin(sleep(Duration::ZERO)),
            is_waiting: false,
        }
    }

    fn end(&mut self) {
        self.is_waiting = false;
    }

    /// Starts a wait unless one is under way, and says whether it has lasted past the limit.
    fn has_run_out(&mut self, limit: Duration, context: &mut Context<'_>) -> bool {
        if !self.is_waiting {
            self.is_waiting = true;
            self.deadline.as_mut().reset(Instant::now() + limit);
        }
        self.deadline.as_mut().poll(context).is_ready()
    }

    /// Notes how a poll in this direction ended: ready ends the wait, pending starts one or fails
    /// it once the limit has passed.
    fn after<T>(
        &mut self,
        polled: Poll<io::Result<T>>,
        limit: Duration,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.end();
            return polled;
        }
        if self.has_run_out(limit, context) {
            return Poll::Ready(Err(stalled()));
        }
        Poll::Pending
    }
}

fn stalled() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the connection made no progress")
}

impl<S> Progressing<S> {
    pub fn new(inner: S, limit: Duration) -> Self {
        Self {
            inner,
            limit,
            reading: Waiting::new(),
            writing: Waiting::new(),
            has_stopped_sending: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Progressing<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_read(context, buffer);
        this.reading.after(polled, this.limit, context)
    }
}

impl<S: AsyncRead + AsyncWrite + SendsAtOnce + Unpin> AsyncWrite for Progressing<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_write(context, buffer);
        this.after_writing(polled, buffer, context)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_write_vectored(context, buffers);
        let first = buffers.iter().find(|buffer| !buffer.is_empty());
        this.after_writing(polled, first.map_or(&[], |buffer| &**buffer), context)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let polled = Pin::new(&mut this.inner).poll_flush(context);
        this.writing.after(polled, this.limit, context)
    }

    /// Stops sending, then waits one deadline for the peer to close, as it does once it has read all.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.has_stopped_sending {
            ready!(Pin::new(&mut this.inner).poll_shutdown(context))?;
            this.has_stopped_sending = true;
            this.reading.end();
        }
        this.poll_peer_closed(context)
    }
}

impl<S: SendsAtOnce> Progressing<S> {
    /// Notes how sending ended: once it has waited past the limit, `next` is tried at once before
    /// the connection is called stalled.
    fn after_writing(
        &mut self,
        polled: Poll<io::Result<usize>>,
        next: &[u8],
        context: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        if polled.is_ready() {
            self.writing.end();
            return polled;
        }
        if !self.writing.has_run_out(self.limit, context) {
            return Poll::Pending;
        }
        match self.inner.send_at_once(next) {
            Ok(sent) if sent > 0 => {
                self.writing.end();
                Poll::Ready(Ok(sent))
            }
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => Poll::Ready(Err(error)),
            _ => Poll::Ready(Err(stalled())),
        }
    }
}

impl<S: AsyncRead + Unpin> Progressing<S> {
    fn poll_peer_closed(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut discarded = [0; 512];
        loop {
            let mut buffer = ReadBuf::new(&mut discarded);
            if self.reading.has_run_out(self.limit, context) {
                return Poll::Ready(Err(stalled()));
            }
            ready!(Pin::new(&mut self.inner).poll_read(context, &mut buffer))?;
            if buffer.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;

    use super::*;

    const LIMIT: Duration = Duration::from_millis(200);

    /// A connection held to the limit, and its client, which reads nothing.
    async fn connected() -> (Progressing<TcpStream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await;
        let listener = listener.expect("a local port is free");
        let address = listener.local_addr().expect("the port is bound");
        let client = TcpStream::connect(address).await;
        let (connection, _) = listener.accept().await.expect("the client connects");
        let connection = Progressing::new(connection, LIMIT);
        (connection, client.expect("the port listens"))
    }

    #[tokio::test]
    async fn sends_the_pieces_of_an_answer_together_without_copying_them_first() {
        let (mut connection, _client) = connected().await;

        let sent = connection
            .write_vectored(&[IoSlice::new(b"head"), IoSlice::new(b"body")])
            .await;

        assert_eq!((connection.is_write_vectored(), sent.ok()), (true, Some(8)));
    }

    #[tokio::test]
    async fn fails_an_answer_in_pieces_the_client_stops_reading() {
        let (mut connection, _client) = connected().await;
        let pieces = [IoSlice::new(&[7; 64 * 1024]), IoSlice::new(b"end")];

        let failed = loop {
            if let Err(failed) = connection.write_vectored(&pieces).await {
                break failed;
            }
        };

        assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
    }
}
