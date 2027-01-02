//! A connection fails a read or a write that waits on the client past the limit without a byte
//! moving, and never one that keeps moving, however long it takes.

#[allow(dead_code, reason = "each test binary uses part of the module")]
#[path = "../../src/stalled_connections.rs"]
mod stalled_connections;

use std::io::{ErrorKind, IoSlice};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use stalled_connections::{Progressing, SendsAtOnce};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};

const LIMIT: Duration = Duration::from_millis(200);
const WELL_UNDER_THE_LIMIT: Duration = Duration::from_millis(50);

/// An in-memory pipe moves only as the runtime is told, so nothing is sent past it.
impl SendsAtOnce for DuplexStream {
    fn send_at_once(&self, _: &[u8]) -> std::io::Result<usize> {
        Err(ErrorKind::WouldBlock.into())
    }
}

#[tokio::test]
async fn fails_an_upload_the_client_stops_sending() {
    let (connection, _client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);

    let read = connection.read(&mut [0; 16]).await;

    assert_eq!(read.map_err(|error| error.kind()), Err(ErrorKind::TimedOut));
}

#[tokio::test]
async fn fails_a_download_the_client_stops_reading() {
    let (connection, _client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);

    let written = connection.write_all(&[7; 1024]).await;

    assert_eq!(
        written.map_err(|error| error.kind()),
        Err(ErrorKind::TimedOut)
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sends_on_a_connection_the_system_sets_no_bound_on() {
    let (mut connection, mut client) = tokio::net::UnixStream::pair().expect("a local connection");

    stalled_connections::bound_what_is_unsent(socket2::SockRef::from(&connection));

    let sent = connection.write_all(b"ok").await;
    let mut received = [0; 2];
    let read = client.read_exact(&mut received).await;
    assert!(sent.is_ok() && read.is_ok());
    assert_eq!(&received, b"ok");
}

#[tokio::test]
async fn sends_the_pieces_of_an_answer_together_without_copying_them_first() {
    let (connection, _client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);

    let sent = connection
        .write_vectored(&[IoSlice::new(b"head"), IoSlice::new(b"body")])
        .await;

    assert_eq!((connection.is_write_vectored(), sent.ok()), (true, Some(8)));
}

#[tokio::test]
async fn fails_an_answer_in_pieces_the_client_stops_reading() {
    let (connection, _client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);
    connection
        .write_all(&[7; 64])
        .await
        .expect("what fits is sent");

    let written = connection
        .write_vectored(&[IoSlice::new(b"head"), IoSlice::new(b"body")])
        .await;

    assert_eq!(
        written.map_err(|error| error.kind()),
        Err(ErrorKind::TimedOut)
    );
}

#[tokio::test]
async fn completes_a_slow_download_that_keeps_moving() {
    let (connection, mut client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);
    let reading = tokio::spawn(async move {
        let mut received = Vec::new();
        let mut piece = [0; 64];
        while received.len() < 1024 {
            tokio::time::sleep(WELL_UNDER_THE_LIMIT).await;
            let read = client.read(&mut piece).await.expect("the download arrives");
            received.extend_from_slice(&piece[..read]);
        }
        received.len()
    });

    let written = connection.write_all(&[7; 1024]).await;

    assert_eq!(
        (written.is_ok(), reading.await.expect("the client reads")),
        (true, 1024)
    );
}

#[tokio::test]
async fn counts_no_time_the_connection_spends_not_waiting_on_the_client() {
    let (connection, mut client) = duplex(64);
    let mut connection = Progressing::new(connection, LIMIT);
    client.write_all(b"first").await.expect("the client sends");
    connection
        .read_exact(&mut [0; 5])
        .await
        .expect("the first piece arrives");
    tokio::time::sleep(LIMIT * 3).await;
    client.write_all(b"second").await.expect("the client sends");

    let read = connection.read(&mut [0; 16]).await;

    assert!(read.is_ok(), "{read:?}");
}

/// A local server holding its connections to the limit, as `serve` does; and where it listens.
async fn served(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port is free");
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    tokio::spawn(stalled_connections::serve_until(
        listener,
        app,
        LIMIT,
        std::future::pending(),
    ));
    address
}

/// The whole answer to `GET path`, read as it comes.
async fn fetched(address: &str, path: &str) -> std::io::Result<String> {
    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await?;
    Ok(answer)
}

#[tokio::test]
async fn keeps_a_download_longer_than_the_limit_the_client_reads_steadily() {
    let app = axum::Router::new().route(
        "/download",
        axum::routing::get(|| async {
            axum::body::Body::from_stream(futures_util::stream::unfold(0, |sent| async move {
                if sent == 6 {
                    return None;
                }
                tokio::time::sleep(LIMIT / 2).await;
                Some((Ok::<_, std::io::Error>(format!("piece-{sent};")), sent + 1))
            }))
        }),
    );
    let address = served(app).await;

    let answer = fetched(&address, "/download")
        .await
        .expect("the download completes");

    assert!(answer.contains("piece-5;"), "{answer}");
}

#[tokio::test]
async fn keeps_a_request_whose_answer_takes_longer_than_the_limit() {
    let app = axum::Router::new().route(
        "/slow",
        axum::routing::get(|| async {
            tokio::time::sleep(LIMIT * 3).await;
            "worked out"
        }),
    );
    let address = served(app).await;

    let answer = fetched(&address, "/slow")
        .await
        .expect("the answer arrives");

    assert!(answer.ends_with("worked out"), "{answer}");
}

#[tokio::test]
async fn keeps_an_idle_connection_for_a_next_request_within_the_limit() {
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let address = served(app).await;
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    let request = b"GET /ping HTTP/1.1\r\nHost: test\r\n\r\n";
    stream
        .write_all(request)
        .await
        .expect("the first request goes");
    let mut first = [0; 128];
    let read = stream
        .read(&mut first)
        .await
        .expect("the first answer arrives");
    assert!(read > 0);
    tokio::time::sleep(LIMIT / 2).await;

    stream
        .write_all(request)
        .await
        .expect("the next request goes");
    let mut next = [0; 128];
    let read = stream.read(&mut next).await;

    assert!(read.is_ok_and(|read| read > 0));
}

#[tokio::test]
async fn completes_a_slow_upload_that_keeps_moving() {
    let app = axum::Router::new().route(
        "/upload",
        axum::routing::post(|body: String| async move { format!("received {}", body.len()) }),
    );
    let address = served(app).await;
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: test\r\nConnection: close\r\nContent-Length: 60\r\n\r\n")
        .await
        .expect("the request head goes");
    for _ in 0..6 {
        tokio::time::sleep(LIMIT / 2).await;
        stream
            .write_all(&[b'u'; 10])
            .await
            .expect("the upload goes");
    }

    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .await
        .expect("the answer arrives");

    assert!(answer.ends_with("received 60"), "{answer}");
}

#[tokio::test]
async fn serves_no_http2_without_tls() {
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let address = served(app).await;
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .expect("the preface goes");

    let mut answer = Vec::new();
    let read = tokio::time::timeout(LIMIT * 5, stream.read_to_end(&mut answer)).await;

    assert!(
        matches!(read, Ok(Ok(_))) && !answer.starts_with(&[0, 0]),
        "{:?}",
        String::from_utf8_lossy(&answer)
    );
}

const A_DOWNLOAD: usize = 1024 * 1024;

/// A local server whose connections hold far more in flight than a slow client reads per limit.
async fn served_with_large_send_buffers(app: axum::Router) -> String {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    tokio::spawn(stalled_connections::serve_until(
        listener,
        app,
        LIMIT,
        std::future::pending(),
    ));
    address
}

fn listening_with_large_send_buffers() -> tokio::net::TcpListener {
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("a socket");
    socket
        .set_send_buffer_size(256 * 1024)
        .expect("the send buffer is sized");
    let address: std::net::SocketAddr = "127.0.0.1:0".parse().expect("an address");
    socket.bind(&address.into()).expect("a local port is free");
    socket.listen(16).expect("the port listens");
    socket
        .set_nonblocking(true)
        .expect("the socket is nonblocking");
    tokio::net::TcpListener::from_std(socket.into()).expect("a listener")
}

/// A client receiving into a small buffer, so what it has not read stays with the server.
fn narrow_client(address: &str) -> tokio::net::TcpStream {
    let socket =
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).expect("a socket");
    socket
        .set_recv_buffer_size(16 * 1024)
        .expect("the receive buffer is sized");
    let address: std::net::SocketAddr = address.parse().expect("an address");
    socket.connect(&address.into()).expect("the server accepts");
    socket
        .set_nonblocking(true)
        .expect("the socket is nonblocking");
    tokio::net::TcpStream::from_std(socket.into()).expect("a stream")
}

fn a_large_download() -> axum::Router {
    axum::Router::new().route(
        "/download",
        axum::routing::get(|| async { vec![7_u8; A_DOWNLOAD] }),
    )
}

/// `GET /download` asked over a narrow client, its answer not read yet.
async fn requested(address: &str) -> tokio::net::TcpStream {
    let mut stream = narrow_client(address);
    stream
        .write_all(b"GET /download HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .expect("the request goes");
    stream
}

/// How many bytes arrive until the answer ends, reading `piece` bytes after each `pause`.
async fn received(mut stream: tokio::net::TcpStream, piece: usize, pause: Duration) -> usize {
    let mut buffer = vec![0; piece];
    let mut total = 0;
    loop {
        tokio::time::sleep(pause).await;
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return total,
            Ok(read) => total += read,
        }
    }
}

#[tokio::test]
async fn completes_a_download_moving_far_less_than_a_send_buffer_per_limit() {
    let address = served_with_large_send_buffers(a_large_download()).await;
    let stream = requested(&address).await;

    let received = received(stream, 4 * 1024, Duration::from_millis(20)).await;

    assert!(received > A_DOWNLOAD, "{received} bytes arrived");
}

#[tokio::test]
async fn fails_a_download_over_a_socket_the_client_stops_reading() {
    let address = served_with_large_send_buffers(a_large_download()).await;
    let stream = requested(&address).await;
    tokio::time::sleep(LIMIT * 5).await;

    let received = received(stream, 64 * 1024, Duration::ZERO).await;

    assert!(received < A_DOWNLOAD, "{received} bytes arrived");
}

/// A download without an end, and how many bytes of it were asked for so far.
fn an_endless_download() -> (axum::Router, Arc<AtomicUsize>) {
    let asked_for = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&asked_for);
    let pieces = move || {
        let counted = Arc::clone(&counted);
        axum::body::Body::from_stream(futures_util::stream::repeat_with(move || {
            counted.fetch_add(A_PIECE, Ordering::SeqCst);
            Ok::<_, std::io::Error>(vec![7_u8; A_PIECE])
        }))
    };
    let app =
        axum::Router::new().route("/download", axum::routing::get(|| async move { pieces() }));
    (app, asked_for)
}

const A_PIECE: usize = 16 * 1024;
/// What the client's socket takes, the connection's own buffer, and room to spare.
const LITTLE: usize = 256 * 1024;

#[tokio::test]
async fn holds_little_of_a_download_its_client_does_not_read() {
    let (app, asked_for) = an_endless_download();
    let address = served(app).await;
    let _unread = requested(&address).await;

    tokio::time::sleep(LIMIT / 2).await;

    let held = asked_for.load(Ordering::SeqCst);
    assert!((1..LITTLE).contains(&held), "{held} bytes are held");
}

const A_STOP_DURING_THE_DOWNLOAD: Duration = Duration::from_millis(200);
const LONGER_THAN_THE_SLOW_READER_TAKES_FOR_WHAT_IS_IN_FLIGHT: Duration = Duration::from_secs(5);

/// Reads the answer to its end as `received` does, counting into `so_far` as bytes arrive.
async fn counted(mut stream: tokio::net::TcpStream, pause: Duration, so_far: Arc<AtomicUsize>) {
    let mut buffer = vec![0; 4 * 1024];
    loop {
        tokio::time::sleep(pause).await;
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(read) => so_far.fetch_add(read, Ordering::SeqCst),
        };
    }
}

#[tokio::test]
async fn stops_only_once_a_slow_client_has_read_the_last_bytes_of_a_download() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let server = tokio::spawn(stalled_connections::serve_until(
        listener,
        a_large_download(),
        LONGER_THAN_THE_SLOW_READER_TAKES_FOR_WHAT_IS_IN_FLIGHT,
        tokio::time::sleep(A_STOP_DURING_THE_DOWNLOAD),
    ));
    let so_far = Arc::new(AtomicUsize::new(0));
    let pause = Duration::from_millis(20);
    let client = tokio::spawn(counted(
        requested(&address).await,
        pause,
        Arc::clone(&so_far),
    ));
    server.await.expect("the server stops");
    let read_when_stopped = so_far.load(Ordering::SeqCst);

    client.await.expect("the client reads");

    assert_eq!(read_when_stopped, so_far.load(Ordering::SeqCst));
}

#[tokio::test]
async fn stops_without_waiting_out_the_limit_on_an_idle_connection() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let started = tokio::time::Instant::now();
    let server = tokio::spawn(stalled_connections::serve_until(
        listener,
        app,
        LONGER_THAN_THE_SLOW_READER_TAKES_FOR_WHAT_IS_IN_FLIGHT,
        tokio::time::sleep(A_STOP_DURING_THE_DOWNLOAD),
    ));
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("the request goes");
    let client = tokio::spawn(received(stream, 128, Duration::ZERO));

    server.await.expect("the server stops");

    assert!(
        started.elapsed() < LONGER_THAN_THE_SLOW_READER_TAKES_FOR_WHAT_IS_IN_FLIGHT / 2,
        "stopped after {:?}",
        started.elapsed()
    );
    client.abort();
}

#[tokio::test]
async fn refuses_a_new_connection_while_a_request_under_way_is_answered_after_the_stop() {
    let app = axum::Router::new().route(
        "/slow",
        axum::routing::get(|| async {
            tokio::time::sleep(LIMIT * 3).await;
            "worked out"
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port is free");
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let server = tokio::spawn(stalled_connections::serve_until(
        listener,
        app,
        LIMIT * 10,
        tokio::time::sleep(LIMIT / 4),
    ));
    let under_way = tokio::spawn({
        let address = address.clone();
        async move { fetched(&address, "/slow").await }
    });
    tokio::time::sleep(LIMIT).await;

    let refused = tokio::net::TcpStream::connect(&address).await;

    assert_eq!(
        refused.map(drop).map_err(|error| error.kind()),
        Err(ErrorKind::ConnectionRefused)
    );
    let answered = under_way
        .await
        .expect("the client ends")
        .expect("the request is answered");
    assert!(answered.ends_with("worked out"), "{answered}");
    server.await.expect("the server stops");
}

/// How many bytes arrive when `piece` bytes are read after each `pause`, until `enough` have; the
/// stream stays open after.
async fn received_without_closing(
    mut stream: tokio::net::TcpStream,
    piece: usize,
    pause: Duration,
    enough: usize,
) -> tokio::net::TcpStream {
    let mut buffer = vec![0; piece];
    let mut total = 0;
    while total < enough {
        tokio::time::sleep(pause).await;
        match stream.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => total += read,
        }
    }
    stream
}

/// When a server stopped at once over `listener` serving `app` with the limit has stopped.
async fn stopped_after(listener: tokio::net::TcpListener, app: axum::Router) -> Duration {
    let started = tokio::time::Instant::now();
    stalled_connections::serve_until(listener, app, LIMIT, tokio::time::sleep(LIMIT / 4)).await;
    started.elapsed()
}

#[tokio::test]
async fn stops_within_the_limit_on_a_client_that_neither_reads_nor_closes() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let server = tokio::spawn(stopped_after(listener, a_large_download()));
    let _client = requested(&address).await;

    let stopped_after = server.await.expect("the server stops");

    assert!(stopped_after < LIMIT * 3, "stopped after {stopped_after:?}");
}

#[tokio::test]
async fn stops_within_the_limit_on_a_client_that_reads_the_answer_but_never_closes() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let server = tokio::spawn(stopped_after(listener, app));
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .expect("the request goes");
    let _client = received_without_closing(stream, 128, Duration::ZERO, 1).await;

    let stopped_after = server.await.expect("the server stops");

    assert!(
        (LIMIT..LIMIT * 3).contains(&stopped_after),
        "stopped after {stopped_after:?}"
    );
}

#[tokio::test]
async fn waits_for_the_last_bytes_of_a_download_no_longer_than_the_limit() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let app = axum::Router::new().route(
        "/download",
        axum::routing::get(|| async { vec![7_u8; A_DOWNLOAD / 4] }),
    );
    let server = tokio::spawn(stopped_after(listener, app));
    let so_far = Arc::new(AtomicUsize::new(0));
    let client = tokio::spawn(counted(
        requested(&address).await,
        WELL_UNDER_THE_LIMIT,
        Arc::clone(&so_far),
    ));

    server.await.expect("the server stops");
    let read_when_stopped = so_far.load(Ordering::SeqCst);
    client.await.expect("the client reads");

    assert!(
        read_when_stopped < so_far.load(Ordering::SeqCst),
        "{read_when_stopped} bytes read when the server stopped"
    );
}

/// Sends a byte every quarter of the limit until the connection closes.
async fn trickled(mut stream: tokio::net::tcp::OwnedWriteHalf) {
    while stream.write_all(b"x").await.is_ok() {
        tokio::time::sleep(LIMIT / 4).await;
    }
}

#[tokio::test]
async fn stops_within_the_limit_whatever_the_client_still_sends() {
    let listener = listening_with_large_send_buffers();
    let address = listener
        .local_addr()
        .expect("the port is bound")
        .to_string();
    let app = axum::Router::new().route("/ping", axum::routing::get(|| async { "pong" }));
    let server = tokio::spawn(stopped_after(listener, app));
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"GET /ping HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .expect("the request goes");
    let (_reading, writing) = stream.into_split();
    let client = tokio::spawn(trickled(writing));

    let stopped = tokio::time::timeout(LIMIT * 10, server).await;

    client.abort();
    assert!(
        stopped
            .as_ref()
            .is_ok_and(|stopped| stopped.as_ref().is_ok_and(|after| *after < LIMIT * 3)),
        "{stopped:?}"
    );
}

#[tokio::test]
async fn closes_a_connection_answered_before_its_body_within_the_limit_whatever_the_client_still_sends()
 {
    let app = axum::Router::new().route(
        "/upload",
        axum::routing::post(|| async { axum::http::StatusCode::UNAUTHORIZED }),
    );
    let address = served(app).await;
    let mut stream = tokio::net::TcpStream::connect(&address)
        .await
        .expect("the server accepts");
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: 100000000\r\n\r\n")
        .await
        .expect("the request goes");
    let (mut reading, writing) = stream.into_split();
    let client = tokio::spawn(trickled(writing));
    let started = tokio::time::Instant::now();

    let mut answer = Vec::new();
    let closed = tokio::time::timeout(LIMIT * 10, reading.read_to_end(&mut answer)).await;

    client.abort();
    assert!(
        closed.is_ok() && started.elapsed() < LIMIT * 3,
        "closed after {:?}",
        started.elapsed()
    );
}
