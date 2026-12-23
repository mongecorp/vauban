//! An address where a connection is refused, for as long as its socket is held.

use tokio::net::TcpSocket;

/// A local socket bound and never listening, and its URL: no other test can take its port while it
/// is held.
pub fn refusing() -> (TcpSocket, String) {
    let socket = TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("a local address"))
        .expect("a local port");
    let url = format!("http://{}", socket.local_addr().expect("a bound address"));
    (socket, url)
}
