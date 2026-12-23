//! What is logged about an upstream kept with credentials in its address: never the credentials.

use crate::logged::Logged;
use axum::Router;
use axum::http::{StatusCode, header};
use vauban_registry::application::port::PackageUpstream;
use vauban_registry::domain::Upstream;
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::upstream::HttpUpstream;

fn kept_with_credentials(address: &str) -> Upstream {
    format!("http://robot:hunter2@{address}")
        .parse()
        .expect("an upstream kept before its address was checked")
}

/// A local socket bound and never listening, and its address: no other test can take its port
/// while it is held.
fn unreachable() -> (tokio::net::TcpSocket, String) {
    let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
    socket
        .bind("127.0.0.1:0".parse().expect("a local address"))
        .expect("a local port");
    let address = socket.local_addr().expect("a bound address").to_string();
    (socket, address)
}

/// The address of an upstream that redirects every request to `location`.
async fn redirecting_to(location: &'static str) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let address = listener.local_addr().expect("a bound address");
    let router = Router::new().fallback(move || async move {
        (
            StatusCode::TEMPORARY_REDIRECT,
            [(header::LOCATION, location)],
        )
    });
    tokio::spawn(async move { axum::serve(listener, router).await });
    address.to_string()
}

/// Whether `said` names `address`, then whether it repeats the user or the password.
fn names_and_repeats(said: &str, address: &str) -> [bool; 3] {
    [address, "robot", "hunter2"].map(|part| said.contains(part))
}

#[tokio::test]
async fn an_unreachable_oci_upstream_is_named_without_its_credentials() {
    let (_held, address) = unreachable();

    let error = HttpUpstream::new()
        .manifest(&kept_with_credentials(&address), "library/app", "v1")
        .await
        .err()
        .expect("nothing listens there")
        .to_string();

    assert_eq!(
        names_and_repeats(&error, &address),
        [true, false, false],
        "{error}"
    );
}

#[tokio::test]
async fn an_unreachable_npm_upstream_is_named_without_its_credentials() {
    let (_held, address) = unreachable();

    let error = HttpPackageUpstream::new()
        .packument(&kept_with_credentials(&address), "left-pad")
        .await
        .expect_err("nothing listens there")
        .to_string();

    assert_eq!(
        names_and_repeats(&error, &address),
        [true, false, false],
        "{error}"
    );
}

#[tokio::test]
async fn a_redirect_refused_is_logged_without_the_upstream_s_credentials() {
    let address = redirecting_to("http://127.0.0.1:1/elsewhere").await;
    let logged = Logged::listening();

    let answered = HttpUpstream::new()
        .manifest(&kept_with_credentials(&address), "library/app", "v1")
        .await;

    let said = logged.text();
    assert!(answered.is_err(), "a loopback address is not public");
    assert_eq!(
        names_and_repeats(&said, &address),
        [true, false, false],
        "{said}"
    );
}

#[tokio::test]
async fn a_redirect_that_leads_nowhere_is_logged_without_the_upstream_s_credentials() {
    let address = redirecting_to("http://nowhere.invalid/elsewhere").await;
    let logged = Logged::listening();

    let answered = HttpUpstream::new()
        .manifest(&kept_with_credentials(&address), "library/app", "v1")
        .await;

    let said = logged.text();
    assert!(answered.is_err(), "no name ends in .invalid");
    assert_eq!(
        names_and_repeats(&said, &address),
        [true, false, false],
        "{said}"
    );
}
