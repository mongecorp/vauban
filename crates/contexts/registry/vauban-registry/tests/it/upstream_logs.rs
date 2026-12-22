//! What is logged about an upstream kept with credentials in its address: never the credentials.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::http::{StatusCode, header};
use tracing::subscriber::DefaultGuard;
use tracing_subscriber::fmt::MakeWriter;
use vauban_registry::application::port::PackageUpstream;
use vauban_registry::domain::Upstream;
use vauban_registry::infrastructure::npm_upstream::HttpPackageUpstream;
use vauban_registry::infrastructure::upstream::HttpUpstream;

/// What is logged on this thread while the guard it comes with is held.
#[derive(Clone, Default)]
struct Logged(Arc<Mutex<Vec<u8>>>);

impl Write for Logged {
    fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the log is not poisoned")
            .extend_from_slice(line);
        Ok(line.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for Logged {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self {
        self.clone()
    }
}

impl Logged {
    fn listening() -> (Self, DefaultGuard) {
        let logged = Self::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(logged.clone())
            .finish();
        (logged, tracing::subscriber::set_default(subscriber))
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().expect("the log is not poisoned").clone())
            .expect("a log is UTF-8")
    }
}

fn kept_with_credentials(address: &str) -> Upstream {
    format!("http://robot:hunter2@{address}")
        .parse()
        .expect("an upstream kept before its address was checked")
}

/// A local address nothing listens on.
async fn unreachable() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    listener.local_addr().expect("a bound address").to_string()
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
    let address = unreachable().await;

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
    let address = unreachable().await;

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
    let (logged, _guard) = Logged::listening();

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
    let (logged, _guard) = Logged::listening();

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
