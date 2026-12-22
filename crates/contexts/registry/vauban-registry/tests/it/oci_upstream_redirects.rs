//! Where a remote repository follows its upstream's redirects: within the upstream, and to
//! another origin only at a public address, never at a loopback, link-local or private one.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::oci::{Registry, blob_digest, image_manifest};

const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const CONFIG: &[u8] = b"{}";

/// The paths a fake origin was asked for, in order.
type Asked = Arc<Mutex<Vec<String>>>;

#[derive(Clone)]
struct Origin {
    asked: Asked,
    /// Where the manifest tagged `v1` is redirected to, if anywhere.
    redirect: Option<String>,
}

fn manifest() -> Vec<u8> {
    image_manifest(&blob_digest(CONFIG), &[])
}

async fn answer(State(origin): State<Origin>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    origin
        .asked
        .lock()
        .expect("the record is not poisoned")
        .push(path.clone());
    let config = format!("/v2/library/app/blobs/{}", blob_digest(CONFIG));
    match (path.as_str(), &origin.redirect) {
        ("/v2/library/app/manifests/v1", Some(location)) => {
            let mut headers = HeaderMap::new();
            headers.insert(header::LOCATION, location.parse().expect("a location"));
            (StatusCode::TEMPORARY_REDIRECT, headers).into_response()
        }
        ("/v2/library/app/manifests/v1" | "/v2/library/app/manifests/moved", _) => {
            ([(header::CONTENT_TYPE, OCI_MANIFEST)], manifest()).into_response()
        }
        (blob, _) if blob == config => CONFIG.to_vec().into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A fake upstream origin listening on 127.0.0.1, redirecting `v1` to `redirect`; answers its
/// port and what it was asked.
async fn listening(redirect: impl FnOnce(u16) -> Option<String>) -> (u16, Asked) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let port = listener.local_addr().expect("a bound address").port();
    let asked: Asked = Arc::default();
    let origin = Origin {
        asked: asked.clone(),
        redirect: redirect(port),
    };
    let router = Router::new().fallback(answer).with_state(origin);
    tokio::spawn(async move { axum::serve(listener, router).await });
    (port, asked)
}

fn asked(record: &Asked) -> Vec<String> {
    record.lock().expect("the record is not poisoned").clone()
}

#[tokio::test]
async fn follows_a_redirect_within_its_upstream() {
    let (port, _) = listening(|port| {
        Some(format!(
            "http://127.0.0.1:{port}/v2/library/app/manifests/moved"
        ))
    })
    .await;
    let mirror = Registry::mirroring(&format!("http://127.0.0.1:{port}/library/app")).await;

    let response = mirror.manifest("v1").await;

    assert_eq!(response.status, StatusCode::OK);
}

#[tokio::test]
async fn answers_bad_gateway_for_a_redirect_to_a_loopback_address_on_another_origin() {
    let (elsewhere, asked_elsewhere) = listening(|_| None).await;
    let (port, _) = listening(|_| {
        Some(format!(
            "http://127.0.0.1:{elsewhere}/v2/library/app/manifests/v1"
        ))
    })
    .await;
    let mirror = Registry::mirroring(&format!("http://127.0.0.1:{port}/library/app")).await;

    let response = mirror.manifest("v1").await;

    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
    assert!(asked(&asked_elsewhere).is_empty());
}

#[tokio::test]
async fn answers_bad_gateway_for_a_redirect_to_a_name_that_resolves_to_a_loopback_address() {
    let (elsewhere, asked_elsewhere) = listening(|_| None).await;
    let (port, _) = listening(|_| {
        Some(format!(
            "http://localhost:{elsewhere}/v2/library/app/manifests/v1"
        ))
    })
    .await;
    let mirror = Registry::mirroring(&format!("http://127.0.0.1:{port}/library/app")).await;

    let response = mirror.manifest("v1").await;

    assert_eq!(response.status, StatusCode::BAD_GATEWAY);
    assert!(asked(&asked_elsewhere).is_empty());
}
