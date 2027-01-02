//! The HTTP client that reaches the store: the SDK's own sets no bound on what the system receives
//! ahead of a reader, which no budget counts.

use std::time::Duration;

use aws_sdk_s3::config::SharedHttpClient;
use aws_sdk_s3::config::http::{HttpRequest, HttpResponse};
use aws_sdk_s3::primitives::SdkBody;
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, SharedHttpConnector, http_client_fn,
};
use aws_smithy_runtime_api::client::result::ConnectorError;
use axum::http::Uri;
use hyper_rustls::{HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector as TcpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tower::util::BoxCloneSyncService;
use tower::{BoxError, ServiceBuilder};

/// What the system is asked to receive at most ahead of a blob's reader; Linux doubles it.
const RECEIVED_AHEAD: usize = 256 * 1024;
/// How long connecting to the store may take, as long as the SDK lets it.
const CONNECT_PATIENCE: Duration = Duration::from_millis(3100);
/// How many connections to the store wait for their next request: each keeps the buffers its last
/// one filled, some hundreds of KiB, which no budget counts.
const IDLE_CONNECTIONS: usize = 64;

type Connecting = BoxCloneSyncService<Uri, MaybeHttpsStream<TokioIo<TcpStream>>, BoxError>;

#[derive(Debug, Clone)]
struct StoreConnector(Client<Connecting, SdkBody>);

impl HttpConnector for StoreConnector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let client = self.0.clone();
        HttpConnectorFuture::new(async move {
            let request = request
                .try_into_http1x()
                .map_err(|error| ConnectorError::user(error.into()))?;
            let response = client
                .request(request)
                .await
                .map_err(|error| ConnectorError::io(error.into()))?;
            HttpResponse::try_from(response.map(SdkBody::from_body_1_x))
                .map_err(|error| ConnectorError::other(error.into(), None))
        })
    }
}

pub(super) fn http_client() -> SharedHttpClient {
    let mut tcp = TcpConnector::new();
    tcp.enforce_http(false);
    tcp.set_nodelay(true);
    tcp.set_recv_buffer_size(Some(RECEIVED_AHEAD));
    let https = HttpsConnectorBuilder::new()
        .with_tls_config(vauban_tls::client_config())
        .https_or_http()
        .enable_http1()
        .wrap_connector(tcp);
    let connecting = ServiceBuilder::new()
        .timeout(CONNECT_PATIENCE)
        .service(https);
    let client = Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_max_idle_per_host(IDLE_CONNECTIONS)
        .build(BoxCloneSyncService::new(connecting));
    let connector = SharedHttpConnector::new(StoreConnector(client));
    http_client_fn(move |_, _| connector.clone())
}
