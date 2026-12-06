//! Every connection Vauban opens offers the hybrid post-quantum key exchange first, and
//! PostgreSQL is reached over TLS when the connection string asks for it (VADR-033, V11).

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::Acceptor;
use rustls::{NamedGroup, ServerConfig};
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};
use vauban_identity::application::{BreachedPasswords, IdentityProvider};
use vauban_identity::domain::{Password, ProviderSignIn};
use vauban_identity::infrastructure::breached_passwords::PwnedPasswordsRange;
use vauban_identity::infrastructure::openid_provider::OpenIdProvider;
use vauban_registry::infrastructure::upstream::HttpUpstream;
use vauban_storage::contract::BlobStore;
use vauban_storage::infrastructure::s3::{S3BlobStore, S3Settings};

const PATIENCE: Duration = Duration::from_secs(5);

/// A server that records the key exchange groups a client offers, first preference first.
async fn listening(speaks_postgres: bool) -> (u16, JoinHandle<Vec<NamedGroup>>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a free local port");
    let port = listener.local_addr().expect("a bound address").port();
    let offered = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("a client connects");
        if speaks_postgres {
            answer_ssl_request(&mut stream).await;
        }
        let handshake = LazyConfigAcceptor::new(Acceptor::default(), stream)
            .await
            .expect("a TLS ClientHello");
        handshake
            .client_hello()
            .named_groups()
            .unwrap_or_default()
            .to_vec()
    });
    (port, offered)
}

/// Reads PostgreSQL's SSLRequest and agrees to TLS.
async fn answer_ssl_request(stream: &mut TcpStream) {
    let mut request = [0_u8; 8];
    stream
        .read_exact(&mut request)
        .await
        .expect("an SSLRequest");
    stream.write_all(b"S").await.expect("the answer is sent");
}

async fn offered_by(
    offered: JoinHandle<Vec<NamedGroup>>,
    client: impl Future<Output = impl Sized>,
) -> Vec<NamedGroup> {
    let _ = tokio::time::timeout(PATIENCE, client).await;
    tokio::time::timeout(PATIENCE, offered)
        .await
        .expect("the client reached the server")
        .expect("the server read its ClientHello")
}

#[tokio::test]
async fn the_upstream_client_offers_the_hybrid_exchange_first() {
    let (port, offered) = listening(false).await;
    let upstream = format!("localhost:{port}").parse().expect("an upstream");

    let groups = offered_by(
        offered,
        HttpUpstream::new().manifest(&upstream, "library/alpine", "latest"),
    )
    .await;

    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_provider_client_offers_the_hybrid_exchange_first() {
    let (port, offered) = listening(false).await;
    let provider = OpenIdProvider::new(
        &format!("https://localhost:{port}"),
        "vauban",
        "secret",
        "https://vauban.test/api/session/provider/callback",
        "preferred_username",
    )
    .expect("valid provider settings");
    let sign_in = ProviderSignIn {
        state: "state".to_owned(),
        nonce: "nonce".to_owned(),
        pkce_verifier: "a-verifier-long-enough-for-pkce-forty-three-characters".to_owned(),
    };

    let groups = offered_by(offered, provider.authorisation_url(&sign_in, false)).await;

    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_breached_password_client_offers_the_hybrid_exchange_first() {
    let (port, offered) = listening(false).await;
    let range = PwnedPasswordsRange::new(&format!("https://localhost:{port}"));
    let password = Password::new("correct horse battery staple".to_owned());

    let groups = offered_by(offered, range.is_breached(&password)).await;

    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_durable_store_client_offers_the_hybrid_exchange_first() {
    let (port, offered) = listening(false).await;
    let store = S3BlobStore::connect(S3Settings {
        endpoint: format!("https://localhost:{port}"),
        region: "garage".to_owned(),
        bucket: "vauban".to_owned(),
        access_key_id: "GK00000000000000000000000a".to_owned(),
        secret_access_key: "0".repeat(64),
    });
    let digest = format!("sha256:{}", "0".repeat(64))
        .parse()
        .expect("a digest");

    let groups = offered_by(offered, store.get(&digest)).await;

    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn the_postgres_client_offers_the_hybrid_exchange_first() {
    let (port, offered) = listening(true).await;
    let url = format!("postgres://vauban_app:app_pw@localhost:{port}/vauban?sslmode=require");

    let groups = offered_by(offered, PgPoolOptions::new().connect(&url)).await;

    assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
}

/// A PostgreSQL stand-in that only speaks TLS with the hybrid exchange, under a certificate
/// for `localhost` signed by `authority`; it answers whether a handshake completed.
async fn postgres_over_tls_signed_by(authority: &Authority) -> (u16, JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a free local port");
    let port = listener.local_addr().expect("a bound address").port();
    let acceptor = TlsAcceptor::from(Arc::new(authority.server_config()));
    let completed = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("a client connects");
        answer_ssl_request(&mut stream).await;
        acceptor.accept(stream).await.is_ok()
    });
    (port, completed)
}

async fn has_completed(handshake: JoinHandle<bool>) -> bool {
    matches!(
        tokio::time::timeout(PATIENCE, handshake).await,
        Ok(Ok(true))
    )
}

struct Authority {
    issuer: CertifiedIssuer<'static, KeyPair>,
}

impl Authority {
    fn new() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("CA parameters");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let key = KeyPair::generate().expect("a CA key");
        let issuer = CertifiedIssuer::self_signed(params, key).expect("a self-signed CA");
        Self { issuer }
    }

    fn written_to(&self, directory: &tempfile::TempDir) -> String {
        let path = directory.path().join("root.crt");
        std::fs::write(&path, self.issuer.pem()).expect("the CA is written");
        path.display().to_string()
    }

    fn server_config(&self) -> ServerConfig {
        let key = KeyPair::generate().expect("a server key");
        let params = CertificateParams::new(vec!["localhost".to_owned()]).expect("parameters");
        let certificate = params
            .signed_by(&key, &self.issuer)
            .expect("a certificate signed by the CA");
        let chain: Vec<CertificateDer<'static>> = vec![certificate.der().clone()];
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut provider = aws_lc_rs::default_provider();
        provider.kx_groups = vec![kx_group::X25519MLKEM768];
        ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(chain, private)
            .expect("a valid certificate and key")
    }
}

#[tokio::test]
async fn postgres_is_reached_over_tls_when_the_server_is_signed_by_the_given_authority() {
    let authority = Authority::new();
    let directory = tempfile::tempdir().expect("a temporary directory");
    let (port, completed) = postgres_over_tls_signed_by(&authority).await;
    let url = format!(
        "postgres://vauban_app:app_pw@localhost:{port}/vauban?sslmode=verify-full&sslrootcert={}",
        authority.written_to(&directory)
    );

    let _ = tokio::time::timeout(PATIENCE, PgPoolOptions::new().connect(&url)).await;

    assert!(has_completed(completed).await);
}

#[tokio::test]
async fn postgres_is_refused_when_the_server_is_signed_by_another_authority() {
    let (trusted, other) = (Authority::new(), Authority::new());
    let directory = tempfile::tempdir().expect("a temporary directory");
    let (port, completed) = postgres_over_tls_signed_by(&other).await;
    let url = format!(
        "postgres://vauban_app:app_pw@localhost:{port}/vauban?sslmode=verify-full&sslrootcert={}",
        trusted.written_to(&directory)
    );

    let connected = tokio::time::timeout(PATIENCE, PgPoolOptions::new().connect(&url)).await;

    assert!(matches!(connected, Ok(Err(_))));
    assert!(!has_completed(completed).await);
}
