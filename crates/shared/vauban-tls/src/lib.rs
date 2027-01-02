//! The TLS every HTTP client of Vauban speaks: aws-lc-rs, the hybrid post-quantum exchange first.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::{ClientConfig, RootCertStore};

/// How many connections to one host a client keeps for its next requests: each keeps the buffers its
/// last answer filled, up to some hundreds of KiB, which no memory budget counts.
const IDLE_CONNECTIONS: usize = 16;

/// An HTTP client builder over that TLS, trusting the platform's roots.
pub fn http_client() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .pool_max_idle_per_host(IDLE_CONNECTIONS)
        .use_preconfigured_tls(client_config())
}

/// That TLS, for a client built on something else than `reqwest`.
pub fn client_config() -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the safe default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}
