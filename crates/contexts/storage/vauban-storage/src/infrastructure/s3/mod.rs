//! The S3-compatible durable store: the system of record in production.

use std::fmt;
use std::sync::Arc;

use aws_sdk_s3::Client;
use aws_sdk_s3::config::{BehaviorVersion, Credentials, Region, SharedHttpClient};
use aws_sdk_s3::error::ProvideErrorMetadata;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{CompletedMultipartUpload, CompletedPart};
use aws_smithy_http_client::Builder;
use aws_smithy_http_client::tls::Provider;
use aws_smithy_http_client::tls::rustls_provider::CryptoMode;
use tokio::io::AsyncRead;

use super::content::{read_up_to, verify_the_rest, verify_without_storing};
use crate::contract::Digest;
use crate::contract::{Blob, BlobStore, BlobStoreError, Stored};
use crate::domain::ContentVerifier;

mod requests;
mod uploads;

pub use requests::StoreRequests;

/// Above S3's 5 MiB minimum for every multipart part but the last.
pub(super) const PART_SIZE: usize = 8 * 1024 * 1024;

/// How many connections to the store wait for their next request: each keeps the buffers its last
/// one filled, some hundreds of KiB, which no budget counts.
const IDLE_CONNECTIONS: usize = 64;

#[derive(Clone)]
pub struct S3Settings {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl fmt::Debug for S3Settings {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("S3Settings")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key_id", &self.access_key_id)
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

fn http_client() -> SharedHttpClient {
    Builder::new()
        .pool_max_idle_per_host(IDLE_CONNECTIONS)
        .tls_provider(Provider::Rustls(CryptoMode::AwsLc))
        .build_https()
}

pub struct S3BlobStore {
    client: Client,
    bucket: String,
}

/// Why the durable store cannot be reached, as an install's preflight names it.
#[derive(Debug, thiserror::Error)]
pub enum Unreachable {
    #[error("the bucket does not exist")]
    BucketMissing,
    #[error("the durable store is unavailable: {0}")]
    Unavailable(#[source] Box<dyn std::error::Error + Send + Sync>),
}

impl S3BlobStore {
    pub fn connect(settings: S3Settings) -> Self {
        Self::counting_in(Arc::default(), settings)
    }

    /// The same, counting what it asks in `requests`.
    pub fn counting_in(requests: Arc<StoreRequests>, settings: S3Settings) -> Self {
        let credentials = Credentials::new(
            settings.access_key_id,
            settings.secret_access_key,
            None,
            None,
            "vauban",
        );
        let config = aws_sdk_s3::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(settings.endpoint)
            .region(Region::new(settings.region))
            .credentials_provider(credentials)
            .force_path_style(true)
            .http_client(http_client())
            .interceptor(requests::Counting(requests))
            .build();
        Self {
            client: Client::from_conf(config),
            bucket: settings.bucket,
        }
    }

    /// Answers whether the endpoint answers and holds the bucket, reading and writing nothing.
    pub async fn reach(&self) -> Result<(), Unreachable> {
        match self.client.head_bucket().bucket(&self.bucket).send().await {
            Ok(_) => Ok(()),
            Err(error) if error.as_service_error().is_some_and(|e| e.is_not_found()) => {
                Err(Unreachable::BucketMissing)
            }
            Err(error) => Err(Unreachable::Unavailable(Box::new(error))),
        }
    }

    fn key_of(digest: &Digest) -> String {
        format!("blobs/sha256/{}", digest.encoded())
    }

    async fn put_whole(&self, digest: &Digest, content: Vec<u8>) -> Result<(), BlobStoreError> {
        self.client
            .put_object()
            .bucket(&self.bucket)
            .key(Self::key_of(digest))
            .body(ByteStream::from(content))
            .send()
            .await
            .map_err(unavailable)?;
        Ok(())
    }

    /// Completes the upload only once every byte is verified; anything else aborts it.
    async fn put_in_parts(
        &self,
        digest: &Digest,
        first_part: Vec<u8>,
        content: impl AsyncRead + Unpin,
        verifier: ContentVerifier,
    ) -> Result<Stored, BlobStoreError> {
        let key = Self::key_of(digest);
        let upload_id = self
            .client
            .create_multipart_upload()
            .bucket(&self.bucket)
            .key(&key)
            .send()
            .await
            .map_err(unavailable)?
            .upload_id
            .ok_or_else(|| unavailable_because("no upload id in the multipart response"))?;
        let uploaded = self
            .upload_parts(digest, &key, &upload_id, first_part, content, verifier)
            .await;
        if uploaded.is_err() {
            let _ = self
                .client
                .abort_multipart_upload()
                .bucket(&self.bucket)
                .key(&key)
                .upload_id(&upload_id)
                .send()
                .await;
        }
        uploaded
    }

    async fn upload_parts(
        &self,
        digest: &Digest,
        key: &str,
        upload_id: &str,
        mut part: Vec<u8>,
        mut content: impl AsyncRead + Unpin,
        mut verifier: ContentVerifier,
    ) -> Result<Stored, BlobStoreError> {
        let mut completed = Vec::new();
        while !part.is_empty() {
            let part_number = completed.len() as i32 + 1;
            let uploaded = self
                .client
                .upload_part()
                .bucket(&self.bucket)
                .key(key)
                .upload_id(upload_id)
                .part_number(part_number)
                .body(ByteStream::from(std::mem::take(&mut part)))
                .send()
                .await;
            let uploaded = match uploaded {
                Ok(uploaded) => uploaded,
                Err(error) if is_superseded(&error) => {
                    verify_the_rest(content, verifier).await?;
                    return self.stored_by_another(digest, error).await;
                }
                Err(error) => return Err(unavailable(error)),
            };
            completed.push(
                CompletedPart::builder()
                    .set_e_tag(uploaded.e_tag)
                    .part_number(part_number)
                    .build(),
            );
            read_up_to(&mut content, &mut verifier, &mut part, PART_SIZE).await?;
        }
        verifier.finish()?;
        let finished = self
            .client
            .complete_multipart_upload()
            .bucket(&self.bucket)
            .key(key)
            .upload_id(upload_id)
            .multipart_upload(
                CompletedMultipartUpload::builder()
                    .set_parts(Some(completed))
                    .build(),
            )
            .send()
            .await;
        match finished {
            Ok(_) => Ok(Stored::Written),
            Err(error) if is_superseded(&error) => self.stored_by_another(digest, error).await,
            Err(error) => Err(unavailable(error)),
        }
    }

    /// Verified content whose upload the store dropped: stored all the same when another upload of
    /// it ended first.
    async fn stored_by_another(
        &self,
        digest: &Digest,
        dropped: impl std::error::Error + Send + Sync + 'static,
    ) -> Result<Stored, BlobStoreError> {
        match self.exists(digest).await? {
            true => Ok(Stored::AlreadyPresent),
            false => Err(unavailable(dropped)),
        }
    }
}

impl BlobStore for S3BlobStore {
    async fn put(
        &self,
        digest: &Digest,
        mut content: impl AsyncRead + Unpin + Send,
    ) -> Result<Stored, BlobStoreError> {
        if self.exists(digest).await? {
            verify_without_storing(digest, content).await?;
            return Ok(Stored::AlreadyPresent);
        }
        let mut verifier = ContentVerifier::new(digest);
        let mut first_part = Vec::with_capacity(PART_SIZE);
        read_up_to(&mut content, &mut verifier, &mut first_part, PART_SIZE).await?;
        if first_part.len() < PART_SIZE {
            verifier.finish()?;
            self.put_whole(digest, first_part).await?;
            return Ok(Stored::Written);
        }
        self.put_in_parts(digest, first_part, content, verifier)
            .await
    }

    async fn get(&self, digest: &Digest) -> Result<Option<Blob>, BlobStoreError> {
        let fetched = self
            .client
            .get_object()
            .bucket(&self.bucket)
            .key(Self::key_of(digest))
            .send()
            .await;
        match fetched {
            Ok(object) => {
                let size = object
                    .content_length
                    .and_then(|length| u64::try_from(length).ok())
                    .ok_or_else(|| unavailable_because("the store did not tell the blob's size"))?;
                Ok(Some(Blob {
                    size,
                    content: Box::pin(object.body.into_async_read()),
                }))
            }
            Err(error) if error.as_service_error().is_some_and(|e| e.is_no_such_key()) => Ok(None),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn exists(&self, digest: &Digest) -> Result<bool, BlobStoreError> {
        let head = self
            .client
            .head_object()
            .bucket(&self.bucket)
            .key(Self::key_of(digest))
            .send()
            .await;
        match head {
            Ok(_) => Ok(true),
            Err(error) if error.as_service_error().is_some_and(|e| e.is_not_found()) => Ok(false),
            Err(error) => Err(unavailable(error)),
        }
    }

    async fn delete(&self, digest: &Digest) -> Result<(), BlobStoreError> {
        self.client
            .delete_object()
            .bucket(&self.bucket)
            .key(Self::key_of(digest))
            .send()
            .await
            .map_err(unavailable)?;
        Ok(())
    }
}

/// Whether the store no longer knows the upload, as once another of the same blob ended.
fn is_superseded(error: &impl ProvideErrorMetadata) -> bool {
    error.code() == Some("NoSuchUpload")
}

fn unavailable(error: impl std::error::Error + Send + Sync + 'static) -> BlobStoreError {
    BlobStoreError::Unavailable(Box::new(error))
}

fn unavailable_because(reason: &'static str) -> BlobStoreError {
    BlobStoreError::Unavailable(reason.into())
}
