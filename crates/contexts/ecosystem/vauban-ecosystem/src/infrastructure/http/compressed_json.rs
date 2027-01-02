//! A JSON document compressed as it is written, so that one waiting on its client takes little
//! memory: sent as it is to a client that takes gzip, decompressed on the way to any other.

use std::io::{BufWriter, Cursor, Read, Write};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use futures_util::stream;
use serde::Serialize;
use vauban_memory_budget::{MemoryBudget, Share, ShareRefused};

const CHUNK_BYTES: u64 = 64 * 1024;

pub struct CompressedJson(Vec<u8>);

/// A compressed document in its share of the memory budget, given back once the last client it
/// answers has read it.
#[derive(Clone)]
pub struct HeldJson(Bytes);

/// Bytes, and the share of the memory budget they take.
struct Held<B> {
    bytes: B,
    _share: Share,
}

impl<B: AsRef<[u8]>> AsRef<[u8]> for Held<B> {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl CompressedJson {
    pub fn of(document: &impl Serialize) -> serde_json::Result<Self> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut written = BufWriter::with_capacity(CHUNK_BYTES as usize, encoder);
        serde_json::to_writer(&mut written, document)?;
        written.flush().map_err(serde_json::Error::io)?;
        let encoder = written
            .into_inner()
            .map_err(|error| serde_json::Error::io(error.into_error()))?;
        let mut document = encoder.finish().map_err(serde_json::Error::io)?;
        document.shrink_to_fit();
        Ok(Self(document))
    }

    pub async fn held_within(self, memory: &MemoryBudget) -> Result<HeldJson, ShareRefused> {
        let share = memory.share(self.0.len()).await?;
        Ok(HeldJson(Bytes::from_owner(Held {
            bytes: self.0,
            _share: share,
        })))
    }
}

impl HeldJson {
    /// The document, encoded as the client that sent `asked` accepts it, sending it within a share
    /// of `memory`.
    pub async fn answering(
        self,
        asked: &HeaderMap,
        memory: &MemoryBudget,
    ) -> Result<Response, ShareRefused> {
        let length = [(header::CONTENT_LENGTH, self.length())];
        let sending = Bytes::from_owner(Held {
            bytes: self.0,
            _share: memory.share(CHUNK_BYTES as usize).await?,
        });
        if accepts_gzip(asked) {
            let encoding = [(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"))];
            return Ok((encoding, sending).into_response());
        }
        let body = Body::from_stream(stream::iter(decompressed(sending)));
        Ok((length, body).into_response())
    }

    /// The document's length, as gzip ends with it.
    fn length(&self) -> HeaderValue {
        let length = self.0.last_chunk().copied().map_or(0, u32::from_le_bytes);
        HeaderValue::from(length)
    }
}

fn decompressed(compressed: Bytes) -> impl Iterator<Item = std::io::Result<Bytes>> {
    let mut document = GzDecoder::new(Cursor::new(compressed));
    std::iter::from_fn(move || {
        let mut chunk = Vec::new();
        match Read::by_ref(&mut document)
            .take(CHUNK_BYTES)
            .read_to_end(&mut chunk)
        {
            Ok(0) => None,
            read => Some(read.map(|_| Bytes::from(chunk))),
        }
    })
}

fn accepts_gzip(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|encoding| encoding.trim().eq_ignore_ascii_case("gzip"))
}
