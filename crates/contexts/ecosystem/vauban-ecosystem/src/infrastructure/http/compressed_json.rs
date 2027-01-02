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

const CHUNK_BYTES: u64 = 64 * 1024;

pub struct CompressedJson(Vec<u8>);

impl CompressedJson {
    pub fn of(document: &impl Serialize) -> serde_json::Result<Self> {
        let encoder = GzEncoder::new(Vec::new(), Compression::fast());
        let mut written = BufWriter::with_capacity(CHUNK_BYTES as usize, encoder);
        serde_json::to_writer(&mut written, document)?;
        written.flush().map_err(serde_json::Error::io)?;
        let encoder = written
            .into_inner()
            .map_err(|error| serde_json::Error::io(error.into_error()))?;
        encoder.finish().map(Self).map_err(serde_json::Error::io)
    }

    /// The document, encoded as the client that sent `asked` accepts it.
    pub fn answering(self, asked: &HeaderMap) -> Response {
        if accepts_gzip(asked) {
            let encoding = [(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"))];
            return (encoding, self.0).into_response();
        }
        let length = [(header::CONTENT_LENGTH, self.length())];
        let body = Body::from_stream(stream::iter(decompressed(self.0)));
        (length, body).into_response()
    }

    /// The document's length, as gzip ends with it.
    fn length(&self) -> HeaderValue {
        let length = self.0.last_chunk().copied().map_or(0, u32::from_le_bytes);
        HeaderValue::from(length)
    }
}

fn decompressed(compressed: Vec<u8>) -> impl Iterator<Item = std::io::Result<Bytes>> {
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
