//! The encoder: the bytes a client sends. The caller signs; this crate never holds a private key.

use std::convert::Infallible;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use ciborium::Value;

use crate::cbor::{bytes, encode as cbor, int, text};
use crate::decode::{Alg, KID_LEN, Mode};
use crate::key::{sha256, to_be_signed};
use crate::media_type::{Keys, Kind, MediaType};

/// What a stream says about itself.
pub struct Params<'a> {
    /// The key's algorithm: Ed25519 or ESP256 (P-256). It goes into the protected header, the claims and the media type.
    pub alg: Alg,
    /// The request's method.
    pub method: &'a str,
    /// The request's path.
    pub path: &'a str,
    /// The type of the signed bytes, which the service behind receives.
    pub content_type: &'a str,
    /// Expiry, seconds.
    pub exp: i64,
    /// `None`: `mode=single`. `Some(n)`: `mode=sig`, in chunks of `n` bytes.
    pub chunk: Option<usize>,
    /// How the signed bytes' map keys are encoded; `None`: named keys. It goes into the media type only.
    pub keys: Option<Keys>,
}

/// A signed stream, ready to send.
pub struct Encoded {
    /// The header item's bytes (`Stream-Header` is their base64url).
    pub header: Vec<u8>,
    /// The `Content-Type`.
    pub media_type: String,
    /// The body: the header item, then the chunks.
    pub body: Vec<u8>,
}

/// The chunk size of a stream that names none: 1 MiB.
const DEFAULT_CHUNK: usize = 1 << 20;

fn media_type(p: &Params<'_>, chunk: usize, mode: Mode) -> MediaType {
    MediaType {
        chunk,
        alg: p.alg,
        kind: Kind::Bytes,
        mode,
        keys: p.keys,
    }
}

/// Sign and write the header item. `single` is the whole body of a `mode=single` stream, whose length and digest the
/// header carries; a `mode=sig` header carries neither, so it can be written before the first byte of data exists.
async fn header_item<S, Fut, E>(
    sign: &mut S,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    sid: [u8; 16],
    p: &Params<'_>,
    mt: &MediaType,
    single: Option<&[u8]>,
) -> Result<Vec<u8>, E>
where
    S: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, E>>,
{
    let mode = match mt.mode {
        Mode::Single => "single",
        Mode::Sig => "sig",
    };
    let prot = cbor(&Value::Map(vec![
        (int(1), int(p.alg.cose())),
        (int(4), bytes(&kid)),
        (int(-70000), int(-16)),
    ]))
    .expect("protected header");
    let mut claims = vec![
        (int(4), int(p.exp)),
        (int(7), bytes(&nonce)),
        (int(-1), int(1)),
        (int(-2), bytes(&sid)),
        (int(-3), int(p.alg.cose())),
        (int(-4), int(i64::try_from(mt.chunk).unwrap_or(i64::MAX))),
        (int(-5), int(-16)),
        (int(-6), text(p.content_type)),
        (int(-7), text(mt.kind.as_str())),
        (int(-8), text(p.method)),
        (int(-9), text(p.path)),
        (int(-10), text("req")),
        (int(-12), text(mode)),
    ];
    if let Some(data) = single {
        claims.push((int(-11), int(i64::try_from(data.len()).unwrap_or(i64::MAX))));
        claims.push((int(-13), bytes(&sha256(data))));
    }
    let payload = cbor(&Value::Map(claims)).expect("claims");
    let sig = sign(to_be_signed(&prot, &[], &payload)).await?;
    Ok(cbor(&Value::Array(vec![
        bytes(&prot),
        Value::Map(Vec::new()),
        bytes(&payload),
        bytes(&sig),
    ]))
    .expect("header item"))
}

/// A `mode=sig` encoder that is pushed data as it comes and holds at most one chunk of it.
///
/// [`StreamEncoder::start`] writes the header item, [`StreamEncoder::push`] returns the signed chunks that the data
/// completes, and [`StreamEncoder::finish`] returns the final chunk. The body is the header item, then every chunk in
/// the order returned. The bytes are those of [`encode_stream_with`] for the same inputs, however the data is split
/// across pushes. A chunk is held back until more data or the end shows whether it is the last one, so a body that is an
/// exact multiple of the chunk size ends with a full final chunk, never an empty one.
///
/// The header of `mode=sig` holds no length and no digest, so nothing about the data has to be known up front. This crate
/// has no runtime: the futures are the caller's to drive.
pub struct StreamEncoder {
    sid: [u8; 16],
    chunk: usize,
    header_hash: Vec<u8>,
    prev: Vec<u8>,
    idx: u64,
    sent: u64,
    buf: Vec<u8>,
    media_type: MediaType,
}

impl StreamEncoder {
    /// Sign the header and start. Returns the encoder and the header item's bytes (`Stream-Header` is their
    /// base64url; the body begins with them). The stream is always `mode=sig`: `p.chunk` is its chunk size, 1 MiB when
    /// `None`.
    ///
    /// # Errors
    /// The error `sign` returns.
    ///
    /// # Panics
    /// If the chunk size is `Some(0)`.
    pub async fn start<S, Fut, E>(
        sign: &mut S,
        kid: [u8; KID_LEN],
        nonce: [u8; 16],
        sid: [u8; 16],
        p: &Params<'_>,
    ) -> Result<(Self, Vec<u8>), E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let chunk = p.chunk.unwrap_or(DEFAULT_CHUNK);
        assert!(chunk > 0, "a chunk holds at least one byte");
        let mt = media_type(p, chunk, Mode::Sig);
        let header = header_item(sign, kid, nonce, sid, p, &mt, None).await?;
        let header_hash = sha256(&header);
        let encoder = Self {
            sid,
            chunk,
            prev: header_hash.clone(),
            header_hash,
            idx: 0,
            sent: 0,
            buf: Vec::new(),
            media_type: mt,
        };
        Ok((encoder, header))
    }

    /// The media type to send as `Content-Type`.
    #[must_use]
    pub const fn media_type(&self) -> &MediaType {
        &self.media_type
    }

    /// Add data. Returns the complete signed chunk items it finishes, in order: none, one or several. At most one
    /// chunk, the last one so far, stays held.
    ///
    /// # Errors
    /// The error `sign` returns. After it the encoder must be dropped.
    pub async fn push<S, Fut, E>(
        &mut self,
        sign: &mut S,
        mut data: &[u8],
    ) -> Result<Vec<Vec<u8>>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let mut out = Vec::new();
        while !data.is_empty() {
            if self.buf.len() == self.chunk {
                // more data follows, so the held chunk is not the last
                let full = std::mem::take(&mut self.buf);
                out.push(self.seal(sign, &full, false).await?);
            }
            let take = (self.chunk - self.buf.len()).min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
        }
        Ok(out)
    }

    /// End the data. Returns the final chunk item, which also signs the total length.
    ///
    /// # Errors
    /// The error `sign` returns.
    pub async fn finish<S, Fut, E>(mut self, sign: &mut S) -> Result<Vec<u8>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        let last = std::mem::take(&mut self.buf);
        self.seal(sign, &last, true).await
    }

    async fn seal<S, Fut, E>(&mut self, sign: &mut S, piece: &[u8], fin: bool) -> Result<Vec<u8>, E>
    where
        S: FnMut(Vec<u8>) -> Fut,
        Fut: Future<Output = Result<Vec<u8>, E>>,
    {
        self.sent += piece.len() as u64;
        let mut pl = self.sid.to_vec();
        pl.extend(self.idx.to_be_bytes());
        pl.push(u8::from(fin));
        pl.extend(&self.prev);
        pl.extend(sha256(piece));
        if fin {
            pl.extend(self.sent.to_be_bytes());
        }
        let tbs = cbor(&Value::Array(vec![
            text("AnotherStreamChunk/1"),
            bytes(&self.header_hash),
            bytes(&[]),
            bytes(&pl),
        ]))
        .expect("chunk to be signed");
        let csig = sign(tbs).await?;
        self.prev = sha256(&csig);
        let item = cbor(&Value::Array(vec![
            int(i64::try_from(self.idx).unwrap_or(0)),
            Value::Bool(fin),
            bytes(piece),
            bytes(&csig),
        ]))
        .expect("chunk");
        self.idx += 1;
        Ok(item)
    }
}

/// Encode `data` as a stream, with a signer that may wait (a platform keystore, a biometric prompt). `sign` is given the
/// bytes to sign and returns the 64-byte signature of the key `kid` names: Ed25519's `R || S` or P-256's fixed `r || s`. It is called once for `mode=single` and once per chunk, in order, for `mode=sig`. This crate has no runtime:
/// the future is the caller's to drive. For a body that is not all in memory, use [`StreamEncoder`], which writes the same bytes.
///
/// # Errors
/// The first error `sign` returns.
///
/// # Panics
/// If the chunk size is `Some(0)`.
pub async fn encode_stream_with<S, Fut, E>(
    mut sign: S,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    sid: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> Result<Encoded, E>
where
    S: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, E>>,
{
    if p.chunk.is_some() {
        let (mut enc, header) = StreamEncoder::start(&mut sign, kid, nonce, sid, p).await?;
        let media_type = enc.media_type().to_string();
        let mut body = header.clone();
        for item in enc.push(&mut sign, data).await? {
            body.extend(item);
        }
        body.extend(enc.finish(&mut sign).await?);
        return Ok(Encoded {
            header,
            media_type,
            body,
        });
    }
    let mt = media_type(p, DEFAULT_CHUNK, Mode::Single);
    let header = header_item(&mut sign, kid, nonce, sid, p, &mt, Some(data)).await?;
    let mut body = header.clone();
    body.extend(
        cbor(&Value::Array(vec![
            int(0),
            Value::Bool(true),
            bytes(data),
            bytes(&[]),
        ]))
        .expect("chunk"),
    );
    Ok(Encoded {
        header,
        media_type: mt.to_string(),
        body,
    })
}

/// Encode `data` as a stream with a signer that answers at once. The same bytes as [`encode_stream_with`]: this is it,
/// driven to its end.
///
/// # Panics
/// Never in practice: every value is the profile's.
pub fn encode_stream(
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    sid: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> Encoded {
    let future = encode_stream_with(
        |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(sign(&m))),
        kid,
        nonce,
        sid,
        p,
        data,
    );
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(encoded)) => encoded,
        // a signer that answers at once never pends, and `Infallible` never errs
        Poll::Ready(Err(never)) => match never {},
        Poll::Pending => unreachable!("every signature is ready"),
    }
}
