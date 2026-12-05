//! The incremental verifier of the signed stream, `application/vnd.another.cose+cbor-seq; v=1`: item 0 is the
//! [`StreamConfig`] map, item 1 is the header (a `COSE_Sign1` whose protected header is
//! `{1: alg, 4: kid, -70000: -16, -70001: SHA-256(item 0)}`), then chunks `[idx, final, data, sig]`.
//!
//! Every chunk's signature is chained to the one before and starts from the hash of item 1, so it covers item 0 through
//! the header's protected header. [`StreamBody`] returns only chunks that verified, and the proxy aborts the upstream
//! request on any error, so the service behind never sees an unverified byte.
//!
//! The single-message form, which has no item 0, is in [`crate::message`]; [`crate::Incoming`] tells the two apart.

use ciborium::Value;

use crate::cbor::{Next, as_int, bytes, encode, get, next_item, strict, text};
use crate::config::{Kind, StreamConfig};
use crate::error::Error;
use crate::key::{Key, sha256, to_be_signed};
use crate::media_type::MediaType;

/// The media type's base, the same for the stream and the single message. The one parameter is `v=1`.
pub const MEDIA_TYPE: &str = "application/vnd.another.cose+cbor-seq";
/// The longest `Stream-Header` a verifier decodes (base64url characters): item 0 and item 1.
pub const MAX_HEADER_B64: usize = 4096;
/// The protected-header label of the hash algorithm of the chunk chain: `-16`, SHA-256.
pub const LABEL_CHAIN_HASH: i64 = -70000;
/// The protected-header label of a stream header that holds the SHA-256 of item 0 (a byte string of 32 bytes).
pub const LABEL_CONFIG_HASH: i64 = -70001;
/// The algorithm a stream is signed with, named by the protected header's `alg` and the media type's `alg=` (ADR-0034 B10,
/// ADR-0072). The key's own type must agree: the message never chooses the algorithm a key verifies with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    /// Ed25519, COSE `-19`.
    Ed25519,
    /// ECDSA over P-256 with SHA-256, fully specified as ESP256, COSE `-9` (RFC 9864, *verified 2026-12-02*,
    /// <https://www.rfc-editor.org/rfc/rfc9864.txt>). The signature is the fixed 64-byte `r || s`.
    Esp256,
}

impl Alg {
    /// The COSE algorithm value.
    #[must_use]
    pub const fn cose(self) -> i64 {
        match self {
            Self::Ed25519 => -19,
            Self::Esp256 => -9,
        }
    }

    /// The algorithm a COSE value names, if a stream may use it.
    #[must_use]
    pub const fn from_cose(value: i64) -> Option<Self> {
        match value {
            -19 => Some(Self::Ed25519),
            -9 => Some(Self::Esp256),
            _ => None,
        }
    }
}

/// The key id's length: the first 8 bytes of the SHA-256 of the leaf's DER.
pub const KID_LEN: usize = 8;

/// How the stream is signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The single-message form: one `COSE_Sign1` with the body attached.
    Single,
    /// The stream form: one signature per chunk, chained.
    Sig,
}

/// The header item as it arrived, before its key is known: item 0 and item 1.
#[derive(Debug)]
pub struct HeaderItem {
    /// Item 1's exact bytes.
    pub raw: Vec<u8>,
    /// Item 0's exact bytes.
    pub config_raw: Vec<u8>,
    /// Item 0, read.
    pub config: StreamConfig,
    /// The key id.
    pub kid: Vec<u8>,
    /// The algorithm the header names. [`HeaderItem::verify`] checks that the key's type agrees.
    pub alg: Alg,
    prot: Vec<u8>,
    payload: Vec<u8>,
    sig: Vec<u8>,
}

/// The parts of a `COSE_Sign1` both forms share.
pub(crate) struct Parts {
    pub prot: Vec<u8>,
    pub p: Value,
    pub payload: Vec<u8>,
    pub sig: Vec<u8>,
    pub alg: Alg,
    pub kid: Vec<u8>,
}

/// A `COSE_Sign1` whose protected header has exactly the labels `1`, `4`, `-70000` and `extra`.
pub(crate) fn cose_parts(item: &Value, extra: &[i64]) -> Result<Parts, Error> {
    let Value::Array(a) = item else {
        return Err(Error::Malformed);
    };
    let [
        Value::Bytes(prot),
        Value::Map(un),
        Value::Bytes(payload),
        Value::Bytes(sig),
    ] = &a[..]
    else {
        return Err(Error::Malformed);
    };
    if !un.is_empty() || sig.len() != 64 {
        return Err(Error::Malformed);
    }
    let p = strict(prot).ok_or(Error::Malformed)?;
    let Value::Map(entries) = &p else {
        return Err(Error::Malformed);
    };
    let mut labels: Vec<i64> = entries
        .iter()
        .map(|(k, _)| as_int(k).unwrap_or(0))
        .collect();
    labels.sort_unstable();
    let mut want = vec![LABEL_CHAIN_HASH, 1, 4];
    want.extend(extra);
    want.sort_unstable();
    if labels != want || get(&p, LABEL_CHAIN_HASH).and_then(as_int) != Some(-16) {
        return Err(Error::Malformed);
    }
    let alg = get(&p, 1)
        .and_then(as_int)
        .and_then(Alg::from_cose)
        .ok_or(Error::Malformed)?;
    let Some(Value::Bytes(kid)) = get(&p, 4) else {
        return Err(Error::Malformed);
    };
    if kid.len() != KID_LEN {
        return Err(Error::Malformed);
    }
    Ok(Parts {
        prot: prot.clone(),
        payload: payload.clone(),
        sig: sig.clone(),
        alg,
        kid: kid.clone(),
        p,
    })
}

impl HeaderItem {
    /// Structure only. `declared` is the `Stream-Header`'s decoded bytes: item 0, then item 1, nothing else.
    ///
    /// # Errors
    /// [`Error::MissingConfig`] when the first item is the header, [`Error::Malformed`], or
    /// [`Error::ConfigMismatch`] when item 0 is not the one the protected header hashes.
    pub fn parse(declared: &[u8]) -> Result<Self, Error> {
        let Next::Item(first, used0) = next_item(declared) else {
            return Err(Error::Malformed);
        };
        let config = match first {
            Value::Map(_) => StreamConfig::from_value(&first)?,
            Value::Array(_) => return Err(Error::MissingConfig),
            _ => return Err(Error::Malformed),
        };
        let Next::Item(second, used1) = next_item(&declared[used0..]) else {
            return Err(Error::Malformed);
        };
        if used0 + used1 != declared.len() {
            return Err(Error::Malformed);
        }
        let parts = cose_parts(&second, &[LABEL_CONFIG_HASH])?;
        match get(&parts.p, LABEL_CONFIG_HASH) {
            Some(Value::Bytes(h)) if h.len() == 32 => {
                if *h != sha256(&declared[..used0]) {
                    return Err(Error::ConfigMismatch);
                }
            }
            _ => return Err(Error::Malformed),
        }
        Ok(Self {
            raw: declared[used0..].to_vec(),
            config_raw: declared[..used0].to_vec(),
            config,
            kid: parts.kid,
            alg: parts.alg,
            prot: parts.prot,
            payload: parts.payload,
            sig: parts.sig,
        })
    }
}

/// What the request around the body says, which the signed header must agree with.
pub struct Expect<'a> {
    /// The request's `Content-Type`: [`MEDIA_TYPE`] and `v=1`.
    pub media_type: &'a str,
    /// The request's method.
    pub method: &'a str,
    /// The request's path.
    pub path: &'a str,
    /// Now, seconds.
    pub now: i64,
    /// The latest `exp` a verifier accepts, as seconds from now.
    pub max_lifetime: i64,
    /// The most bytes a stream or a message may carry.
    pub max_total: u64,
}

/// A verified header: the claims a verifier uses.
#[derive(Clone, Debug)]
pub struct StreamHeader {
    /// The mode: always [`Mode::Sig`] for a stream.
    pub mode: Mode,
    /// Expiry, seconds. Also the replay claim's lifetime.
    pub exp: i64,
    /// The header's nonce, for the replay claim.
    pub nonce: Vec<u8>,
    /// The inner content type: what the signed bytes are (`-6`), which the upstream receives as `Content-Type`.
    pub content_type: String,
    /// The chunk size.
    pub chunk: u64,
    /// What the signed bytes are.
    pub kind: Kind,
    /// Item 0, which the header's signature covers.
    pub config: StreamConfig,
    sid: Vec<u8>,
    config_len: usize,
    head: Vec<u8>,
    header_hash: Vec<u8>,
}

/// The checks both forms share: the media type, then the signed claims against the request. Returns the claims map.
pub(crate) fn check_media_type(expect: &Expect<'_>) -> Result<(), Error> {
    MediaType::parse(expect.media_type)
        .map(|_| ())
        .map_err(|_| Error::UnsupportedMediaType)
}

pub(crate) struct Claims {
    pub exp: i64,
    pub nonce: Vec<u8>,
    pub content_type: String,
    pub sid: Option<Vec<u8>>,
}

pub(crate) fn claim_text(m: &Value, k: i64) -> Option<&str> {
    match get(m, k) {
        Some(Value::Text(t)) => Some(t),
        _ => None,
    }
}

/// The claims of either form against the request. `want_sid`: a stream's header carries a stream id.
pub(crate) fn check_claims(
    m: &Value,
    alg: Alg,
    expect: &Expect<'_>,
    want_sid: bool,
) -> Result<Claims, Error> {
    // the claim that repeats the algorithm must agree with the protected header
    if get(m, -3).and_then(as_int).is_some_and(|a| a != alg.cose()) {
        return Err(Error::Malformed);
    }
    if claim_text(m, -8) != Some(expect.method) || claim_text(m, -9) != Some(expect.path) {
        return Err(Error::Malformed);
    }
    let exp = get(m, 4).and_then(as_int).ok_or(Error::Malformed)?;
    if exp < expect.now || exp > expect.now.saturating_add(expect.max_lifetime) {
        return Err(Error::Expired);
    }
    let Some(Value::Bytes(nonce)) = get(m, 7) else {
        return Err(Error::Malformed);
    };
    let sid = match (want_sid, get(m, -2)) {
        (true, Some(Value::Bytes(sid))) => Some(sid.clone()),
        (false, None) => None,
        _ => return Err(Error::Malformed),
    };
    Ok(Claims {
        exp,
        nonce: nonce.clone(),
        content_type: claim_text(m, -6)
            .unwrap_or("application/octet-stream")
            .to_owned(),
        sid,
    })
}

impl HeaderItem {
    /// Check the media type, the signature under `key` and the claims against the request.
    ///
    /// # Errors
    /// [`Error::UnsupportedMediaType`], [`Error::BadSignature`], [`Error::Malformed`], [`Error::Expired`] or
    /// [`Error::TooLarge`].
    pub fn verify(&self, key: &Key, expect: &Expect<'_>) -> Result<StreamHeader, Error> {
        check_media_type(expect)?;
        // the key's type decides the algorithm; a header that names the other one is malformed, never tried
        if key.alg() != self.alg.cose() {
            return Err(Error::Malformed);
        }
        let tbs = to_be_signed(&self.prot, &[], &self.payload);
        key.verify_raw(&tbs, &self.sig)?;
        if self.config.mode != Mode::Sig {
            return Err(Error::Malformed);
        }
        let m = strict(&self.payload).ok_or(Error::Malformed)?;
        let claims = check_claims(&m, self.alg, expect, true)?;
        let chunk = self.config.chunk as u64;
        if chunk > expect.max_total {
            return Err(Error::TooLarge);
        }
        let mut head = self.config_raw.clone();
        head.extend(&self.raw);
        Ok(StreamHeader {
            mode: self.config.mode,
            exp: claims.exp,
            nonce: claims.nonce,
            content_type: claims.content_type,
            chunk,
            kind: self.config.kind,
            config: self.config.clone(),
            sid: claims.sid.unwrap_or_default(),
            config_len: self.config_raw.len(),
            head,
            header_hash: sha256(&self.raw),
        })
    }
}

/// A stream's body, verified as it arrives.
pub struct StreamBody {
    hdr: StreamHeader,
    key: Key,
    buf: Vec<u8>,
    /// Items of the head seen so far: 0, 1 or 2.
    seen: u8,
    done: bool,
    idx: i64,
    total: u64,
    max_total: u64,
    prev: Vec<u8>,
}

impl StreamBody {
    /// Start. The body's first two items must be the bytes of the `Stream-Header` that `hdr` was verified from.
    #[must_use]
    pub fn new(hdr: StreamHeader, key: Key, max_total: u64) -> Self {
        let prev = hdr.header_hash.clone();
        Self {
            hdr,
            key,
            buf: Vec::new(),
            seen: 0,
            done: false,
            idx: 0,
            total: 0,
            max_total,
            prev,
        }
    }

    /// The header's claims.
    #[must_use]
    pub fn header(&self) -> &StreamHeader {
        &self.hdr
    }

    /// Feed bytes; get back the chunks that verified, in order.
    ///
    /// # Errors
    /// An [`Error`]. After an error the stream is dead.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        // the longest item the stream may hold: a chunk, its signature and the framing
        let limit = usize::try_from(self.hdr.chunk)
            .unwrap_or(usize::MAX)
            .saturating_add(512);
        let cap = limit.max(self.hdr.head.len() + 16);
        loop {
            if self.done {
                return if self.buf.is_empty() {
                    Ok(out)
                } else {
                    Err(Error::Malformed)
                };
            }
            // The verdict on an item may depend only on its first `cap + 1` bytes, never on how much more has arrived:
            // a body cut into small reads and the same body read whole must be refused the same way.
            let window = &self.buf[..self.buf.len().min(cap.saturating_add(1))];
            let (item, used) = match next_item(window) {
                Next::Item(v, used) if used <= cap => (v, used),
                // an item that is complete only past the cap, or has no end within it, is too long whatever its shape
                Next::Item(..) => return Err(Error::Oversize),
                Next::Short if window.len() > cap => return Err(Error::Oversize),
                Next::Short => return Ok(out),
                Next::Malformed => return Err(Error::Malformed),
            };
            match self.seen {
                0 => {
                    // item 0 is the config; the header in its place means the config is missing
                    if !matches!(item, Value::Map(_)) {
                        return Err(if matches!(item, Value::Array(_)) {
                            Error::MissingConfig
                        } else {
                            Error::Malformed
                        });
                    }
                    if self.buf[..used] != self.hdr.head[..self.hdr.config_len] {
                        return Err(Error::Mismatch);
                    }
                    self.seen = 1;
                }
                1 => {
                    // the head travels twice and the two are the same bytes
                    if self.buf[..used] != self.hdr.head[self.hdr.config_len..] {
                        return Err(Error::Mismatch);
                    }
                    self.seen = 2;
                }
                _ => {
                    if let Some(chunk) = self.chunk(&item)? {
                        out.push(chunk);
                    }
                }
            }
            self.buf.drain(..used);
        }
    }

    /// The input ended.
    ///
    /// # Errors
    /// [`Error::Truncated`] when the final chunk never came.
    pub fn finish(&self) -> Result<(), Error> {
        if self.done {
            Ok(())
        } else {
            Err(Error::Truncated)
        }
    }

    fn chunk(&mut self, item: &Value) -> Result<Option<Vec<u8>>, Error> {
        let Value::Array(c) = item else {
            return Err(Error::Malformed);
        };
        let [
            Value::Integer(i),
            Value::Bool(fin),
            Value::Bytes(data),
            Value::Bytes(csig),
        ] = &c[..]
        else {
            return Err(Error::Malformed);
        };
        if as_int(&Value::Integer(*i)) != Some(self.idx) {
            return Err(Error::OutOfOrder);
        }
        let len = data.len() as u64;
        if len > self.hdr.chunk || (self.hdr.kind == Kind::Bytes && !*fin && len != self.hdr.chunk)
        {
            return Err(Error::Malformed);
        }
        self.total += len;
        if self.total > self.max_total {
            return Err(Error::TooLarge);
        }
        let mut pl = self.hdr.sid.clone();
        pl.extend((self.idx as u64).to_be_bytes());
        pl.push(u8::from(*fin));
        pl.extend(&self.prev);
        pl.extend(sha256(data));
        if *fin {
            pl.extend(self.total.to_be_bytes());
        }
        let tbs = encode(&Value::Array(vec![
            text("AnotherStreamChunk/1"),
            bytes(&self.hdr.header_hash),
            bytes(&[]),
            bytes(&pl),
        ]))
        .ok_or(Error::Malformed)?;
        self.key.verify_raw(&tbs, csig)?;
        self.prev = sha256(csig);
        self.idx += 1;
        if *fin {
            self.done = true;
        }
        Ok(Some(data.clone()))
    }
}
