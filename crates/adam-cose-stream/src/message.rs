//! The single-message form, for bodies small enough to sign whole (the threshold is the caller's): one `COSE_Sign1` with
//! the body attached as its payload, and no item 0.
//!
//! The protected header is `{1: alg, 4: kid, -70000: -16, -70002: config, -70003: claims}`:
//!
//! - `-70002` holds the [`StreamConfig`] map itself (a CBOR map inside the protected header, so the signature covers it),
//!   with `mode` `single` and `chunk` as the longest body;
//! - `-70003` holds the claims map the stream header carries, without the stream id: `4` expiry, `7` nonce, `-1` version,
//!   `-3` algorithm, `-5` hash, `-6` content type, `-8` method, `-9` path, `-10` role.
//!
//! The signature covers the protected header and the payload (external data is empty), so it binds the method, the path,
//! the expiry, the nonce, the content type, the configuration and the body, as the stream header and the chunk chain do.
//!
//! A receiver tells the forms apart by the first item of the body: a map is a stream (item 0), an array is this form.
//! [`Incoming`] does that.

use std::convert::Infallible;
use std::future::Future;
use std::task::{Context, Poll, Waker};

use ciborium::Value;

use crate::cbor::{bytes, encode as cbor, get, int, strict};
use crate::config::StreamConfig;
use crate::decode::{
    Alg, Expect, HeaderItem, KID_LEN, LABEL_CHAIN_HASH, Mode, StreamHeader, check_claims,
    check_media_type, cose_parts,
};
use crate::encode::Params;
use crate::error::Error;
use crate::key::{Key, to_be_signed};
use crate::media_type::MediaType;

/// The protected-header label of the configuration of a single message.
pub const LABEL_MESSAGE_CONFIG: i64 = -70002;
/// The protected-header label of the claims of a single message.
pub const LABEL_MESSAGE_CLAIMS: i64 = -70003;

/// A signed single message, ready to send.
pub struct EncodedMessage {
    /// The `Content-Type`.
    pub media_type: String,
    /// The body: one `COSE_Sign1`.
    pub body: Vec<u8>,
}

/// Encode `data` as a single message, with a signer that may wait. `sign` is called once. `p.config.chunk` is the longest
/// body a verifier accepts: a longer `data` is written, and refused by the verifier. The `mode` of `p.config` is set to
/// `single`. This crate has no runtime: the future is the caller's to drive.
///
/// # Errors
/// The error `sign` returns.
///
/// # Panics
/// Never in practice: every value is the profile's.
pub async fn encode_message_with<S, Fut, E>(
    mut sign: S,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> Result<EncodedMessage, E>
where
    S: FnMut(Vec<u8>) -> Fut,
    Fut: Future<Output = Result<Vec<u8>, E>>,
{
    let mut config = p.config.clone();
    config.mode = Mode::Single;
    let prot = cbor(&Value::Map(vec![
        (int(1), int(p.alg.cose())),
        (int(4), bytes(&kid)),
        (int(LABEL_CHAIN_HASH), int(-16)),
        (int(LABEL_MESSAGE_CONFIG), config.to_value()),
        (
            int(LABEL_MESSAGE_CLAIMS),
            crate::encode::claims(p, &nonce, None),
        ),
    ]))
    .expect("protected header");
    let sig = sign(to_be_signed(&prot, &[], data)).await?;
    let body = cbor(&Value::Array(vec![
        bytes(&prot),
        Value::Map(Vec::new()),
        bytes(data),
        bytes(&sig),
    ]))
    .expect("message");
    Ok(EncodedMessage {
        media_type: MediaType.to_string(),
        body,
    })
}

/// Encode `data` as a single message with a signer that answers at once: [`encode_message_with`], driven to its end.
///
/// # Panics
/// Never in practice: every value is the profile's.
pub fn encode_message(
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
    kid: [u8; KID_LEN],
    nonce: [u8; 16],
    p: &Params<'_>,
    data: &[u8],
) -> EncodedMessage {
    let future = encode_message_with(
        |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(sign(&m))),
        kid,
        nonce,
        p,
        data,
    );
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(Ok(encoded)) => encoded,
        Poll::Ready(Err(never)) => match never {},
        Poll::Pending => unreachable!("every signature is ready"),
    }
}

/// A single message as it arrived, before its key is known.
#[derive(Debug)]
pub struct MessageItem {
    /// The key id.
    pub kid: Vec<u8>,
    /// The algorithm the message names. [`MessageItem::verify`] checks that the key's type agrees.
    pub alg: Alg,
    /// The configuration in the protected header.
    pub config: StreamConfig,
    prot: Vec<u8>,
    claims: Value,
    payload: Vec<u8>,
    sig: Vec<u8>,
}

/// A verified single message.
#[derive(Clone, Debug)]
pub struct Message {
    /// Expiry, seconds. Also the replay claim's lifetime.
    pub exp: i64,
    /// The nonce, for the replay claim.
    pub nonce: Vec<u8>,
    /// The inner content type of the body.
    pub content_type: String,
    /// The configuration the signature covers.
    pub config: StreamConfig,
    /// The body, verified.
    pub body: Vec<u8>,
}

impl MessageItem {
    /// Structure only: exactly one `COSE_Sign1`, nothing after it.
    ///
    /// # Errors
    /// [`Error::Malformed`].
    pub fn parse(declared: &[u8]) -> Result<Self, Error> {
        let item = strict(declared).ok_or(Error::Malformed)?;
        let parts = cose_parts(&item, &[LABEL_MESSAGE_CONFIG, LABEL_MESSAGE_CLAIMS])?;
        let config =
            StreamConfig::from_value(get(&parts.p, LABEL_MESSAGE_CONFIG).ok_or(Error::Malformed)?)?;
        let claims = get(&parts.p, LABEL_MESSAGE_CLAIMS).ok_or(Error::Malformed)?;
        if !matches!(claims, Value::Map(_)) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            kid: parts.kid,
            alg: parts.alg,
            config,
            prot: parts.prot,
            claims: claims.clone(),
            payload: parts.payload,
            sig: parts.sig,
        })
    }

    /// Check the media type, the signature under `key` and the claims against the request.
    ///
    /// # Errors
    /// [`Error::UnsupportedMediaType`], [`Error::BadSignature`], [`Error::Malformed`], [`Error::Expired`],
    /// [`Error::Oversize`] (the body is over `chunk`) or [`Error::TooLarge`].
    pub fn verify(&self, key: &Key, expect: &Expect<'_>) -> Result<Message, Error> {
        check_media_type(expect)?;
        if key.alg() != self.alg.cose() {
            return Err(Error::Malformed);
        }
        let tbs = to_be_signed(&self.prot, &[], &self.payload);
        key.verify_raw(&tbs, &self.sig)?;
        if self.config.mode != Mode::Single {
            return Err(Error::Malformed);
        }
        let claims = check_claims(&self.claims, self.alg, expect, false)?;
        let len = self.payload.len() as u64;
        if len > expect.max_total {
            return Err(Error::TooLarge);
        }
        if len > self.config.chunk as u64 {
            return Err(Error::Oversize);
        }
        Ok(Message {
            exp: claims.exp,
            nonce: claims.nonce,
            content_type: claims.content_type,
            config: self.config.clone(),
            body: self.payload.clone(),
        })
    }
}

/// The form of a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// Item 0 is a map: the stream.
    Stream,
    /// The first item is an array: the single message.
    Message,
}

impl Form {
    /// The form the first byte of a body names: a CBOR map is a stream, a CBOR array is a single message.
    ///
    /// # Errors
    /// [`Error::Malformed`] for no byte, or any other first item.
    pub fn of(first: &[u8]) -> Result<Self, Error> {
        match first.first().map(|b| b >> 5) {
            Some(5) => Ok(Self::Stream),
            Some(4) => Ok(Self::Message),
            _ => Err(Error::Malformed),
        }
    }
}

/// What a receiver holds once it has read the start of a body, of either form.
#[derive(Debug)]
pub enum Incoming {
    /// A stream's item 0 and header.
    Stream(HeaderItem),
    /// A whole single message.
    Message(MessageItem),
}

/// A verified [`Incoming`].
#[derive(Clone, Debug)]
pub enum Verified {
    /// A stream: feed the rest to a [`StreamBody`](crate::StreamBody).
    Stream(StreamHeader),
    /// A single message, with its body.
    Message(Message),
}

impl Incoming {
    /// Tell the form by the first item and read it. For a stream, `bytes` are item 0 and item 1 (the `Stream-Header`'s
    /// decoded bytes, or the start of the body); for a single message, the whole body.
    ///
    /// # Errors
    /// The errors of [`HeaderItem::parse`] or [`MessageItem::parse`].
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        match Form::of(bytes)? {
            Form::Stream => HeaderItem::parse(bytes).map(Self::Stream),
            Form::Message => MessageItem::parse(bytes).map(Self::Message),
        }
    }

    /// The form.
    #[must_use]
    pub const fn form(&self) -> Form {
        match self {
            Self::Stream(_) => Form::Stream,
            Self::Message(_) => Form::Message,
        }
    }

    /// The key id the item names.
    #[must_use]
    pub fn kid(&self) -> &[u8] {
        match self {
            Self::Stream(h) => &h.kid,
            Self::Message(m) => &m.kid,
        }
    }

    /// Verify under `key` against the request.
    ///
    /// # Errors
    /// The errors of [`HeaderItem::verify`] or [`MessageItem::verify`].
    pub fn verify(&self, key: &Key, expect: &Expect<'_>) -> Result<Verified, Error> {
        match self {
            Self::Stream(h) => h.verify(key, expect).map(Verified::Stream),
            Self::Message(m) => m.verify(key, expect).map(Verified::Message),
        }
    }
}
