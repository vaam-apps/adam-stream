//! The answer form of `application/vnd.another.cose+cbor-seq; v=1` (ADR-0002 of this repository).
//!
//! An answer is written by a gateway in front of a service, and TLS covers it: it is **not signed**. Its body is item 0,
//! an [`AnswerConfig`] map that states what the server chose, followed by the service's own items, byte for byte.
//!
//! Item 0 is a deterministic CBOR map with the labels of [`StreamConfig`](crate::StreamConfig) that describe a choice:
//!
//! | Label | Name | On an answer |
//! |---|---|---|
//! | 2 | `kind` | required: 1 `bytes`, the body is one CBOR item; 2 `events`, the body is a CBOR sequence |
//! | 4 | `keys` | 1 `cmp+cstack`; absent: named keys |
//! | 5, 6 | `dict_id`, `dict_version` | the dictionary the keys come from; together, and only with `keys` |
//!
//! `chunk` (1) and `mode` (3) have no meaning on an answer: an encoder never writes them, a decoder ignores them, as it
//! ignores `accept_keys`, `accept_dicts`, `act_as` (9) and every unknown label. `act_as` is request-only: an answer never
//! carries it, and one that does is read as if label 9 were absent, whatever its value. An answer is not chunked and has no signing mode.

use ciborium::Value;

use crate::cbor::{Next, as_int, encode, int, next_item, text};
use crate::config::{Dict, Keys, Kind, L_DICT_ID, L_DICT_VERSION, L_KEYS, L_KIND, dict_id, uint};
use crate::error::Error;

/// The longest item 0 of an answer a decoder reads, in bytes. A legitimate one is under 100.
pub const MAX_ANSWER_CONFIG: usize = 1024;

const COMPACT_SEQ: &str = "application/vnd.cratestack.compact+cbor-seq";
const CBOR: &str = "application/cbor";
const CBOR_SEQ: &str = "application/cbor-seq";

/// What a server chose: item 0 of an answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnswerConfig {
    /// [`Kind::Bytes`]: the body is one CBOR item. [`Kind::Events`]: it is a CBOR sequence.
    pub kind: Kind,
    /// The key encoding of the body; `None`: named keys.
    pub keys: Option<Keys>,
    /// The compact-key dictionary the keys come from. It is written only with `keys`; a decoder refuses one without.
    pub dict: Option<Dict>,
}

impl AnswerConfig {
    /// Named keys: `application/cbor` for one item, `application/cbor-seq` for a sequence.
    #[must_use]
    pub const fn named(kind: Kind) -> Self {
        Self {
            kind,
            keys: None,
            dict: None,
        }
    }

    /// Compact keys, from a dictionary or not.
    #[must_use]
    pub const fn compact(kind: Kind, dict: Option<Dict>) -> Self {
        Self {
            kind,
            keys: Some(Keys::Compact),
            dict,
        }
    }

    /// The content type of the service's body that this choice describes: what the service behind a gateway returned.
    ///
    /// | `keys` | one item | a sequence |
    /// |---|---|---|
    /// | `cmp+cstack` | `application/vnd.cratestack.compact+cbor` | `application/vnd.cratestack.compact+cbor-seq` |
    /// | none | `application/cbor` | `application/cbor-seq` |
    #[must_use]
    pub const fn inner_content_type(&self) -> &'static str {
        match (self.keys, self.kind) {
            (Some(k), Kind::Bytes) => k.inner_content_type(),
            (Some(_), Kind::Events) => COMPACT_SEQ,
            (None, Kind::Bytes) => CBOR,
            (None, Kind::Events) => CBOR_SEQ,
        }
    }

    /// The choice a service's content type implies, with no dictionary. `None` for a type outside the four of
    /// [`inner_content_type`](Self::inner_content_type). Case and parameters are ignored.
    #[must_use]
    pub fn from_inner_content_type(content_type: &str) -> Option<Self> {
        let essence = content_type.split(';').next().unwrap_or("").trim();
        let is = |t: &str| essence.eq_ignore_ascii_case(t);
        if is(CBOR) {
            Some(Self::named(Kind::Bytes))
        } else if is(CBOR_SEQ) {
            Some(Self::named(Kind::Events))
        } else if is(COMPACT_SEQ) {
            Some(Self::compact(Kind::Events, None))
        } else {
            Keys::from_inner_content_type(essence).map(|_| Self::compact(Kind::Bytes, None))
        }
    }

    /// The map as a CBOR value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut m = vec![(int(L_KIND), int(self.kind.wire()))];
        if let Some(k) = self.keys {
            m.push((int(L_KEYS), int(k.wire())));
            if let Some(d) = &self.dict {
                m.push((int(L_DICT_ID), text(&d.id)));
                m.push((
                    int(L_DICT_VERSION),
                    int(i64::try_from(d.version).unwrap_or(i64::MAX)),
                ));
            }
        }
        Value::Map(m)
    }

    /// The deterministic encoding: item 0 of an answer.
    ///
    /// # Panics
    /// Never in practice: every value is the profile's.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.to_value()).expect("answer config")
    }

    /// Read a choice from its CBOR value. Labels other than 2, 4, 5 and 6 are ignored, whatever their value.
    ///
    /// # Errors
    /// [`Error::Malformed`]: not a map, `kind` missing, a known label with a bad value, a dictionary without `keys` or
    /// half given.
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let Value::Map(entries) = v else {
            return Err(Error::Malformed);
        };
        let (mut kind, mut keys, mut id, mut version) = (None, None, None, None);
        for (label, x) in entries {
            let Some(label) = as_int(label) else { continue };
            match label {
                L_KIND => {
                    kind = Some(
                        as_int(x)
                            .and_then(Kind::from_wire)
                            .ok_or(Error::Malformed)?,
                    );
                }
                L_KEYS => {
                    keys = Some(
                        as_int(x)
                            .and_then(Keys::from_wire)
                            .ok_or(Error::Malformed)?,
                    );
                }
                L_DICT_ID => id = Some(dict_id(x).ok_or(Error::Malformed)?),
                L_DICT_VERSION => version = Some(uint(x).ok_or(Error::Malformed)?),
                _ => {}
            }
        }
        let dict = match (id, version) {
            (Some(id), Some(version)) if keys.is_some() => Some(Dict { id, version }),
            (None, None) => None,
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            kind: kind.ok_or(Error::Malformed)?,
            keys,
            dict,
        })
    }
}

/// The bytes a gateway writes first: item 0. Then it streams the service's items unchanged; this crate never sees them.
/// The `Content-Type` is [`MediaType`](crate::MediaType)'s `Display`.
#[must_use]
pub fn encode_answer_head(choice: &AnswerConfig) -> Vec<u8> {
    choice.encode()
}

/// What one [`AnswerDecoder::push`] gives back.
#[derive(Debug, PartialEq, Eq)]
pub struct Pushed<'a> {
    /// The choice, on the one push that completed item 0; `None` before and after.
    pub choice: Option<AnswerConfig>,
    /// The service's bytes in this push, unchanged: all of them once item 0 is read, none before.
    pub body: &'a [u8],
}

enum State {
    Head,
    Body,
    Failed(Error),
}

/// The incremental reader of an answer: feed it the bytes as they arrive.
///
/// It buffers only item 0, at most [`MAX_ANSWER_CONFIG`] + 1 bytes, and hands every later byte back as a slice of what the
/// caller pushed.
pub struct AnswerDecoder {
    buf: Vec<u8>,
    state: State,
    choice: Option<AnswerConfig>,
}

impl Default for AnswerDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl AnswerDecoder {
    /// A decoder at the start of an answer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            buf: Vec::new(),
            state: State::Head,
            choice: None,
        }
    }

    /// The choice, once item 0 is complete.
    #[must_use]
    pub const fn choice(&self) -> Option<&AnswerConfig> {
        self.choice.as_ref()
    }

    /// Take the next bytes of the answer. After an error every call returns the same error.
    ///
    /// # Errors
    /// [`Error::Malformed`]: item 0 is not a deterministic CBOR map of the profile, or holds a bad value.
    /// [`Error::Oversize`]: item 0 is longer than [`MAX_ANSWER_CONFIG`]. The verdict depends on the first
    /// `MAX_ANSWER_CONFIG + 1` bytes only, not on how the bytes are split.
    pub fn push<'a>(&mut self, data: &'a [u8]) -> Result<Pushed<'a>, Error> {
        match self.state {
            State::Failed(e) => return Err(e),
            State::Body => {
                return Ok(Pushed {
                    choice: None,
                    body: data,
                });
            }
            State::Head => {}
        }
        let prior = self.buf.len();
        let take = data.len().min(MAX_ANSWER_CONFIG + 1 - prior);
        self.buf.extend_from_slice(&data[..take]);
        let verdict = match next_item(&self.buf) {
            Next::Item(_, used) if used > MAX_ANSWER_CONFIG => Err(Error::Oversize),
            Next::Item(v, used) => AnswerConfig::from_value(&v).map(|c| Some((c, used))),
            Next::Short if self.buf.len() > MAX_ANSWER_CONFIG => Err(Error::Oversize),
            Next::Short => Ok(None),
            Next::Malformed => Err(Error::Malformed),
        };
        match verdict {
            Err(e) => {
                self.state = State::Failed(e);
                self.buf = Vec::new();
                Err(e)
            }
            Ok(None) => Ok(Pushed {
                choice: None,
                body: &[],
            }),
            Ok(Some((choice, used))) => {
                // item 0 was not complete before this push, so its end lies inside `data`
                let rest = &data[used - prior..];
                self.state = State::Body;
                self.buf = Vec::new();
                self.choice = Some(choice.clone());
                Ok(Pushed {
                    choice: Some(choice),
                    body: rest,
                })
            }
        }
    }

    /// The body has ended. The service's items are not checked: they are its own.
    ///
    /// # Errors
    /// [`Error::Truncated`]: item 0 never completed, so the answer has none. The error that an earlier `push` returned,
    /// if there was one.
    pub fn finish(self) -> Result<AnswerConfig, Error> {
        match self.state {
            State::Failed(e) => Err(e),
            State::Head => Err(Error::Truncated),
            State::Body => self.choice.ok_or(Error::Truncated),
        }
    }
}
