//! [`StreamConfig`]: what used to travel as media-type parameters, now a signed item of the stream.
//!
//! It is a deterministic CBOR map with small integer labels:
//!
//! | Label | Name | Value | Required |
//! |---|---|---|---|
//! | 1 | `chunk` | uint, not zero: the chunk size of a stream; the longest body of a single message | yes |
//! | 2 | `kind` | uint: 1 `bytes`, 2 `events` | yes |
//! | 3 | `mode` | uint: 1 `single` (the single-message form), 2 `sig` (the stream form) | yes |
//! | 4 | `keys` | uint: 1 `cmp+cstack` ([`Keys::Compact`]); absent: named keys | no |
//! | 5 | `dict_id` | text, 1 to 64 bytes: the compact-key dictionary the keys come from | with 6 |
//! | 6 | `dict_version` | uint: the dictionary's version | with 5 |
//! | 7 | `accept_keys` | array of at most 16 uints: the key encodings the sender accepts back, most wanted first | no |
//! | 8 | `accept_dicts` | array of at most 16 `[text id, uint version]`: the dictionaries the sender accepts back | no |
//! | 9 | `act_as` | text, 1 to 64 bytes of `A-Za-z0-9_-`: the account the sender acts for; absent: the sender acts for itself | no |
//!
//! On a request, labels 4 to 6 say what the body uses, labels 7 and 8 say what the sender supports and label 9 names
//! the account the sender acts for. Item 0 is signed, so the signature covers `act_as` (ADR-0005 of this repository).
//! `act_as` is request-only, like labels 7 and 8: a server's answer config ([`AnswerConfig`](crate::AnswerConfig))
//! never carries it, its encoder cannot write it and its decoder ignores label 9. On an answer, labels
//! 4 to 6 say what was chosen. Unknown labels are ignored. A known label with a bad value is an error, except an unknown
//! *entry* of `accept_keys`, which is dropped: a newer sender may list encodings an older receiver does not know. Labels 5
//! and 6 need `keys` (the dictionary is of compact keys), and come together.

use ciborium::Value;

use crate::cbor::{as_int, encode, int, strict, text};
use crate::decode::Mode;
use crate::error::Error;

/// Label of `chunk`.
pub const L_CHUNK: i64 = 1;
/// Label of `kind`.
pub const L_KIND: i64 = 2;
/// Label of `mode`.
pub const L_MODE: i64 = 3;
/// Label of `keys`.
pub const L_KEYS: i64 = 4;
/// Label of `dict_id`.
pub const L_DICT_ID: i64 = 5;
/// Label of `dict_version`.
pub const L_DICT_VERSION: i64 = 6;
/// Label of `accept_keys`.
pub const L_ACCEPT_KEYS: i64 = 7;
/// Label of `accept_dicts`.
pub const L_ACCEPT_DICTS: i64 = 8;

const MAX_LIST: usize = 16;
/// Label of `act_as`.
pub const L_ACT_AS: i64 = 9;

const MAX_DICT_ID: usize = 64;
/// The longest `act_as`, in bytes.
pub const MAX_ACT_AS: usize = 64;

/// What the signed bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A byte body: every chunk but the last is exactly one chunk long.
    Bytes,
    /// A sequence of events: a chunk may be shorter.
    Events,
}

impl Kind {
    /// The name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Events => "events",
        }
    }

    pub(crate) const fn wire(self) -> i64 {
        match self {
            Self::Bytes => 1,
            Self::Events => 2,
        }
    }

    pub(crate) const fn from_wire(v: i64) -> Option<Self> {
        match v {
            1 => Some(Self::Bytes),
            2 => Some(Self::Events),
            _ => None,
        }
    }
}

/// How the map keys of the signed bytes are encoded. No `Keys` means named keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keys {
    /// `cmp+cstack`: CrateStack's compact field keys.
    Compact,
}

impl Keys {
    /// The name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "cmp+cstack",
        }
    }

    /// The inner content type of the signed bytes with these keys (the `-6` claim, which the service behind receives).
    #[must_use]
    pub const fn inner_content_type(self) -> &'static str {
        match self {
            Self::Compact => "application/vnd.cratestack.compact+cbor",
        }
    }

    /// The keys an inner content type implies. `Some` for a compact type; `None` for any other, which is named keys
    /// (`application/cbor`) or a type this crate does not describe. Case and parameters of the type are ignored.
    #[must_use]
    pub fn from_inner_content_type(content_type: &str) -> Option<Self> {
        let essence = content_type.split(';').next().unwrap_or("").trim();
        essence
            .eq_ignore_ascii_case(Self::Compact.inner_content_type())
            .then_some(Self::Compact)
    }

    pub(crate) const fn wire(self) -> i64 {
        match self {
            Self::Compact => 1,
        }
    }

    pub(crate) const fn from_wire(v: i64) -> Option<Self> {
        match v {
            1 => Some(Self::Compact),
            _ => None,
        }
    }
}

/// A compact-key dictionary: its id and one version of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dict {
    /// The id, 1 to 64 bytes.
    pub id: String,
    /// The version.
    pub version: u64,
}

/// The configuration of a stream or of a single message. See the module for the labels.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StreamConfig {
    /// The chunk size of a stream, bytes, not zero. For a single message, the longest body.
    pub chunk: usize,
    /// What the signed bytes are.
    pub kind: Kind,
    /// The form: [`Mode::Sig`] for a stream, [`Mode::Single`] for a single message. The encoders set it; a decoder
    /// refuses a form whose config names the other one.
    pub mode: Mode,
    /// The key encoding of the signed bytes; `None`: named keys, `application/cbor`.
    pub keys: Option<Keys>,
    /// The compact-key dictionary the keys come from. Needs `keys`.
    pub dict: Option<Dict>,
    /// A request: the key encodings the sender accepts back.
    pub accept_keys: Vec<Keys>,
    /// A request: the dictionaries the sender accepts back.
    pub accept_dicts: Vec<Dict>,
    /// A request: the account the sender acts for, 1 to 64 bytes of `A-Za-z0-9_-`. `None`: the sender acts for itself.
    /// It is signed with the rest of the config. An answer never carries it.
    pub act_as: Option<String>,
}

pub(crate) fn uint(v: &Value) -> Option<u64> {
    as_int(v).and_then(|i| u64::try_from(i).ok())
}

pub(crate) fn dict_id(v: &Value) -> Option<String> {
    match v {
        Value::Text(t) if (1..=MAX_DICT_ID).contains(&t.len()) => Some(t.clone()),
        _ => None,
    }
}

/// Whether `id` is an account id for `act_as`: 1 to 64 bytes, each one of `A-Za-z0-9_-`.
#[must_use]
pub fn is_account_id(id: &str) -> bool {
    (1..=MAX_ACT_AS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn act_as_of(v: &Value) -> Option<String> {
    match v {
        Value::Text(t) if is_account_id(t) => Some(t.clone()),
        _ => None,
    }
}

impl StreamConfig {
    /// A stream of byte chunks of `chunk` bytes with named keys and no negotiation.
    #[must_use]
    pub const fn new(chunk: usize) -> Self {
        Self {
            chunk,
            kind: Kind::Bytes,
            mode: Mode::Sig,
            keys: None,
            dict: None,
            accept_keys: Vec::new(),
            accept_dicts: Vec::new(),
            act_as: None,
        }
    }

    /// The same config acting for the account `id`.
    ///
    /// # Errors
    /// [`Error::Malformed`]: `id` is empty, over 64 bytes, or has a byte outside `A-Za-z0-9_-`.
    pub fn with_act_as(mut self, id: &str) -> Result<Self, Error> {
        if !is_account_id(id) {
            return Err(Error::Malformed);
        }
        self.act_as = Some(id.to_owned());
        Ok(self)
    }

    /// The map as a CBOR value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut m = vec![
            (
                int(L_CHUNK),
                int(i64::try_from(self.chunk).unwrap_or(i64::MAX)),
            ),
            (int(L_KIND), int(self.kind.wire())),
            (
                int(L_MODE),
                int(match self.mode {
                    Mode::Single => 1,
                    Mode::Sig => 2,
                }),
            ),
        ];
        if let Some(k) = self.keys {
            m.push((int(L_KEYS), int(k.wire())));
        }
        if let Some(d) = &self.dict {
            m.push((int(L_DICT_ID), text(&d.id)));
            m.push((
                int(L_DICT_VERSION),
                int(i64::try_from(d.version).unwrap_or(i64::MAX)),
            ));
        }
        if !self.accept_keys.is_empty() {
            let a = self.accept_keys.iter().map(|k| int(k.wire())).collect();
            m.push((int(L_ACCEPT_KEYS), Value::Array(a)));
        }
        if !self.accept_dicts.is_empty() {
            let a = self
                .accept_dicts
                .iter()
                .map(|d| {
                    Value::Array(vec![
                        text(&d.id),
                        int(i64::try_from(d.version).unwrap_or(i64::MAX)),
                    ])
                })
                .collect();
            m.push((int(L_ACCEPT_DICTS), Value::Array(a)));
        }
        if let Some(a) = &self.act_as {
            m.push((int(L_ACT_AS), text(a)));
        }
        Value::Map(m)
    }

    /// The deterministic encoding: item 0 of a stream.
    ///
    /// # Panics
    /// Never in practice: every value is the profile's.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode(&self.to_value()).expect("config")
    }

    /// Read a config from its CBOR value.
    ///
    /// # Errors
    /// [`Error::Malformed`]: not a map, a required label missing, a known label with a bad value, a dictionary without
    /// `keys` or half given.
    pub fn from_value(v: &Value) -> Result<Self, Error> {
        let Value::Map(entries) = v else {
            return Err(Error::Malformed);
        };
        let (mut chunk, mut kind, mut mode, mut keys) = (None, None, None, None);
        let (mut id, mut version) = (None, None);
        let (mut accept_keys, mut accept_dicts) = (Vec::new(), Vec::new());
        let mut act_as = None;
        for (label, x) in entries {
            // a label that is not an integer is unknown, like any other the profile does not name
            let Some(label) = as_int(label) else { continue };
            match label {
                L_CHUNK => {
                    chunk = Some(
                        uint(x)
                            .filter(|c| *c > 0)
                            .and_then(|c| usize::try_from(c).ok())
                            .ok_or(Error::Malformed)?,
                    );
                }
                L_KIND => {
                    kind = Some(
                        as_int(x)
                            .and_then(Kind::from_wire)
                            .ok_or(Error::Malformed)?,
                    )
                }
                L_MODE => {
                    mode = Some(match as_int(x) {
                        Some(1) => Mode::Single,
                        Some(2) => Mode::Sig,
                        _ => return Err(Error::Malformed),
                    });
                }
                L_KEYS => {
                    keys = Some(
                        as_int(x)
                            .and_then(Keys::from_wire)
                            .ok_or(Error::Malformed)?,
                    )
                }
                L_DICT_ID => id = Some(dict_id(x).ok_or(Error::Malformed)?),
                L_DICT_VERSION => version = Some(uint(x).ok_or(Error::Malformed)?),
                L_ACCEPT_KEYS => {
                    let Value::Array(a) = x else {
                        return Err(Error::Malformed);
                    };
                    if a.len() > MAX_LIST {
                        return Err(Error::Malformed);
                    }
                    for e in a {
                        // an unknown entry is dropped; a non-integer is not a key encoding of any version
                        let n = as_int(e).ok_or(Error::Malformed)?;
                        accept_keys.extend(Keys::from_wire(n));
                    }
                }
                L_ACCEPT_DICTS => {
                    let Value::Array(a) = x else {
                        return Err(Error::Malformed);
                    };
                    if a.len() > MAX_LIST {
                        return Err(Error::Malformed);
                    }
                    for e in a {
                        let [i, ver] = &e.as_array().ok_or(Error::Malformed)?[..] else {
                            return Err(Error::Malformed);
                        };
                        accept_dicts.push(Dict {
                            id: dict_id(i).ok_or(Error::Malformed)?,
                            version: uint(ver).ok_or(Error::Malformed)?,
                        });
                    }
                }
                L_ACT_AS => act_as = Some(act_as_of(x).ok_or(Error::Malformed)?),
                _ => {}
            }
        }
        let dict = match (id, version) {
            (Some(id), Some(version)) if keys.is_some() => Some(Dict { id, version }),
            (None, None) => None,
            _ => return Err(Error::Malformed),
        };
        Ok(Self {
            chunk: chunk.ok_or(Error::Malformed)?,
            kind: kind.ok_or(Error::Malformed)?,
            mode: mode.ok_or(Error::Malformed)?,
            keys,
            dict,
            accept_keys,
            accept_dicts,
            act_as,
        })
    }

    /// Read a config from its bytes, which must be their own deterministic encoding.
    ///
    /// # Errors
    /// [`Error::Malformed`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        Self::from_value(&strict(bytes).ok_or(Error::Malformed)?)
    }
}
