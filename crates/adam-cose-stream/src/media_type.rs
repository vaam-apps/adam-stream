//! The media type of a stream and its parameters: one type that parses them and writes them.
//!
//! `application/vnd.another.cose-stream+cbor-seq; v=1; chunk=1048576; alg=-19; kind=bytes; mode=sig`, and optionally
//! `keys=cmp+cstack`. A verifier answers 415 on any [`MediaTypeError`]; it never guesses.

use std::fmt;

use crate::decode::{Alg, MEDIA_TYPE, Mode};

/// What the media type of a stream is wrong with. Every one is a 415 for a verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MediaTypeError {
    /// The type is not [`MEDIA_TYPE`].
    #[error("not the stream media type")]
    WrongType,
    /// A parameter is not `name=value`, or a quoted value never ends.
    #[error("malformed parameter")]
    Syntax,
    /// A parameter this type requires is missing.
    #[error("missing parameter `{0}`")]
    Missing(&'static str),
    /// A known parameter appears twice.
    #[error("duplicate parameter `{0}`")]
    Duplicate(&'static str),
    /// `v` is not 1.
    #[error("unsupported version")]
    UnsupportedVersion,
    /// A known parameter has a value this crate does not support.
    #[error("unknown value for parameter `{0}`")]
    InvalidValue(&'static str),
}

/// What the signed bytes are, the `kind` parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A byte body: every chunk but the last is exactly one chunk long.
    Bytes,
    /// A sequence of events: a chunk may be shorter.
    Events,
}

impl Kind {
    /// The parameter's value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bytes => "bytes",
            Self::Events => "events",
        }
    }
}

/// How the map keys of the signed bytes are encoded, the `keys` parameter. Absent means named keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keys {
    /// `cmp+cstack`: CrateStack's compact field keys.
    Compact,
}

impl Keys {
    /// The parameter's value.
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
    /// (`application/cbor`) or a type this parameter does not describe. Case and parameters of the type are ignored.
    #[must_use]
    pub fn from_inner_content_type(content_type: &str) -> Option<Self> {
        let essence = content_type.split(';').next().unwrap_or("").trim();
        essence
            .eq_ignore_ascii_case(Self::Compact.inner_content_type())
            .then_some(Self::Compact)
    }
}

/// The parameters of a stream's media type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MediaType {
    /// The chunk size, bytes. Not zero.
    pub chunk: usize,
    /// The signing algorithm (`alg`, a COSE value).
    pub alg: Alg,
    /// What the signed bytes are.
    pub kind: Kind,
    /// How the stream is signed.
    pub mode: Mode,
    /// The key encoding of the signed bytes; `None`: named keys, `application/cbor`.
    pub keys: Option<Keys>,
}

/// Split on `;` outside quotes.
fn segments(s: &str) -> Result<Vec<&str>, MediaTypeError> {
    let (mut out, mut from, mut quoted, mut escaped) = (Vec::new(), 0, false, false);
    for (i, c) in s.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ';' if !quoted => {
                out.push(&s[from..i]);
                from = i + 1;
            }
            _ => {}
        }
    }
    if quoted {
        return Err(MediaTypeError::Syntax);
    }
    out.push(&s[from..]);
    Ok(out)
}

fn unquote(v: &str) -> Result<String, MediaTypeError> {
    let Some(rest) = v.strip_prefix('"') else {
        return Ok(v.to_owned());
    };
    let mut out = String::new();
    let mut chars = rest.chars();
    loop {
        match chars.next() {
            Some('"') => {
                return if chars.next().is_none() {
                    Ok(out)
                } else {
                    Err(MediaTypeError::Syntax)
                };
            }
            Some('\\') => out.push(chars.next().ok_or(MediaTypeError::Syntax)?),
            Some(c) => out.push(c),
            None => return Err(MediaTypeError::Syntax),
        }
    }
}

fn set(slot: &mut Option<String>, name: &'static str, value: String) -> Result<(), MediaTypeError> {
    if slot.replace(value).is_some() {
        return Err(MediaTypeError::Duplicate(name));
    }
    Ok(())
}

impl MediaType {
    /// Parse a `Content-Type`. The type and the parameter names are case-insensitive; space around `;` and `=` is
    /// allowed; values may be quoted; a parameter name this crate does not know is ignored.
    ///
    /// # Errors
    /// A [`MediaTypeError`]: the wrong type, a malformed or duplicated parameter, a missing one, `v` other than 1, or
    /// an unknown value of a known parameter.
    pub fn parse(s: &str) -> Result<Self, MediaTypeError> {
        let parts = segments(s)?;
        if !parts[0].trim().eq_ignore_ascii_case(MEDIA_TYPE) {
            return Err(MediaTypeError::WrongType);
        }
        let (mut v, mut chunk, mut alg, mut kind, mut mode, mut keys) =
            (None, None, None, None, None, None);
        for part in &parts[1..] {
            if part.trim().is_empty() {
                continue;
            }
            let (name, value) = part.split_once('=').ok_or(MediaTypeError::Syntax)?;
            let value = unquote(value.trim())?;
            match name.trim().to_ascii_lowercase().as_str() {
                "v" => set(&mut v, "v", value)?,
                "chunk" => set(&mut chunk, "chunk", value)?,
                "alg" => set(&mut alg, "alg", value)?,
                "kind" => set(&mut kind, "kind", value)?,
                "mode" => set(&mut mode, "mode", value)?,
                "keys" => set(&mut keys, "keys", value)?,
                _ => {}
            }
        }
        match v.ok_or(MediaTypeError::Missing("v"))?.as_str() {
            "1" => {}
            s if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                return Err(MediaTypeError::UnsupportedVersion);
            }
            _ => return Err(MediaTypeError::InvalidValue("v")),
        }
        let chunk = chunk.ok_or(MediaTypeError::Missing("chunk"))?;
        let chunk = Some(chunk)
            .filter(|c| c.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|c| c.parse::<usize>().ok())
            .filter(|c| *c > 0)
            .ok_or(MediaTypeError::InvalidValue("chunk"))?;
        let alg = alg
            .ok_or(MediaTypeError::Missing("alg"))?
            .parse::<i64>()
            .ok()
            .and_then(Alg::from_cose)
            .ok_or(MediaTypeError::InvalidValue("alg"))?;
        let kind = match kind.ok_or(MediaTypeError::Missing("kind"))?.as_str() {
            "bytes" => Kind::Bytes,
            "events" => Kind::Events,
            _ => return Err(MediaTypeError::InvalidValue("kind")),
        };
        let mode = match mode.ok_or(MediaTypeError::Missing("mode"))?.as_str() {
            "single" => Mode::Single,
            "sig" => Mode::Sig,
            _ => return Err(MediaTypeError::InvalidValue("mode")),
        };
        let keys = match keys.as_deref() {
            None => None,
            Some("cmp+cstack") => Some(Keys::Compact),
            Some(_) => return Err(MediaTypeError::InvalidValue("keys")),
        };
        Ok(Self {
            chunk,
            alg,
            kind,
            mode,
            keys,
        })
    }
}

impl fmt::Display for MediaType {
    /// The canonical form: `v; chunk; alg; kind; mode`, then `keys` when present.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = match self.mode {
            Mode::Single => "single",
            Mode::Sig => "sig",
        };
        write!(
            f,
            "{MEDIA_TYPE}; v=1; chunk={}; alg={}; kind={}; mode={mode}",
            self.chunk,
            self.alg.cose(),
            self.kind.as_str()
        )?;
        if let Some(keys) = self.keys {
            write!(f, "; keys={}", keys.as_str())?;
        }
        Ok(())
    }
}

impl std::str::FromStr for MediaType {
    type Err = MediaTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
