//! The media type of both body forms, a stream and a single message: `application/vnd.another.cose+cbor-seq; v=1`.
//!
//! The only parameter is `v`. Everything the old media type carried (chunk size, kind, mode, keys) is in the signed
//! [`StreamConfig`](crate::StreamConfig). A verifier answers 415 on any [`MediaTypeError`].

use std::fmt;

use crate::decode::MEDIA_TYPE;

/// What the media type of a body is wrong with. Every one is a 415 for a verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MediaTypeError {
    /// The type is not [`MEDIA_TYPE`].
    #[error("not the stream media type")]
    WrongType,
    /// A parameter is not `name=value`, or a quoted value never ends.
    #[error("malformed parameter")]
    Syntax,
    /// `v` is missing.
    #[error("missing parameter `{0}`")]
    Missing(&'static str),
    /// `v` appears twice.
    #[error("duplicate parameter `{0}`")]
    Duplicate(&'static str),
    /// `v` is a number other than 1.
    #[error("unsupported version")]
    UnsupportedVersion,
    /// `v` is not a number.
    #[error("unknown value for parameter `{0}`")]
    InvalidValue(&'static str),
}

/// The media type of a body. Version 1 is the only one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct MediaType;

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

impl MediaType {
    /// Parse a `Content-Type`. The type and the parameter name are case-insensitive; space around `;` and `=` is allowed;
    /// the value may be quoted; a parameter name other than `v` is ignored.
    ///
    /// # Errors
    /// A [`MediaTypeError`]: the wrong type, a malformed or duplicated parameter, `v` missing, or `v` other than 1.
    pub fn parse(s: &str) -> Result<Self, MediaTypeError> {
        let parts = segments(s)?;
        if !parts[0].trim().eq_ignore_ascii_case(MEDIA_TYPE) {
            return Err(MediaTypeError::WrongType);
        }
        let mut v: Option<String> = None;
        for part in &parts[1..] {
            if part.trim().is_empty() {
                continue;
            }
            let (name, value) = part.split_once('=').ok_or(MediaTypeError::Syntax)?;
            let value = unquote(value.trim())?;
            if name.trim().eq_ignore_ascii_case("v") && v.replace(value).is_some() {
                return Err(MediaTypeError::Duplicate("v"));
            }
        }
        match v.ok_or(MediaTypeError::Missing("v"))?.as_str() {
            "1" => Ok(Self),
            s if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
                Err(MediaTypeError::UnsupportedVersion)
            }
            _ => Err(MediaTypeError::InvalidValue("v")),
        }
    }
}

impl fmt::Display for MediaType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{MEDIA_TYPE}; v=1")
    }
}

impl std::str::FromStr for MediaType {
    type Err = MediaTypeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
