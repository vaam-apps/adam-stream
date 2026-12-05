//! Why a stream was refused. An error carries a class and never the bytes it refused.

/// What a caller may decide from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The stream is wrong: not the profile, not signed by this key, cut, reordered.
    Refused,
    /// The stream is over a limit.
    TooLarge,
}

/// The reasons of ADR-0034 B10, with the vectors' names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
    /// Not the deterministic encoding the profile requires, or the wrong shape.
    #[error("malformed")]
    Malformed,
    /// Outside its time window.
    #[error("expired")]
    Expired,
    /// A signature or the body's digest does not verify.
    #[error("bad_signature")]
    BadSignature,
    /// The two copies of the header differ.
    #[error("mismatch")]
    Mismatch,
    /// The stream ended before its final chunk.
    #[error("truncated")]
    Truncated,
    /// A chunk index is not the next one.
    #[error("out_of_order")]
    OutOfOrder,
    /// An item is over the chunk size.
    #[error("oversize")]
    Oversize,
    /// The stream is over the limit.
    #[error("too_large")]
    TooLarge,
    /// The `Content-Type` is not this media type or not its version 1. A verifier answers 415.
    #[error("unsupported_media_type")]
    UnsupportedMediaType,
    /// Item 0 is not the configuration the header's protected header hashes.
    #[error("config_mismatch")]
    ConfigMismatch,
    /// A stream has no item 0: its first item is the header.
    #[error("missing_config")]
    MissingConfig,
}

impl Error {
    /// The label of the vectors, the logs and the metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Expired => "expired",
            Self::BadSignature => "bad_signature",
            Self::Mismatch => "mismatch",
            Self::Truncated => "truncated",
            Self::OutOfOrder => "out_of_order",
            Self::Oversize => "oversize",
            Self::TooLarge => "too_large",
            Self::UnsupportedMediaType => "unsupported_media_type",
            Self::ConfigMismatch => "config_mismatch",
            Self::MissingConfig => "missing_config",
        }
    }

    /// The class.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::TooLarge | Self::Oversize => Class::TooLarge,
            _ => Class::Refused,
        }
    }
}
