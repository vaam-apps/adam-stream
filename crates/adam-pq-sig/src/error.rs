//! Why a key or a signature was refused. An error carries a class and never the bytes it refused.

/// What a caller may decide from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The input is wrong: a key or signature of the wrong size, or a signature that does not verify.
    Refused,
    /// The signer failed. Retrying with the same key may succeed; the input was not at fault.
    Internal,
}

/// The reasons, with the vectors' names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Error {
    /// A key of the wrong size, an `ECPrivateKey` that is not the draft's exact form, a point that does not start with
    /// `0x04`, or a key the provider rejects.
    #[error("bad_key")]
    BadKey,
    /// A signature whose length is outside the algorithm's range.
    #[error("bad_signature_length")]
    BadSignatureLength,
    /// At least one of the two signatures does not verify, or a signature is for another algorithm.
    #[error("bad_signature")]
    BadSignature,
    /// The signer failed.
    #[error("sign_failed")]
    SignFailed,
}

impl Error {
    /// The label of the vectors, the logs and the metrics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BadKey => "bad_key",
            Self::BadSignatureLength => "bad_signature_length",
            Self::BadSignature => "bad_signature",
            Self::SignFailed => "sign_failed",
        }
    }

    /// The class.
    #[must_use]
    pub const fn class(self) -> Class {
        match self {
            Self::SignFailed => Class::Internal,
            _ => Class::Refused,
        }
    }
}
