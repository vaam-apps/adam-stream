//! Why a leaf cannot be had or used. No variant holds a key, a token or a request body.

/// The errors of this crate.
#[derive(Debug, thiserror::Error)]
pub enum LeafError {
    /// The key could not be made, read or used.
    #[error("key: {0}")]
    Key(&'static str),
    /// No leaf yet: the workload is not ready and signs nothing.
    #[error("no leaf yet")]
    NoLeaf,
    /// The leaf ended. The workload stops signing until a new one arrives.
    #[error("the leaf expired")]
    Expired,
    /// The issuer refused the workload: its token, its audience or its service account (403 `not_allowed`).
    #[error("the issuer refused this workload (not_allowed)")]
    NotAllowed,
    /// The service account holds its cap of live leaves (429 `cap`).
    #[error("the issuer's cap of live leaves is reached (cap)")]
    Cap,
    /// The issuer refused the request itself (400, `bad_csr` or `bad_key`).
    #[error("the issuer refused the request ({0})")]
    BadRequest(String),
    /// The issuer, or the CA behind it, did not answer (503 `unavailable`, a timeout, a connection error).
    #[error("the issuer is unavailable: {0}")]
    Unavailable(String),
    /// The issuer answered something leaf/v1 does not allow, or a chain that is not for this key.
    #[error("the issuer's answer is not a leaf for this key: {0}")]
    BadAnswer(&'static str),
    /// A file of the `files` adapter, or the projected token, could not be read.
    #[error("cannot read {what}: {source}")]
    Read {
        /// Which file: "the token", "the chain", "the key".
        what: &'static str,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A PEM or a certificate could not be parsed.
    #[error("cannot parse {0}")]
    Parse(&'static str),
}

impl LeafError {
    /// True when retrying later may succeed: the issuer was down, at its cap, or refused for now. A refused workload is
    /// retried too, slowly: its allow-list entry may be added while it waits.
    #[must_use]
    pub const fn retryable(&self) -> bool {
        !matches!(self, Self::Key(_))
    }
}
