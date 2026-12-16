//! The composite signatures ML-DSA-44-Ed25519 and ML-DSA-65-ES256 of `draft-ietf-jose-pq-composite-sigs-07` and
//! RFC 10073.
//!
//! A signature covers `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty `ctx`. ML-DSA signs `M'`
//! with the label as its own FIPS 204 context. The traditional algorithm (Ed25519, or ECDSA P-256 with SHA-256) signs
//! `M'` as it is. The signature is the two outputs joined, ML-DSA first. A signature is valid only when both parts
//! verify.
//!
//! The crate signs and verifies byte strings. It knows nothing of COSE or JOSE: the caller builds the message
//! (for COSE, the `Sig_structure`) and picks the algorithm with [`Algorithm::from_cose_alg`] or
//! [`Algorithm::from_jose_alg`]. See ADR-0080 of this repository's owner and the draft ADR in the pull request that
//! added this crate.

mod der;
mod error;
mod key;

pub use error::{Class, Error};
pub use key::{PublicKey, Signature, SigningKey};

/// The fixed prefix of RFC 10073 section 2.2 (ASCII).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// A composite algorithm of draft-07.
///
/// The COSE numbers are **provisional**: the draft requests them and they may change at IANA assignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// ML-DSA-44 with Ed25519. COSE `-58` (requested), JOSE `ML-DSA-44-Ed25519`.
    MlDsa44Ed25519,
    /// ML-DSA-65 with ECDSA on P-256 and SHA-256. COSE `-55` (requested), JOSE `ML-DSA-65-ES256`.
    MlDsa65Es256,
}

impl Algorithm {
    /// Both algorithms.
    pub const ALL: [Self; 2] = [Self::MlDsa44Ed25519, Self::MlDsa65Es256];

    /// The COSE algorithm number the draft requests. **Provisional.**
    #[must_use]
    pub const fn cose_alg(self) -> i64 {
        match self {
            Self::MlDsa44Ed25519 => -58,
            Self::MlDsa65Es256 => -55,
        }
    }

    /// The JOSE `alg` name.
    #[must_use]
    pub const fn jose_alg(self) -> &'static str {
        match self {
            Self::MlDsa44Ed25519 => "ML-DSA-44-Ed25519",
            Self::MlDsa65Es256 => "ML-DSA-65-ES256",
        }
    }

    /// The algorithm of a COSE number, or `None` for any other number.
    #[must_use]
    pub const fn from_cose_alg(n: i64) -> Option<Self> {
        match n {
            -58 => Some(Self::MlDsa44Ed25519),
            -55 => Some(Self::MlDsa65Es256),
            _ => None,
        }
    }

    /// The algorithm of a JOSE `alg` name, or `None` for any other name.
    #[must_use]
    pub fn from_jose_alg(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.jose_alg() == s)
    }

    /// The label of draft-07 Table 6 and RFC 10073 (ASCII). It is also the ML-DSA context.
    #[must_use]
    pub const fn label(self) -> &'static [u8] {
        match self {
            Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
            Self::MlDsa65Es256 => b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
        }
    }

    /// Bytes of a composite public key: the ML-DSA key, then the Ed25519 key (32) or the X9.62 point (65).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 1312 + 32,
            Self::MlDsa65Es256 => 1952 + 65,
        }
    }

    /// Bytes of a composite private key: the ML-DSA seed (32), then the Ed25519 seed (32) or an `ECPrivateKey` (51).
    #[must_use]
    pub const fn private_key_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 32 + 32,
            Self::MlDsa65Es256 => 32 + 51,
        }
    }

    /// The shortest composite signature: ML-DSA, then an Ed25519 signature (64) or the shortest `Ecdsa-Sig-Value` (8).
    #[must_use]
    pub const fn min_signature_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 2420 + 64,
            Self::MlDsa65Es256 => 3309 + 8,
        }
    }

    /// The longest composite signature. Ed25519 signatures have a fixed size; an `Ecdsa-Sig-Value` is at most 72 bytes.
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 2420 + 64,
            Self::MlDsa65Es256 => 3309 + 72,
        }
    }

    /// Bytes of the ML-DSA public key inside a composite public key.
    const fn ml_public_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 1312,
            Self::MlDsa65Es256 => 1952,
        }
    }

    /// Bytes of the ML-DSA signature inside a composite signature.
    const fn ml_signature_len(self) -> usize {
        match self {
            Self::MlDsa44Ed25519 => 2420,
            Self::MlDsa65Es256 => 3309,
        }
    }
}

/// `M'` for message `m` and an empty context. The pre-hash is SHA-512 for both algorithms.
fn representative(alg: Algorithm, m: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest::{SHA512, digest};
    let ph = digest(&SHA512, m);
    let label = alg.label();
    let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(label);
    out.push(0); // len(ctx)
    out.extend_from_slice(ph.as_ref());
    out
}

#[doc(hidden)]
#[must_use]
pub fn message_representative(alg: Algorithm, m: &[u8]) -> Vec<u8> {
    representative(alg, m)
}
