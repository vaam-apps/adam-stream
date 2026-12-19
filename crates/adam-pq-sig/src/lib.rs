//! The five composite signatures of `draft-ietf-jose-pq-composite-sigs-07` and RFC 10073: ML-DSA-44-ES256,
//! ML-DSA-44-Ed25519, ML-DSA-65-ES256, ML-DSA-65-ES384 and ML-DSA-87-ES384.
//!
//! A signature covers `M' = Prefix || Label || len(ctx) || ctx || PH(M)` with an empty `ctx`; `PH` is SHA-256 for
//! ML-DSA-44-ES256 and SHA-512 for the others. ML-DSA signs `M'` with the label as its own FIPS 204 context, in the
//! hedged (randomised) mode. The traditional algorithm (Ed25519, or ECDSA with SHA-256 on P-256 or SHA-384 on P-384)
//! signs `M'` as it is. The signature is the two outputs joined, ML-DSA first. A signature is valid only when both parts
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
    /// ML-DSA-44 with ECDSA on P-256 and SHA-256. COSE `-54` (requested), JOSE `ML-DSA-44-ES256`.
    MlDsa44Es256,
    /// ML-DSA-65 with ECDSA on P-256 and SHA-256. COSE `-55` (requested), JOSE `ML-DSA-65-ES256`.
    MlDsa65Es256,
    /// ML-DSA-65 with ECDSA on P-384 and SHA-384. COSE `-56` (requested), JOSE `ML-DSA-65-ES384`.
    MlDsa65Es384,
    /// ML-DSA-87 with ECDSA on P-384 and SHA-384. COSE `-57` (requested), JOSE `ML-DSA-87-ES384`.
    MlDsa87Es384,
    /// ML-DSA-44 with Ed25519. COSE `-58` (requested), JOSE `ML-DSA-44-Ed25519`.
    MlDsa44Ed25519,
}

/// The ECDSA curve of an algorithm, or Ed25519.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Trad {
    Ed25519,
    P256,
    P384,
}

impl Algorithm {
    /// All five algorithms, in the order of the COSE numbers (`-54` to `-58`).
    pub const ALL: [Self; 5] = [
        Self::MlDsa44Es256,
        Self::MlDsa65Es256,
        Self::MlDsa65Es384,
        Self::MlDsa87Es384,
        Self::MlDsa44Ed25519,
    ];

    /// The COSE algorithm number the draft requests (Table 5). **Provisional.**
    #[must_use]
    pub const fn cose_alg(self) -> i64 {
        match self {
            Self::MlDsa44Es256 => -54,
            Self::MlDsa65Es256 => -55,
            Self::MlDsa65Es384 => -56,
            Self::MlDsa87Es384 => -57,
            Self::MlDsa44Ed25519 => -58,
        }
    }

    /// The JOSE `alg` name (Table 4).
    #[must_use]
    pub const fn jose_alg(self) -> &'static str {
        match self {
            Self::MlDsa44Es256 => "ML-DSA-44-ES256",
            Self::MlDsa65Es256 => "ML-DSA-65-ES256",
            Self::MlDsa65Es384 => "ML-DSA-65-ES384",
            Self::MlDsa87Es384 => "ML-DSA-87-ES384",
            Self::MlDsa44Ed25519 => "ML-DSA-44-Ed25519",
        }
    }

    /// The algorithm of a COSE number, or `None` for any other number.
    #[must_use]
    pub fn from_cose_alg(n: i64) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.cose_alg() == n)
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
            Self::MlDsa44Es256 => b"COMPSIG-MLDSA44-ECDSA-P256-SHA256",
            Self::MlDsa65Es256 => b"COMPSIG-MLDSA65-ECDSA-P256-SHA512",
            Self::MlDsa65Es384 => b"COMPSIG-MLDSA65-ECDSA-P384-SHA512",
            Self::MlDsa87Es384 => b"COMPSIG-MLDSA87-ECDSA-P384-SHA512",
            Self::MlDsa44Ed25519 => b"COMPSIG-MLDSA44-Ed25519-SHA512",
        }
    }

    pub(crate) const fn trad(self) -> Trad {
        match self {
            Self::MlDsa44Es256 | Self::MlDsa65Es256 => Trad::P256,
            Self::MlDsa65Es384 | Self::MlDsa87Es384 => Trad::P384,
            Self::MlDsa44Ed25519 => Trad::Ed25519,
        }
    }

    /// Bytes of the traditional public key: 32 (Ed25519), 65 (P-256 point) or 97 (P-384 point).
    const fn trad_public_len(self) -> usize {
        match self.trad() {
            Trad::Ed25519 => 32,
            Trad::P256 => 65,
            Trad::P384 => 97,
        }
    }

    /// Bytes of the traditional private key: 32 (Ed25519 seed), 51 (P-256 `ECPrivateKey`) or 64 (P-384).
    const fn trad_private_len(self) -> usize {
        match self.trad() {
            Trad::Ed25519 => 32,
            Trad::P256 => 51,
            Trad::P384 => 64,
        }
    }

    /// Bytes of the traditional signature at most: 64 (Ed25519) or the longest `Ecdsa-Sig-Value` (72, 104).
    const fn trad_signature_max(self) -> usize {
        match self.trad() {
            Trad::Ed25519 => 64,
            Trad::P256 => 72,
            Trad::P384 => 104,
        }
    }

    /// Bytes of the traditional signature at least: 64 (Ed25519) or the shortest `Ecdsa-Sig-Value` (8).
    const fn trad_signature_min(self) -> usize {
        match self.trad() {
            Trad::Ed25519 => 64,
            _ => 8,
        }
    }

    /// Bytes of a composite public key: the ML-DSA key, then the traditional key.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        self.ml_public_len() + self.trad_public_len()
    }

    /// Bytes of a composite private key: the ML-DSA seed (32), then the traditional private key.
    #[must_use]
    pub const fn private_key_len(self) -> usize {
        32 + self.trad_private_len()
    }

    /// The shortest composite signature.
    #[must_use]
    pub const fn min_signature_len(self) -> usize {
        self.ml_signature_len() + self.trad_signature_min()
    }

    /// The longest composite signature.
    #[must_use]
    pub const fn max_signature_len(self) -> usize {
        self.ml_signature_len() + self.trad_signature_max()
    }

    /// Bytes of the ML-DSA public key inside a composite public key (RFC 10073 Table 1).
    const fn ml_public_len(self) -> usize {
        match self {
            Self::MlDsa44Es256 | Self::MlDsa44Ed25519 => 1312,
            Self::MlDsa65Es256 | Self::MlDsa65Es384 => 1952,
            Self::MlDsa87Es384 => 2592,
        }
    }

    /// Bytes of the ML-DSA signature inside a composite signature (RFC 10073 Table 1).
    const fn ml_signature_len(self) -> usize {
        match self {
            Self::MlDsa44Es256 | Self::MlDsa44Ed25519 => 2420,
            Self::MlDsa65Es256 | Self::MlDsa65Es384 => 3309,
            Self::MlDsa87Es384 => 4627,
        }
    }
}

/// `M'` for message `m` and an empty context. The pre-hash is SHA-256 for ML-DSA-44-ES256 and SHA-512 for the rest
/// (draft-07 Table 5, RFC 10073 section 6).
fn representative(alg: Algorithm, m: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest::{SHA256, SHA512, digest};
    let ph = match alg {
        Algorithm::MlDsa44Es256 => digest(&SHA256, m),
        _ => digest(&SHA512, m),
    };
    let label = alg.label();
    let mut out = Vec::with_capacity(PREFIX.len() + label.len() + 1 + ph.as_ref().len());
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
