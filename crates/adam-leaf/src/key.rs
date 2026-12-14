//! The private key, made in memory at start and never written anywhere (adam-rs ADR 0109 decision 2).

use adam_cose_stream::Alg;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _,
};
use zeroize::Zeroizing;

use crate::error::LeafError;

/// The DER prefix of an Ed25519 `SubjectPublicKeyInfo` (RFC 8410), before the 32-byte key.
pub(crate) const ED25519_SPKI: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
/// The DER prefix of a P-256 `SubjectPublicKeyInfo` (RFC 5480), before the 65-byte uncompressed point.
pub(crate) const P256_SPKI: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

enum Inner {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
}

/// A signing key held in memory only. It has no accessor for its private half, no `Debug` that prints it, and no
/// `Clone`: the one copy lives in the [`crate::Leaf`] that holds it and is dropped with it.
pub struct SigningKey {
    inner: Inner,
    rng: SystemRandom,
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("alg", &self.alg())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// A new Ed25519 key from the system's randomness. The PKCS#8 bytes aws-lc-rs hands back are wiped once parsed.
    ///
    /// # Errors
    /// [`LeafError::Key`] when the system has no randomness.
    pub fn generate() -> Result<Self, LeafError> {
        let rng = SystemRandom::new();
        let pkcs8 = Zeroizing::new(
            Ed25519KeyPair::generate_pkcs8(&rng)
                .map_err(|_| LeafError::Key("no randomness"))?
                .as_ref()
                .to_vec(),
        );
        let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| LeafError::Key("ed25519"))?;
        Ok(Self {
            inner: Inner::Ed25519(pair),
            rng,
        })
    }

    /// A key from PKCS#8 DER, Ed25519 or P-256: the `files` adapter's key. The caller wipes its copy.
    ///
    /// # Errors
    /// [`LeafError::Key`] when the bytes are neither.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, LeafError> {
        let rng = SystemRandom::new();
        if let Ok(pair) = Ed25519KeyPair::from_pkcs8_maybe_unchecked(der) {
            return Ok(Self {
                inner: Inner::Ed25519(pair),
                rng,
            });
        }
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
            .map_err(|_| LeafError::Key("expected an Ed25519 or a P-256 PKCS#8 key"))?;
        Ok(Self {
            inner: Inner::P256(pair),
            rng,
        })
    }

    /// The COSE algorithm of this key.
    #[must_use]
    pub const fn alg(&self) -> Alg {
        match self.inner {
            Inner::Ed25519(_) => Alg::Ed25519,
            Inner::P256(_) => Alg::Esp256,
        }
    }

    /// The raw public key: 32 bytes Ed25519, or the 65-byte uncompressed P-256 point.
    #[must_use]
    pub fn public(&self) -> &[u8] {
        match &self.inner {
            Inner::Ed25519(k) => k.public_key().as_ref(),
            Inner::P256(k) => k.public_key().as_ref(),
        }
    }

    /// The public key as the verifier's [`adam_cose_stream::Key`].
    #[must_use]
    pub fn verifying_key(&self) -> adam_cose_stream::Key {
        adam_cose_stream::Key {
            ed25519: matches!(self.inner, Inner::Ed25519(_)),
            public: self.public().to_vec(),
        }
    }

    /// The DER `SubjectPublicKeyInfo` of the public key.
    #[must_use]
    pub fn spki(&self) -> Vec<u8> {
        let prefix: &[u8] = match self.inner {
            Inner::Ed25519(_) => &ED25519_SPKI,
            Inner::P256(_) => &P256_SPKI,
        };
        [prefix, self.public()].concat()
    }

    /// A raw signature over `msg`: 64 bytes, Ed25519 or the fixed `r || s` of P-256.
    ///
    /// # Errors
    /// [`LeafError::Key`] when P-256 signing fails (no randomness).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, LeafError> {
        match &self.inner {
            Inner::Ed25519(k) => Ok(k.sign(msg).as_ref().to_vec()),
            Inner::P256(k) => k
                .sign(&self.rng, msg)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| LeafError::Key("p-256 signature")),
        }
    }
}
