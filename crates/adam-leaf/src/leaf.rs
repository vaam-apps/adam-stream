//! A leaf: the key in memory and the chain the issuer gave for it.

use adam_cose_stream::{KID_LEN, sha256};
use jiff::Timestamp;

use crate::cert::{certifies, validity};
use crate::error::LeafError;
use crate::key::SigningKey;

/// A key and its certificate chain. The key goes when the last holder of the leaf drops it.
#[derive(Debug)]
pub struct Leaf {
    key: SigningKey,
    chain: Vec<Vec<u8>>,
    kid: [u8; KID_LEN],
    not_before: Timestamp,
    not_after: Timestamp,
}

impl Leaf {
    /// A leaf from a key and a chain (leaf first, DER). The `kid` is the first 8 bytes of SHA-256 of the leaf's DER
    /// (another-idp's rule for every certificate); the validity is the certificate's own.
    ///
    /// # Errors
    /// [`LeafError::BadAnswer`] when the chain is empty or its first certificate does not certify `key`;
    /// [`LeafError::Parse`] when it is not a certificate.
    pub fn new(key: SigningKey, chain: Vec<Vec<u8>>) -> Result<Self, LeafError> {
        let first = chain
            .first()
            .ok_or(LeafError::BadAnswer("an empty chain"))?;
        if !certifies(first, &key.spki()) {
            return Err(LeafError::BadAnswer("the leaf certifies another key"));
        }
        let (not_before, not_after) = validity(first)?;
        if not_after <= not_before {
            return Err(LeafError::BadAnswer("the leaf ends before it starts"));
        }
        let mut kid = [0u8; KID_LEN];
        kid.copy_from_slice(&sha256(first)[..KID_LEN]);
        Ok(Self {
            key,
            chain,
            kid,
            not_before,
            not_after,
        })
    }

    /// The key id the verifiers look up (`cert:{kid}`).
    #[must_use]
    pub const fn kid(&self) -> [u8; KID_LEN] {
        self.kid
    }

    /// The chain, leaf first, DER.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The key. It signs; it never leaves.
    #[must_use]
    pub const fn key(&self) -> &SigningKey {
        &self.key
    }

    /// When the leaf starts.
    #[must_use]
    pub const fn not_before(&self) -> Timestamp {
        self.not_before
    }

    /// When the leaf ends.
    #[must_use]
    pub const fn not_after(&self) -> Timestamp {
        self.not_after
    }

    /// When to ask for the next one: two thirds of the way through the leaf's life (adam-rs ADR 0109 decision 4). For a
    /// 24-hour leaf, at 16 hours.
    #[must_use]
    pub fn renew_at(&self) -> Timestamp {
        let life = self.not_after.as_millisecond() - self.not_before.as_millisecond();
        Timestamp::from_millisecond(self.not_before.as_millisecond() + life * 2 / 3)
            .unwrap_or(self.not_after)
    }
}
