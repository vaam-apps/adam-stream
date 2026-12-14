//! `CallSigner`: signs a request on the compact signed wire (`application/vnd.another.cose+cbor-seq; v=1`) with the
//! workload's leaf. Every signature checks the leaf's end first, so a process whose renewals failed stops signing.

use std::sync::Arc;

use adam_cose_stream::{Alg, EncodedMessage, KID_LEN, Params, encode_message_with};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};

use crate::error::LeafError;
use crate::holder::Clock;
use crate::leaf::Leaf;

/// A signer over one leaf. Cheap to clone; the leaf's key lives as long as the last clone.
#[derive(Clone)]
pub struct CallSigner {
    leaf: Arc<Leaf>,
    clock: Clock,
}

impl std::fmt::Debug for CallSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CallSigner")
            .field("kid", &hex::encode(self.leaf.kid()))
            .finish_non_exhaustive()
    }
}

impl CallSigner {
    pub(crate) fn new(leaf: Arc<Leaf>, clock: Clock) -> Self {
        Self { leaf, clock }
    }

    /// The key id the receiver looks up.
    #[must_use]
    pub fn kid(&self) -> [u8; KID_LEN] {
        self.leaf.kid()
    }

    /// The key's algorithm.
    #[must_use]
    pub fn alg(&self) -> Alg {
        self.leaf.key().alg()
    }

    /// The chain, leaf first, DER.
    #[must_use]
    pub fn chain(&self) -> &[Vec<u8>] {
        self.leaf.chain()
    }

    /// The expiry to put in a request's claims: `ttl` from now, never past the leaf's end.
    #[must_use]
    pub fn exp(&self, ttl: std::time::Duration) -> i64 {
        let now = (self.clock)().as_second();
        let ttl = i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX);
        now.saturating_add(ttl)
            .min(self.leaf.not_after().as_second())
    }

    /// A raw signature over `to_be_signed`, for [`adam_cose_stream::StreamEncoder`] and [`adam_cose_stream::encode_stream_with`].
    ///
    /// # Errors
    /// [`LeafError::Expired`] once the leaf ended; [`LeafError::Key`].
    pub fn sign(&self, to_be_signed: &[u8]) -> Result<Vec<u8>, LeafError> {
        if (self.clock)() >= self.leaf.not_after() {
            return Err(LeafError::Expired);
        }
        self.leaf.key().sign(to_be_signed)
    }

    /// A fresh 16-byte nonce.
    ///
    /// # Errors
    /// [`LeafError::Key`] when the system has no randomness.
    pub fn nonce() -> Result<[u8; 16], LeafError> {
        let mut n = [0u8; 16];
        SystemRandom::new()
            .fill(&mut n)
            .map_err(|_| LeafError::Key("no randomness"))?;
        Ok(n)
    }

    /// `data` as a signed single message. `p.alg` must be this key's ([`Self::alg`]).
    ///
    /// # Errors
    /// [`LeafError::Expired`], [`LeafError::Key`].
    pub async fn sign_message(
        &self,
        p: &Params<'_>,
        data: &[u8],
    ) -> Result<EncodedMessage, LeafError> {
        if p.alg != self.alg() {
            return Err(LeafError::Key("the params name another algorithm"));
        }
        let nonce = Self::nonce()?;
        encode_message_with(
            |m: Vec<u8>| std::future::ready(self.sign(&m)),
            self.kid(),
            nonce,
            p,
            data,
        )
        .await
    }
}
