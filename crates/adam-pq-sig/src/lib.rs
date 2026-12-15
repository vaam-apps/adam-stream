//! The composite signature ML-DSA-65 + Ed25519, as `draft-ietf-jose-pq-composite-sigs` and RFC 10073 define it.
//!
//! A signature covers `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)` with an empty `ctx`. ML-DSA-65 signs `M'`
//! with the label as its own FIPS 204 context. Ed25519 signs `M'` as it is. The signature is the two outputs joined,
//! ML-DSA first. A signature is valid only when both parts verify.
//!
//! The crate signs and verifies byte strings. It knows nothing of COSE or JOSE: the caller builds the message
//! (for COSE, the `Sig_structure`) and picks the algorithm number from [`COSE_ALG`] or the name from [`JOSE_ALG`].
//! See ADR-0080 of this repository's owner and the draft ADR in the pull request that added this crate.

mod error;
mod key;

pub use error::{Class, Error};
pub use key::{PublicKey, Signature, SigningKey};

/// COSE algorithm number of ML-DSA-65-Ed25519. **Provisional**: `draft-ietf-jose-pq-composite-sigs-06` requested -59 and
/// the number may change at IANA assignment. Version 07 of the draft no longer lists this algorithm at all.
pub const COSE_ALG: i64 = -59;
/// JOSE `alg` name of the algorithm in `draft-ietf-jose-pq-composite-sigs-06`. Same caveat as [`COSE_ALG`].
pub const JOSE_ALG: &str = "ML-DSA-65-Ed25519";
/// The fixed prefix of RFC 10073 section 2.2 (ASCII).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The label of the algorithm (RFC 10073, `id-MLDSA65-Ed25519-SHA512`). It is also the ML-DSA context.
pub const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Bytes of a composite public key: ML-DSA-65 key (1952) then Ed25519 key (32).
pub const PUBLIC_KEY_LEN: usize = 1984;
/// Bytes of a composite private key: ML-DSA seed (32) then Ed25519 seed (32).
pub const PRIVATE_KEY_LEN: usize = 64;
/// Bytes of a composite signature: ML-DSA-65 signature (3309) then Ed25519 signature (64).
pub const SIGNATURE_LEN: usize = 3373;

const MLDSA_PUBLIC_LEN: usize = 1952;
const MLDSA_SIGNATURE_LEN: usize = 3309;
const SEED_LEN: usize = 32;

/// `M'` for message `m` and an empty context.
fn representative(m: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest::{SHA512, digest};
    let ph = digest(&SHA512, m);
    let mut out = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(LABEL);
    out.push(0); // len(ctx)
    out.extend_from_slice(ph.as_ref());
    out
}

#[doc(hidden)]
pub fn message_representative(m: &[u8]) -> Vec<u8> {
    representative(m)
}
