//! A workload's own signing leaf (adam-rs ADR 0109; the issuer side is the `leaf/v1` contract, `schema/leaf.cstack`).
//!
//! - [`SigningKey`]: a key made in memory at start, never written to disk or to the environment, with no accessor for
//!   its private half.
//! - [`certificate_request`]: the PKCS#10 request for it.
//! - [`LeafSource`]: where a leaf comes from. [`Issuer`] sends the request and the pod's projected service-account
//!   token to the deployment's issuer; [`Files`] reads a chain and a key, for tests and operators with their own tooling.
//! - [`LeafHolder`]: holds the leaf, renews it at two thirds of its life with a new key, and answers readiness. When the
//!   leaf ends without a renewal, it stops signing.
//! - [`CallSigner`]: signs a request on the compact signed wire of `adam-cose-stream` with the leaf's key.
//! - [`forbid_memory_dumps`]: the process is not dumpable.
//!
//! Nothing here logs a key or a token: a log line names the `kid`.

mod cert;
mod csr;
mod dump;
mod error;
mod holder;
mod key;
mod leaf;
mod signer;
mod source;

pub use cert::{certifies, pem_blocks, validity};
pub use csr::certificate_request;
pub use dump::forbid_memory_dumps;
pub use error::LeafError;
pub use holder::{Backoff, Clock, LeafHolder};
pub use key::SigningKey;
pub use leaf::Leaf;
pub use signer::CallSigner;
pub use source::{DEFAULT_TOKEN_PATH, Files, ISSUE_LEAF_PATH, Issuer, LeafFuture, LeafSource};
