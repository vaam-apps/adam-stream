# adam-pq-sig

The five composite signatures of `draft-ietf-jose-pq-composite-sigs-07`: sign and verify byte strings. It is a building block. Nothing else in this repository calls it yet: wiring it into `adam-cose-stream` and `adam-request-verify` is a later pull request.
The wire values, the encodings and the checks against the standards are in
[the reference page](../../docs/pq-composite-signature.md).

| Item | What it is |
|---|---|
| `Algorithm` | `MlDsa44Es256` (`-54`), `MlDsa65Es256` (`-55`), `MlDsa65Es384` (`-56`), `MlDsa87Es384` (`-57`) and `MlDsa44Ed25519` (`-58`), all **provisional**. Gives the JOSE name, the label and the sizes; `from_cose_alg` and `from_jose_alg` pick one, and refuse every other number or name. |
| `SigningKey` | Made from the private key bytes: the ML-DSA seed, then the Ed25519 seed or the 51-byte (P-256) or 64-byte (P-384) `ECPrivateKey`. No `Clone`, no accessor for the private half, a `Debug` that prints no key. Signing is hedged: ML-DSA gets a random value and ECDSA a random nonce; only Ed25519 is deterministic. |
| `PublicKey` | The ML-DSA key, then the Ed25519 key or the uncompressed point: 1344 to 2689 bytes. `verify` needs both parts to pass. |
| `Signature` | The ML-DSA signature, then the Ed25519 signature or a DER `Ecdsa-Sig-Value`: 2428 to 4731 bytes. |
| `Error`, `Class` | `bad_key`, `bad_signature_length`, `bad_signature` and `sign_failed`. `Error::class` says `Refused` (the input is wrong) or `Internal`. An error never holds the bytes it refused. |
| `PREFIX` | The prefix of RFC 10073, `CompositeAlgorithmSignatures2025`. |

```rust
use adam_pq_sig::{Algorithm, SigningKey};

# fn main() -> Result<(), adam_pq_sig::Error> {
let key = SigningKey::from_bytes(Algorithm::MlDsa44Ed25519, &[7u8; 64])?; // a made-up key
let sig = key.sign(b"message")?;
key.public_key().verify(b"message", &sig)?;
# Ok(())
# }
```

## Which libraries, and why

- **ML-DSA: RustCrypto `ml-dsa` 0.1.3**, pure Rust. The composite needs ML-DSA with a context string. That string is the label.
  aws-lc-rs 1.20.0 offers `sign_with_context` and `verify_with_context` only behind its `unstable` feature, and its
  FIPS module rejects a non-empty context. The rule for this crate is to use aws-lc-rs only if the API is stable,
  so it is not used for ML-DSA.
- **Ed25519, ECDSA P-256 and SHA-512: aws-lc-rs**, the provider the workspace already has. `ring` stays banned in `deny.toml`
  and is not in the dependency tree.
- **Audit state:** the `ml-dsa` README says it "has never been independently audited". It passes the RFC 10073
  known-answer tests and the examples of draft-07 in this crate's tests. Treat that as a risk the owner accepts or not.
- **Hedged signing.** `ml-dsa` offers `sign_randomized` (under its `rand_core` feature, no OS random source) and
  `sign_deterministic`. `sign` uses the first, fed by a small `rand_core` adapter over aws-lc-rs's random source
  (`RAND_bytes`), so the workspace has one source of randomness. Verification is the same for both modes. Signatures
  are therefore not reproducible: the vectors verify, they are not byte-compared.

## Tests

```sh
cargo test -p adam-pq-sig
cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors   # rewrites the vector file
```
