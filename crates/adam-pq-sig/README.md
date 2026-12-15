# adam-pq-sig

The composite signature ML-DSA-65 + Ed25519: sign and verify byte strings. It is a building block. Nothing else in
this repository calls it yet: wiring it into `adam-cose-stream` and `adam-request-verify` is a later pull request.
The wire values, the encodings and the checks against the standards are in
[the reference page](../../docs/pq-composite-signature.md).

| Item | What it is |
|---|---|
| `SigningKey` | Made from 64 bytes: the ML-DSA seed, then the Ed25519 seed. No `Clone`, no accessor for the private half, a `Debug` that prints no key. `sign` is deterministic. |
| `PublicKey` | 1984 bytes: the ML-DSA-65 key, then the Ed25519 key. `verify` needs both parts to pass. |
| `Signature` | 3373 bytes: the ML-DSA-65 signature, then the Ed25519 signature. |
| `Error`, `Class` | `bad_key`, `bad_signature_length`, `bad_signature` and `sign_failed`. `Error::class` says `Refused` (the input is wrong) or `Internal`. An error never holds the bytes it refused. |
| `COSE_ALG`, `JOSE_ALG`, `LABEL`, `PREFIX` | The algorithm number (`-59`, provisional), the name, the label and the prefix. |

```rust
use adam_pq_sig::SigningKey;

# fn main() -> Result<(), adam_pq_sig::Error> {
let key = SigningKey::from_bytes(&[7u8; 64])?; // a made-up key
let sig = key.sign(b"message")?;
key.public_key().verify(b"message", &sig)?;
# Ok(())
# }
```

## Which libraries, and why

- **ML-DSA: RustCrypto `ml-dsa` 0.1.3**, pure Rust. The composite needs ML-DSA with a context string, which is the label.
  aws-lc-rs 1.20.0 offers `sign_with_context` and `verify_with_context` only behind its `unstable` feature, and its
  FIPS module rejects a non-empty context. The rule for this crate is to use aws-lc-rs only if the API is stable,
  so it is not used for ML-DSA.
- **Ed25519 and SHA-512: aws-lc-rs**, the provider the workspace already has. `ring` stays banned in `deny.toml`
  and is not in the dependency tree.
- **Audit state:** the `ml-dsa` README says it "has never been independently audited". It passes the RFC 10073
  known-answer test in this crate's tests. Treat that as a risk the owner accepts or not.
- Signing is deterministic (FIPS 204 allows it) so the vectors are reproducible. A hedged signer needs a random source
  and is a later choice.

## Tests

```sh
cargo test -p adam-pq-sig
cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors   # rewrites the vector file
```
