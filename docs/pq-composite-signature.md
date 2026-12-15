# Composite signature ML-DSA-65-Ed25519

This page is a reference. It lists the values of the composite signature in `adam-pq-sig` and the files that pin them.
The wire values below are **draft**: the owner has not accepted an ADR for them. Each third-party fact is
labelled *verified* (date and source) or *unverified*.

## Wire values

| Value | Content |
|---|---|
| JOSE `alg` | `ML-DSA-65-Ed25519` |
| COSE algorithm number | `-59`, **provisional**: it may change at IANA assignment |
| Label | `COMPSIG-MLDSA65-Ed25519-SHA512` (ASCII) |
| Prefix | `CompositeAlgorithmSignatures2025` (ASCII, 32 bytes) |
| Pre-hash | SHA-512 |
| Application context `ctx` | empty (`len(ctx)` is the byte `00`) |
| Signed bytes `M'` | `Prefix \|\| Label \|\| 00 \|\| SHA-512(M)` |
| ML-DSA-65 part | signs `M'` with the label as its FIPS 204 context, deterministic mode |
| Ed25519 part | signs `M'` with no context |
| Public key | 1984 bytes: ML-DSA-65 public key (1952), then Ed25519 public key (32) |
| Private key | 64 bytes: ML-DSA seed (32), then Ed25519 seed (32) |
| Signature | 3373 bytes: ML-DSA-65 signature (3309), then Ed25519 signature (64) |
| Verification | both parts must verify; a signature of another length is refused |

## Files

| File | Read by |
|---|---|
| `vectors/pq-composite/composite-ml-dsa-65-ed25519.json` | `adam-pq-sig`, `tests/vectors.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift). Made-up keys, test-only. Three valid cases and eleven refusals: a flipped bit in either part, in the message, the wrong key, the wrong label, an empty label, a truncated or extended signature, an ML-DSA part alone, a zeroed Ed25519 part, the parts swapped |
| `vectors/pq-composite/rfc10073-mldsa65-ed25519.test-only.json` | `adam-pq-sig`, `tests/vectors.rs`. The known-answer test of RFC 10073 Appendix E, copied by hand |

## Checks against the standards

| Fact | State |
|---|---|
| The current draft of JOSE and COSE composite signatures is `draft-ietf-jose-pq-composite-sigs-07`, dated 2026-11-23 | *Verified* 2026-12-15, datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ |
| The draft takes key generation, signing, verification and the encodings of keys and signatures from RFC 10073 (section 4) | *Verified* 2026-12-15, `draft-ietf-jose-pq-composite-sigs-07` section 4 |
| The prefix is "CompositeAlgorithmSignatures2025", the context is empty, and the key is the `AKP` type with the seed as the private key | *Verified* 2026-12-15, draft-07 sections 3 and 4.1 |
| The pre-hash of the Ed25519 composites is SHA-512 | *Verified* 2026-12-15, draft-07 tables 4 and 5 |
| ML-DSA-65-ES256 is requested as COSE `-55` | *Verified* 2026-12-15, draft-07 section 7.2.2 |
| **Draft-07 no longer lists ML-DSA-65-Ed25519.** Its only Ed25519 composite is ML-DSA-44-Ed25519, requested as `-58`. Draft-06 listed ML-DSA-65-Ed25519, with `-59` and the label below | *Verified* 2026-12-15, draft-07 tables 4 to 6 and section 7.2, draft-06 section 7.2.6 |
| So `-59` for ML-DSA-65-Ed25519 matches only draft-06. In draft-07 the number `-59` is free | *Verified* 2026-12-15, by the same sections |
| RFC 10073 still defines `id-MLDSA65-Ed25519-SHA512`: OID 1.3.6.1.5.5.7.6.48, label `COMPSIG-MLDSA65-Ed25519-SHA512`, SHA-512, ML-DSA-65 with Ed25519 | *Verified* 2026-12-15, rfc-editor.org/rfc/rfc10073.txt section 6 |
| ML-DSA sizes: public key 1952, signature 3309 bytes; the composite public key is 1984 bytes and the signature 3373 | *Verified* 2026-12-15, RFC 10073 section 4 and its size table |
| The RFC 10073 known-answer test for this algorithm verifies with this crate, and the crate derives the RFC's public key from the RFC's private key | Tested: `the_rfc_10073_known_answer_verifies` |
| The draft's own examples cover ML-DSA-65-ES256 and ML-DSA-44-Ed25519 but not ML-DSA-65-Ed25519, so no draft example is checked here | *Verified* 2026-12-15, draft-07 Appendix A.2 |
| aws-lc-rs 1.20.0: ML-DSA signing and verification with a context need its `unstable` feature | *Verified* 2026-12-15, the crate source (`pqdsa/key_pair.rs`, `pqdsa/signature.rs`) |
| `ml-dsa` 0.1.3 has never been independently audited | *Verified* 2026-12-15, its README |

## Not decided

The owner decides these. Nothing here depends on the answer.

- Whether a composite leaf is an RFC 10073 certificate or a bare key.
- Whether ML-DSA-65-ES256 (`-55`) is also needed.
- Whether the media type `v=1` changes.
- Whether to keep `-59`, given draft-07 dropped the algorithm.
