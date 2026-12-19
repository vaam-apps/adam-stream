# Composite signatures of draft-07

This page is a reference. It lists the values of the five composite signatures in `adam-pq-sig` and the files that pin
them. The wire values below are **draft**: the owner has not accepted an ADR for them. Each third-party fact is
labelled *verified* (date and source) or *unverified*.

## Wire values

All five are those of `draft-ietf-jose-pq-composite-sigs-07` (Tables 4 to 6), which takes the construction from
RFC 10073.

| JOSE `alg` | COSE number (**provisional**, it may change at IANA assignment) | Label (ASCII, also the ML-DSA context) | Pre-hash | Traditional part |
|---|---|---|---|---|
| `ML-DSA-44-ES256` | `-54` | `COMPSIG-MLDSA44-ECDSA-P256-SHA256` | SHA-256 | ECDSA P-256, SHA-256 |
| `ML-DSA-65-ES256` | `-55` | `COMPSIG-MLDSA65-ECDSA-P256-SHA512` | SHA-512 | ECDSA P-256, SHA-256 |
| `ML-DSA-65-ES384` | `-56` | `COMPSIG-MLDSA65-ECDSA-P384-SHA512` | SHA-512 | ECDSA P-384, SHA-384 |
| `ML-DSA-87-ES384` | `-57` | `COMPSIG-MLDSA87-ECDSA-P384-SHA512` | SHA-512 | ECDSA P-384, SHA-384 |
| `ML-DSA-44-Ed25519` | `-58` | `COMPSIG-MLDSA44-Ed25519-SHA512` | SHA-512 | Ed25519 |

| JOSE `alg` | Public key (bytes) | Private key (bytes) | Signature (bytes) |
|---|---|---|---|
| `ML-DSA-44-ES256` | 1377: ML-DSA key 1312, point 65 | 83: seed 32, `ECPrivateKey` 51 | 2428 to 2492: ML-DSA 2420, DER 8 to 72 |
| `ML-DSA-65-ES256` | 2017: 1952, 65 | 83: 32, 51 | 3317 to 3381: 3309, DER 8 to 72 |
| `ML-DSA-65-ES384` | 2049: 1952, point 97 | 96: seed 32, `ECPrivateKey` 64 | 3317 to 3413: 3309, DER 8 to 104 |
| `ML-DSA-87-ES384` | 2689: 2592, 97 | 96: 32, 64 | 4635 to 4731: 4627, DER 8 to 104 |
| `ML-DSA-44-Ed25519` | 1344: 1312, key 32 | 64: 32, seed 32 | 2484: 2420, 64 |

Common to all five:

- The prefix is `CompositeAlgorithmSignatures2025` (ASCII, 32 bytes) and `ctx` is empty (`len(ctx)` is the byte `00`).
- The signed bytes are `M' = Prefix || Label || 00 || PH(M)`. ML-DSA signs `M'` with the label as its FIPS 204
  context. The traditional algorithm signs `M'` as it is. A signature verifies only when both parts do.
- **Hedged signing.** `sign` runs ML-DSA in the hedged mode of FIPS 204, with a random 32-byte value from aws-lc-rs,
  so two signatures of one message differ. This is a signer choice: the verifier is the same for hedged and
  deterministic signatures. Ed25519 stays deterministic; ECDSA draws a random nonce.
- The `ECPrivateKey` is the fixed bytes of draft-07 Table 3 around `d`: `30 31 02 01 01 04 20 || d || A0 0A 06 08 2A 86 48 CE 3D 03 01 07`
  for P-256, and `30 3E 02 01 01 04 30 || d || A0 07 06 05 2B 81 04 00 22` for P-384. The crate refuses any other form.
- The `Ecdsa-Sig-Value` must be minimal DER; the crate refuses raw `r || s`, a redundant leading zero and trailing bytes.

A signature or key of another algorithm never verifies. A caller picks the algorithm with `Algorithm::from_cose_alg`
or `Algorithm::from_jose_alg`. Any other number or name gives `None`, `-59`, `-53` and `ML-DSA-65-Ed25519` included.

## Files

| File | Read by |
|---|---|
| `vectors/pq-composite/ml-dsa-*.json` | `adam-pq-sig`, `tests/vectors.rs`. One file per algorithm, made-up keys, test-only. Three valid cases and the same refusals for each: a flipped bit in either part, in the message, the wrong key, the wrong label, an empty label, a truncated or extended signature, an ML-DSA part alone, a zeroed traditional part, the parts swapped. The four ECDSA files add five: raw `r \|\| s`, DER with a redundant zero, a trailing byte, a public key that is not an uncompressed point, a point off the curve. `ml-dsa-44-ed25519.json` and `ml-dsa-65-es256.json` keep the signatures made before signing became hedged |
| `vectors/pq-composite/draft-07-examples.test-only.json` | The COSE examples of draft-07 Appendix A.2 (Figures 6 to 10), copied |
| `vectors/pq-composite/rfc10073-known-answers.test-only.json` | The known-answer tests of RFC 10073 Appendix E for the five algorithms, copied |

Signatures are not reproducible byte by byte (hedged ML-DSA, random ECDSA nonce). `the_vectors_are_current` compares the
keys, the messages, the case names and the expected errors; `every_vector` verifies every signature in full.

## Checks against the standards

| Fact | State |
|---|---|
| The current draft is `draft-ietf-jose-pq-composite-sigs-07`, 2026-11-23, and it takes key generation, signing, verification and the encodings from RFC 10073 | *Verified* 2026-12-16 (datatracker), text re-read 2026-12-19 from ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.txt |
| The five JOSE names, COSE numbers `-54` to `-58` ("TBD (request assignment)"), the pre-hash and the traditional algorithm of each | *Verified* 2026-12-19, draft-07 Tables 4 and 5 |
| The five labels | *Verified* 2026-12-19, draft-07 Table 6, and RFC 10073 section 6 for `COMPSIG-MLDSA44-ECDSA-P256-SHA256`, `COMPSIG-MLDSA87-ECDSA-P384-SHA512` and `COMPSIG-MLDSA65-ECDSA-P384-SHA512` |
| ML-DSA-44-ES256 is the only one of the five with SHA-256 as pre-hash (and in its label); the other four use SHA-512 | *Verified* 2026-12-19, draft-07 Table 5 and RFC 10073 section 6 |
| ECDSA sizes: `ECPrivateKey` 51 (P-256) and 64 (P-384), point 65 and 97, `Ecdsa-Sig-Value` at most 72 and 104; the fixed bytes of Table 3 | *Verified* 2026-12-19, draft-07 section 4.2 (Tables 1 and 3) |
| ML-DSA sizes: public key 1312, 1952, 2592; signature 2420, 3309, 4627; seed 32 | *Verified* 2026-12-19, RFC 10073 section 4 (Table 1), rfc-editor.org/rfc/rfc10073.txt |
| Draft-07 no longer lists ML-DSA-65-Ed25519 (draft-06 had it at `-59`) | *Verified* 2026-12-16, draft-07 Tables 4 to 6 |
| The draft's COSE examples verify, and the crate derives each draft public key from its private key | Tested: `the_draft_07_examples_verify`, all five. Source: draft-07 Appendix A.2, Figures 6 to 10 (Figures 6, 9 and 10 copied 2026-12-19 by script from the text, not by hand) |
| The RFC 10073 known-answer tests verify, and the crate derives the RFC's public keys | Tested: `the_rfc_10073_known_answers_verify`, all five. Source: RFC 10073 Appendix E (the last three cases copied 2026-12-19 by script) |
| `ml-dsa` 0.1.3 offers `sign_randomized` (a `TryCryptoRng`, under its `rand_core` feature) and `sign_deterministic`; verification has no mode | *Verified* 2026-12-19, the crate source (`signing.rs`) |
| aws-lc-rs 1.20.0: ML-DSA with a context needs its `unstable` feature, so ML-DSA stays on `ml-dsa` | *Verified* 2026-12-15, the crate source |
| `ml-dsa` 0.1.3 has never been independently audited | *Verified* 2026-12-15, its README |

## Not decided

The owner decides these. Nothing here depends on the answer.

- Whether a composite leaf is an RFC 10073 certificate or a bare key.
- Whether the media type `v=1` changes.
- Whether ML-DSA-65-Ed25519 or another pair of RFC 10073 is ever needed. The JOSE and COSE draft does not list it.
