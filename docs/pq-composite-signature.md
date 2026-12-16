# Composite signatures ML-DSA-44-Ed25519 and ML-DSA-65-ES256

This page is a reference. It lists the values of the two composite signatures in `adam-pq-sig` and the files that pin
them. The wire values below are **draft**: the owner has not accepted an ADR for them. Each third-party fact is
labelled *verified* (date and source) or *unverified*.

## Wire values

Both algorithms are those of `draft-ietf-jose-pq-composite-sigs-07`, which takes them from RFC 10073.

| Value | ML-DSA-44-Ed25519 | ML-DSA-65-ES256 |
|---|---|---|
| JOSE `alg` | `ML-DSA-44-Ed25519` | `ML-DSA-65-ES256` |
| COSE algorithm number | `-58`, **provisional**: it may change at IANA assignment | `-55`, **provisional**: same |
| Label (ASCII) | `COMPSIG-MLDSA44-Ed25519-SHA512` | `COMPSIG-MLDSA65-ECDSA-P256-SHA512` |
| Prefix | `CompositeAlgorithmSignatures2025` (ASCII, 32 bytes) | same |
| Pre-hash | SHA-512 | SHA-512 |
| Application context `ctx` | empty (`len(ctx)` is the byte `00`) | same |
| Signed bytes `M'` | `Prefix \|\| Label \|\| 00 \|\| SHA-512(M)` | same |
| ML-DSA part | ML-DSA-44 signs `M'` with the label as its FIPS 204 context, deterministic mode | ML-DSA-65, same |
| Traditional part | Ed25519 signs `M'` | ECDSA P-256 with SHA-256 signs `M'`; the nonce is random |
| Public key | 1344 bytes: ML-DSA-44 key (1312), Ed25519 key (32) | 2017 bytes: ML-DSA-65 key (1952), X9.62 uncompressed point `04 \|\| x \|\| y` (65) |
| Private key | 64 bytes: ML-DSA seed (32), Ed25519 seed (32) | 83 bytes: ML-DSA seed (32), `ECPrivateKey` (51) |
| Signature | 2484 bytes: ML-DSA-44 signature (2420), Ed25519 signature (64) | 3317 to 3381 bytes: ML-DSA-65 signature (3309), DER `Ecdsa-Sig-Value` (8 to 72) |
| Verification | both parts must verify | both parts must verify |

The `ECPrivateKey` is `30 31 02 01 01 04 20 || d || A0 0A 06 08 2A 86 48 CE 3D 03 01 07`: the parameters field holds the
OID of P-256 and there is no `publicKey` field. The crate refuses any other form. The `Ecdsa-Sig-Value` must be minimal
DER; the crate refuses raw `r || s`, a redundant leading zero and trailing bytes (the vectors show each).

A signature or key of another algorithm never verifies. A caller picks the algorithm from the COSE number or the JOSE
name with `Algorithm::from_cose_alg` and `Algorithm::from_jose_alg`; any other number or name, `-59` and
`ML-DSA-65-Ed25519` included, gives `None`.

## Files

| File | Read by |
|---|---|
| `vectors/pq-composite/ml-dsa-44-ed25519.json`, `vectors/pq-composite/ml-dsa-65-es256.json` | `adam-pq-sig`, `tests/vectors.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift). Made-up keys, test-only. Three valid cases and the same refusals for both: a flipped bit in either part, in the message, the wrong key, the wrong label, an empty label, a truncated or extended signature, an ML-DSA part alone, a zeroed traditional part, the parts swapped. The ES256 file adds five: raw `r \|\| s` instead of DER, DER with a redundant zero, a trailing byte after the DER, a public key that is not an uncompressed point, a point off the curve |
| `vectors/pq-composite/draft-07-examples.test-only.json` | `adam-pq-sig`, `tests/vectors.rs`. The COSE examples of draft-07 Appendix A.2 for both algorithms, copied by hand |
| `vectors/pq-composite/rfc10073-known-answers.test-only.json` | `adam-pq-sig`, `tests/vectors.rs`. The known-answer tests of RFC 10073 Appendix E for both algorithms, copied by hand |

ECDSA draws a random nonce, so `write_the_vectors` gives a different ECDSA part each time. For ML-DSA-65-ES256,
`the_vectors_are_current` compares the keys, the messages, the case names and the ML-DSA part of the valid signatures;
`every_vector` checks every signature in full.

## Checks against the standards

| Fact | State |
|---|---|
| The current draft of JOSE and COSE composite signatures is `draft-ietf-jose-pq-composite-sigs-07`, dated 2026-11-23; there is no revision 08 | *Verified* 2026-12-16, datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/ (revision 07, time 2026-11-23) and the 404 of the `-08` text on ietf.org/archive/id |
| The draft takes key generation, signing, verification and the encodings of keys and signatures from RFC 10073 | *Verified* 2026-12-16, draft-07 section 4 |
| The prefix is "CompositeAlgorithmSignatures2025", the context is empty, the key is the `AKP` type with the 32-byte seed as the ML-DSA part of the private key | *Verified* 2026-12-16, draft-07 sections 3 and 4.1 |
| The labels are `COMPSIG-MLDSA65-ECDSA-P256-SHA512` and `COMPSIG-MLDSA44-Ed25519-SHA512` | *Verified* 2026-12-16, draft-07 Table 6 |
| The pre-hash of both is SHA-512; ML-DSA-65-ES256 uses ECDSA with SHA-256 on P-256 | *Verified* 2026-12-16, draft-07 Tables 4 and 5 |
| ML-DSA-65-ES256 is requested as COSE `-55`, ML-DSA-44-Ed25519 as `-58`; both "TBD (request assignment)", Recommended: No | *Verified* 2026-12-16, draft-07 Table 5 and sections 7.2.2 and 7.2.5 |
| **Draft-07 no longer lists ML-DSA-65-Ed25519.** Draft-06 listed it with `-59`; the number `-59` is free in draft-07 | *Verified* 2026-12-16, draft-07 Tables 4 to 6 and section 7.2; draft-06 section 7.2.6 was verified on 2026-12-15 |
| The ECDSA encodings: signature as DER `Ecdsa-Sig-Value`, private key as the 51-byte `ECPrivateKey` of Table 3 without `publicKey`, public key as the uncompressed point; a decoder MUST reject anything else | *Verified* 2026-12-16, draft-07 section 4.2 and RFC 10073 section 4 |
| ML-DSA sizes: ML-DSA-44 public key 1312, signature 2420; ML-DSA-65 public key 1952, signature 3309 | *Verified* 2026-12-16, RFC 10073 section 4 (Table 1) and the sizes of the vectors |
| The draft's own COSE examples for both algorithms verify with this crate, and the crate derives the draft's public key from the draft's private key | Tested: `the_draft_07_examples_verify`. Source: draft-07 Appendix A.2, Figure 7 (ML-DSA-44-Ed25519) and Figure 8 (ML-DSA-65-ES256), copied 2026-12-16 |
| The RFC 10073 known-answer tests for both algorithms verify with this crate, and the crate derives the RFC's public keys from its private keys | Tested: `the_rfc_10073_known_answers_verify`. Source: RFC 10073 Appendix E, `id-MLDSA44-Ed25519-SHA512` and `id-MLDSA65-ECDSA-P256-SHA512`, copied 2026-12-16 from rfc-editor.org/rfc/rfc10073.txt |
| aws-lc-rs 1.20.0: ML-DSA signing and verification with a context need its `unstable` feature | *Verified* 2026-12-15, the crate source (`pqdsa/key_pair.rs`, `pqdsa/signature.rs`) |
| `ml-dsa` 0.1.3 has never been independently audited | *Verified* 2026-12-15, its README |

## Not decided

The owner decides these. Nothing here depends on the answer.

- Whether a composite leaf is an RFC 10073 certificate or a bare key.
- Whether the media type `v=1` changes.
- Whether ML-DSA-65-Ed25519 or another pair of RFC 10073 is ever needed. RFC 10073 still defines
  `id-MLDSA65-Ed25519-SHA512`, but the JOSE and COSE draft does not.
