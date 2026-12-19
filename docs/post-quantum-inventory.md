# Post-quantum inventory

This page lists where adam-stream uses cryptography and which algorithm ids reach the wire. It is a reference. It
describes `main` on 2026-12-14, after #20 moved signing to aws-lc-rs. A pull request that changes a fact changes this
page. Line numbers are of that revision.

Third-party facts are marked *verified* (date and source) or *unverified*.

## Summary

- One crypto provider, aws-lc-rs 1.20.0 (`Cargo.lock`). `ring` is not in the resolved dependency graph (*verified*
  2026-12-14: `cargo tree --workspace --all-features -i ring` prints nothing).
- All signatures are classical: Ed25519 and ECDSA P-256. There is no post-quantum or hybrid signature yet.
- This repository opens no TLS itself. The optional `redis` feature of `adam-request-verify` links rustls with no
  provider; the host process installs one.
- Nothing here encrypts or seals data with a symmetric key. A "sealed" record is signed, not encrypted.

## Where the code uses cryptography

| Use | Where | Notes |
|---|---|---|
| Provider dependency | `Cargo.toml:36` (`aws-lc-rs = "1"`); `crates/adam-cose-stream/Cargo.toml:12`, `crates/adam-leaf/Cargo.toml:17`, `crates/adam-request-verify/Cargo.toml:23` | The only crypto backend of the workspace |
| COSE signature check | `crates/adam-cose-stream/src/key.rs:3-6,36-46` | `ED25519` or `ECDSA_P256_SHA256_FIXED`, chosen by the key's own type, never by the message |
| SHA-256 | `crates/adam-cose-stream/src/key.rs:3,14-16` | Hashes for the chain and configuration items, and for the key id |
| Key id | `crates/adam-cose-stream/src/decode.rs:60` (`KID_LEN = 8`); `crates/adam-leaf/src/leaf.rs:39` | The first 8 bytes of the SHA-256 of the leaf certificate's DER |
| Leaf key, in memory | `crates/adam-leaf/src/key.rs:4-6,23-24,43-75` | Ed25519 or P-256 PKCS#8 keys from `SystemRandom`, wiped after parsing |
| Leaf signer | `crates/adam-leaf/src/signer.rs:7` | Signs over `adam-cose-stream` |
| Certificate request | `crates/adam-leaf/src/csr.rs:10-12,81-82` | Hand-built DER with `id-Ed25519` or `ecdsa-with-SHA256` |
| Request signing (tests, tools, load generator) | `crates/adam-request-verify/src/sign.rs:5-7,29-30,64-90` | Ed25519 and ECDSA P-256 |
| Sealed identity records | `crates/adam-request-verify/src/record.rs:10,47-57`; `sign.rs:419` (`seal`, Ed25519) | The seal is the identity provider's signature over `"cert-cache/1" \|\| kid \|\| record`, checked with the provider's key. It is a signature, not encryption |
| Redis TLS (feature `redis`) | `Cargo.toml:35` (`tokio-rustls-comp`); `crates/adam-request-verify/src/redis_store.rs:103-136` | A private CA from PEM, no client certificate. The crate selects no rustls provider |

## Algorithm ids on the wire

| Name | COSE value | Where |
|---|---|---|
| Ed25519 | `-19` | `crates/adam-cose-stream/src/decode.rs:30-53` (`Alg::Ed25519`) |
| ESP256 (ECDSA P-256 with SHA-256, fixed 64-byte `r \|\| s`) | `-9` | the same enum (`Alg::Esp256`) |

The values come from RFC 9864. The repository's own comment marks that *verified* on 2026-12-02 against
<https://www.rfc-editor.org/rfc/rfc9864.txt>.

The media type is `application/vnd.another.cose+cbor-seq; v=1` (`crates/adam-cose-stream/src/decode.rs:20`,
`media_type.rs:1`). The files in `vectors/cose-signatures/` and `vectors/cose-answer/` pin these two ids, for example
`alg=-19` in `vectors/cose-signatures/forms.json:155`. A change to either id is a wire change (see
[How we work](how-we-work.md)).

`adam-pq-sig` adds the five composite signatures of draft-07 (ML-DSA-44-ES256, ML-DSA-65-ES256, ML-DSA-65-ES384, ML-DSA-87-ES384 and ML-DSA-44-Ed25519) that no other crate calls yet.
Their values are on [their own page](pq-composite-signature.md).

## Guardrails

- `deny.toml:27-37` bans `ring`, `openssl`, `openssl-sys` and `native-tls`, so a second provider cannot enter the tree.
  CI runs it in the `sast` job (`tools/ci/sast.sh`).
- No test proves a TLS key exchange group here, because this repository opens no TLS connection. A consumer that does
  proves the group in its own tests (see the
  [adam-beacon inventory](https://github.com/vaam-apps/adam-beacon/blob/main/docs/post-quantum-inventory.md)).

## Third-party facts

| Fact | State |
|---|---|
| rustls 0.23.48's `aws_lc_rs` provider lists X25519MLKEM768 first in `DEFAULT_KX_GROUPS` | *Verified* 2026-12-14, source of the crate, `src/crypto/aws_lc_rs/mod.rs:254-259` |
| redis 1.8.4's feature `tokio-rustls-comp` enables `tls-rustls` and `tokio-rustls` but no rustls provider | *Verified* 2026-12-14, the crate's `Cargo.toml` |
| X25519MLKEM768 is RFC 10024 (codepoint 4588) | *Verified* 2026-12-13, datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem |
| ML-DSA in COSE is RFC 9964 (ML-DSA-44 `-48`, ML-DSA-65 `-49`, ML-DSA-87 `-50`) | *Verified* 2026-12-13, datatracker.ietf.org/doc/draft-ietf-cose-dilithium |
| Composite ML-DSA for COSE has no assigned numbers yet; the JOSE and COSE document is a draft, now at revision 07, which requests `-54` to `-58` for its five algorithms (`-54` ML-DSA-44-ES256, `-55` ML-DSA-65-ES256, `-56` ML-DSA-65-ES384, `-57` ML-DSA-87-ES384, `-58` ML-DSA-44-Ed25519) | *Verified* 2026-12-16 and again 2026-12-19, draft-07 Table 5 (ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.txt, revision 07, 2026-11-23). Names and numbers can change. Revision 06, read on 2026-12-13, listed other algorithms |
| aws-lc-rs 1.20.0 has no composite signature API | *Unverified* for this page; the owner's draft ADR says the combiner is written in our code |

## What is not decided

Three questions are open and belong to the owner. Which composite algorithm does the wire use (`adam-pq-sig` builds
all five of draft-07)? Which COSE numbers (the draft's, until IANA assigns them)? Is a composite leaf a certificate or
a bare key? Nothing here changes until the owner accepts the ADR for them.
