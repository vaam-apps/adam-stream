# adam-cose-stream

The codec of `application/vnd.another.cose-stream+cbor-seq` (ADR-0034, B10).
Pure: no I/O, no async runtime, no HTTP types. The edge, the apps' Rust core and the spikes use the same bytes.

| Piece | What |
|---|---|
| `HeaderItem::parse`, `HeaderItem::verify` | the header item (a `COSE_Sign1` with protected `{1: alg, 4: kid, -70000: -16}`, `alg` Ed25519 `-19` or ESP256 `-9` for a P-256 key; the key's type must agree): structure first, then its signature under a key and its claims against the request (`Expect`) |
| `StreamBody::push`, `finish` | the incremental decoder: push bytes as they arrive, get only the chunks that verified, in order; `mode=single` compares the digest, `mode=sig` verifies each chunk's signature, chained to the one before (`"AnotherStreamChunk/1"` context) |
| `encode_stream`, `encode_stream_with` | the encoder, for either algorithm (`Params::alg`): the caller supplies the signing function, which may wait (a keystore); the crate holds no private key |
| `StreamEncoder::start`, `push`, `finish` | the incremental encoder for `mode=sig`: push data as it comes, get the signed chunks it completes; it holds at most one chunk and writes the bytes `encode_stream_with` writes for the same data, however the data is split (a chunk is held until more data or `finish` shows whether it is the last) |
| `MediaType::parse`, `Display` | the media type's parameters `v; chunk; alg; kind; mode` and the optional `keys`, read and written in one place. `parse` ignores case of names, space and quotes, ignores unknown names, and refuses an unknown value, a duplicate or `v` other than 1 (a verifier answers 415) |
| `Keys` | the `keys` parameter: `cmp+cstack` is CrateStack's compact field keys, inner content type `application/vnd.cratestack.compact+cbor`; no `keys` means named keys, `application/cbor` |
| `cbor` | deterministic CBOR (RFC 8949 4.2.1): `strict`, `encode`, `next_item` |
| `Key`, `sha256`, `to_be_signed` | the public key of a sealed record and the two things every signature covers; shared with the single-message profile of the edge, which lives with the edge |

Errors are `Error`, with a `class()` (`Refused` or `TooLarge`) and the vectors' names (`as_str`); an error never holds the bytes it refused.

The tests run the shared vectors, `vectors/cose-signatures/streams.json` (Ed25519) and `streams-p256.json` (ESP256, written by the test `write_the_vectors`, never by hand): the honest streams (fed whole, a byte at a time and
in odd pieces), `mode=single`, every refused cut, swap and copy, and a round trip of the encoder. `tests/stream_encoder.rs` splits one body at many boundaries (a byte at a time, exact chunk multiples, empty, one byte over) and compares the incremental encoder with the encoder as it was before it existed, then verifies the result; `tests/media_type.rs` covers the parameters with and without `keys`.

```sh
cargo test -p adam-cose-stream
```
