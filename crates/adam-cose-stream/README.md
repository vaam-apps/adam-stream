# adam-cose-stream

The codec of `application/vnd.another.cose+cbor-seq; v=1`: a COSE-signed request body, as a stream or as a single
message. Pure: no I/O, no async runtime, no HTTP types. A gateway, the apps' Rust core and the spikes use the same bytes.
The decision is [ADR-0001](../../docs/adr/0001-one-short-media-type-and-a-signed-configuration-item.md) of this repository.

## The wire

The media type has one parameter, `v`, and only `v=1` is accepted. An unknown `v`, or any other type (including the
type before this change), is `unsupported_media_type`: a verifier answers 415.

**Stream form**, a CBOR sequence:

| Item | What |
|---|---|
| 0 | the `StreamConfig` map (labels below) |
| 1 | the header, a `COSE_Sign1`: protected `{1: alg, 4: kid, -70000: -16, -70001: SHA-256(item 0)}`, claims in the payload, the signature |
| 2.. | chunks `[idx, final, data, sig]`, each signature chained to the one before; the first starts from the hash of item 1, so every chunk covers item 0 |

`Stream-Header` is the base64url of items 0 and 1. The body begins with the same two items. Claims: `4` expiry, `7` nonce,
`-1` version, `-2` stream id, `-3` algorithm, `-5` hash, `-6` content type, `-8` method, `-9` path, `-10` role.

**Single-message form**, for a body small enough to sign whole (the threshold is the caller's): one `COSE_Sign1` with the
body as its payload and no item 0. Protected `{1: alg, 4: kid, -70000: -16, -70002: config map, -70003: claims map}`. The
claims are those of the stream header without `-2`. The signature covers the protected header and the body.

A receiver tells the forms apart by the first item: a map is a stream, an array is a single message (`Incoming::parse`).

**`StreamConfig` labels** (a deterministic CBOR map; unknown labels are ignored, a known label with a bad value is an error):

| Label | Name | Value |
|---|---|---|
| 1 | `chunk` | uint, not zero: the chunk size of a stream, the longest body of a single message |
| 2 | `kind` | 1 `bytes`, 2 `events` |
| 3 | `mode` | 1 `single` (the message form), 2 `sig` (the stream form); a decoder refuses a form whose config names the other |
| 4 | `keys` | 1 `cmp+cstack`, CrateStack's compact field keys (inner content type `application/vnd.cratestack.compact+cbor`); absent: named keys, `application/cbor` |
| 5, 6 | `dict_id`, `dict_version` | the compact-key dictionary (text of 1 to 64 bytes, uint); together, and only with `keys` |
| 7 | `accept_keys` | request: the key encodings the sender accepts back, up to 16 (an unknown entry is dropped) |
| 8 | `accept_dicts` | request: the dictionaries the sender accepts back, up to 16 `[id, version]` |

On an answer, labels 4 to 6 say what was chosen.

## The API

| Piece | What |
|---|---|
| `MediaType::parse`, `Display` | the media type and its `v` |
| `StreamConfig`, `Keys`, `Kind`, `Dict` | the configuration item and its parts |
| `Incoming::parse`, `Incoming::verify` | one entry point for both forms: the form from the first item, then the verdict on the head under a key and the request (`Expect`) |
| `HeaderItem`, `StreamBody::push`, `finish` | the stream: the head (item 0 and item 1, with the hash of item 0 checked), then the incremental decoder, which returns only chunks that verified, in order |
| `MessageItem`, `Message` | the single message: parse, then verify |
| `encode_stream`, `encode_stream_with` | the stream encoder: the caller supplies the signing function, which may wait (a keystore); the crate holds no private key |
| `StreamEncoder::start`, `push`, `finish` | the incremental stream encoder: item 0 and the header, then the chunks as data comes; it holds at most one chunk and writes the bytes `encode_stream_with` writes for the same data, however the data is split (a chunk is held until more data or `finish` shows whether it is the last) |
| `encode_message`, `encode_message_with` | the single-message encoder |
| `cbor` | deterministic CBOR (RFC 8949 4.2.1): `strict`, `encode`, `next_item` |
| `Key`, `sha256`, `to_be_signed` | the public key of a sealed record and the two things every signature covers |

Errors are `Error`, with a `class()` (`Refused` or `TooLarge`) and the vectors' names (`as_str`). The names this change
adds are `unsupported_media_type`, `config_mismatch` (item 0 is not the one the protected header hashes) and
`missing_config` (the first item is the header). An error never holds the bytes it refused.

## Tests

`vectors/cose-signatures/forms.json` holds both forms, with and without `keys`, in both algorithms, and the refused cases
(item 0 changed after signing, the protected-header configuration changed, an unknown `v`, a missing item 0, and more). It
is written by the test `write_the_vectors`, never by hand. `tests/stream_encoder.rs` splits one body at many boundaries and
compares the incremental encoder with the wire written out by hand, then verifies the result. `tests/config.rs` covers the
labels, and `tests/media_type.rs` the media type.

```sh
cargo test -p adam-cose-stream
```
