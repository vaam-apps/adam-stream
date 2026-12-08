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
| 9 | `act_as` | request: the account the sender acts for, text of 1 to 64 bytes of `A-Za-z0-9_-`; absent: the sender acts for itself. A bad value is an error |

`act_as` lives in the signed item 0 (both forms), so the signature covers it, and a verifier reads it from the verified
config ([ADR-0005](../../docs/adr/0005-act-as-in-the-signed-configuration.md)). An old verifier ignores label 9 and acts
for the signer, so send it only to verifiers that honour it. Build it with `StreamConfig::with_act_as`.
On an answer, labels 4 to 6 say what was chosen; see the next section.

## The answer

A gateway in front of a service answers with the same media type. The answer is **not signed** (TLS covers it). Its body
is item 0, an `AnswerConfig` that states what the server chose, then the service's items, byte for byte
([ADR-0002](../../docs/adr/0002-the-answer-form-an-unsigned-configuration-item-that-states-the-servers-choice.md)).

| Label | Name | On an answer |
|---|---|---|
| 2 | `kind` | required: 1 `bytes` (the body is one CBOR item), 2 `events` (a CBOR sequence) |
| 4 | `keys` | 1 `cmp+cstack`; absent: named keys |
| 5, 6 | `dict_id`, `dict_version` | the dictionary the keys come from; together, and only with `keys` |

`chunk` (1) and `mode` (3) mean nothing on an answer: an encoder never writes them and a decoder ignores them, as it
ignores labels 7, 8 and 9 (`act_as` is request-only: an answer never carries it) and any unknown label. The inner content type follows `keys` and `kind`
(`AnswerConfig::inner_content_type`):

| `keys` | `bytes` | `events` |
|---|---|---|
| `cmp+cstack` | `application/vnd.cratestack.compact+cbor` | `application/vnd.cratestack.compact+cbor-seq` |
| absent | `application/cbor` | `application/cbor-seq` |

```rust
// the gateway: write item 0, then copy the service's bytes unchanged
let head = encode_answer_head(&AnswerConfig::compact(Kind::Events, None));

// the client: feed bytes as they arrive
let mut d = AnswerDecoder::new();
let pushed = d.push(bytes)?; // pushed.choice is Some once, pushed.body is the service's bytes
```

## The API

| Piece | What |
|---|---|
| `MediaType::parse`, `Display` | the media type and its `v` |
| `StreamConfig`, `Keys`, `Kind`, `Dict` | the configuration item and its parts; `StreamConfig::with_act_as`, `is_account_id`, `L_ACT_AS`, `MAX_ACT_AS` for `act_as` |
| `Incoming::parse`, `Incoming::verify` | one entry point for both forms: the form from the first item, then the verdict on the head under a key and the request (`Expect`) |
| `HeaderItem`, `StreamBody::push`, `finish` | the stream: the head (item 0 and item 1, with the hash of item 0 checked), then the incremental decoder, which returns only chunks that verified, in order |
| `MessageItem`, `Message` | the single message: parse, then verify |
| `encode_stream`, `encode_stream_with` | the stream encoder: the caller supplies the signing function, which may wait (a keystore); the crate holds no private key |
| `StreamEncoder::start`, `push`, `finish` | the incremental stream encoder: item 0 and the header, then the chunks as data comes; it holds at most one chunk and writes the bytes `encode_stream_with` writes for the same data, however the data is split (a chunk is held until more data or `finish` shows whether it is the last) |
| `encode_message`, `encode_message_with` | the single-message encoder |
| `AnswerConfig`, `encode_answer_head` | the answer's item 0: what the server chose, and its bytes. The encoder holds no body: a gateway writes the head and streams the service's bytes after it |
| `AnswerDecoder::push`, `finish` | the incremental answer reader: item 0 split across pushes (at most `MAX_ANSWER_CONFIG` = 1024 bytes buffered), then the rest as slices of the input; `finish` is `truncated` when item 0 never completed |
| `cbor` | deterministic CBOR (RFC 8949 4.2.1): `strict`, `encode`, `next_item` |
| `Key`, `sha256`, `to_be_signed` | the public key of a sealed record and the two things every signature covers |

Errors are `Error`, with a `class()` (`Refused` or `TooLarge`) and the vectors' names (`as_str`). The names this change
adds are `unsupported_media_type`, `config_mismatch` (item 0 is not the one the protected header hashes) and
`missing_config` (the first item is the header). An error never holds the bytes it refused.

## Tests

`vectors/cose-signatures/forms.json` holds both forms, with and without `keys`, in both algorithms, and the refused cases
(item 0 changed after signing, the protected-header configuration changed, an unknown `v`, a missing item 0, and more). It
is written by the test `write_the_vectors`, never by hand. `tests/stream_encoder.rs` splits one body at many boundaries and
compares the incremental encoder with the wire written out by hand, then verifies the result. `vectors/cose-answer/answers.json` holds answers, written by `write_the_vectors` in `tests/answer.rs`, which feeds each one split at every byte. `vectors/cose-signatures/act-as.json` holds a single message and a stream whose config carries `act_as`, written by `tests/act_as.rs`, which also covers the label's limits and refusals. `tests/config.rs` covers the
labels, and `tests/media_type.rs` the media type.

```sh
cargo test -p adam-cose-stream
```
