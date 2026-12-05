---
status: proposed
date: 2026-12-05
decision-makers: the maintainer
---

# One short media type, a signed configuration item and a single-message form

This ADR is numbered in this repository. The maintainer keeps the other ADRs (ADR-0034, ADR-0058, ADR-0080) and assigns
any number in that series.

## Context and problem statement

The media type of a signed request stream carried its configuration as parameters: `v`, `chunk`, `alg`, `kind`, `mode`
and, since `keys` was added, `keys`. Every verifier parsed them by hand and compared them with the signed header. A
configuration that must grow (compact-key dictionaries, negotiation of what a sender accepts back) does not fit in a
`Content-Type`. A body that fits one chunk still paid for a stream header and a chunk.

## Decision drivers

* One parser for the media type, and nothing in it that a signature does not cover.
* Room to negotiate key encodings and dictionaries without a new media type.
* A small body is one signature over one message.
* Never in production: replace the old wire outright (the maintainer's decision of 2026-12-05).

## Considered options

* Keep the parameters and add more.
* Move the configuration into the signed header's claims.
* A signed configuration item (chosen), and a single-message form.

## Decision outcome

Chosen: a signed configuration item and a single-message form, as a hard cutover, by the maintainer's decision of
2026-12-05.

1. **Media type.** `application/vnd.another.cose+cbor-seq; v=1`, the same for both forms. The only parameter is `v`; only 1
   is accepted. An unknown `v`, and the old type `application/vnd.another.cose-stream+cbor-seq`, are refused with
   `unsupported_media_type` (a verifier answers 415). There is no dual parsing.
2. **`StreamConfig`.** A deterministic CBOR map with integer labels: `1` chunk, `2` kind, `3` mode, `4` keys, `5` and `6`
   dictionary id and version, `7` accepted key encodings, `8` accepted dictionaries. Unknown labels are ignored; a known
   label with a bad value is an error. The values are in the crate's README.
3. **Stream form.** Item 0 is the `StreamConfig`. Item 1 is the header `COSE_Sign1`; its protected header gains
   `SHA-256(item 0)` under `-70001`, next to `-70000` (the chain's hash algorithm). `alg` stays in the protected header.
   Items 2 and up are the chunks, chained as before, so every chunk's signature covers item 0 through item 1. The decoder
   reads item 0 first, checks its hash against the protected header and refuses a mismatch with `config_mismatch`. A
   stream whose first item is the header is `missing_config`. `Stream-Header` is items 0 and 1. The header's claims lose
   `-4`, `-7`, `-11`, `-12` and `-13`, which the configuration now holds.
4. **Single-message form.** One `COSE_Sign1` with the body as its payload and no item 0. Its protected header holds
   `{1: alg, 4: kid, -70000: -16, -70002: config map, -70003: claims map}`. The claims are the stream header's without the
   stream id, so the signature binds method, path, expiry, nonce, content type, configuration and body. The configuration
   sits in the protected header as a map (label `-70002`) rather than as a hash plus fields, so one item is enough. The
   stream form does not bind a query, so this form does not. The `mode` of its configuration is `single`, and `chunk` is
   the longest body. The caller chooses the size threshold between the forms.
5. **Telling the forms apart.** By the first item: a map is a stream, an array is a single message.
6. **The old single-body stream** (`mode=single`: a header with a length and a digest, then one unsigned chunk) is
   removed. The single-message form replaces it.

The chunk context string `"AnotherStreamChunk/1"` and the chain are unchanged.

### Consequences

* Good: the media type has one parser and one parameter. The configuration is signed. New configuration needs a label,
  not a media type.
* Good: a small body costs one signature and no extra item.
* Bad: a hard cutover. Every consumer changes its media type, `Stream-Header` parsing and error handling in the same
  release, and bumps its pin. Old senders and old verifiers do not interoperate with new ones.
* Bad: `Params`, `StreamBody::new`, `StreamHeader::kind` and `Error` change; the vectors `streams.json` and
  `streams-p256.json` are replaced by `forms.json`.

### Confirmation

`vectors/cose-signatures/forms.json` holds both forms, with and without `keys`, in both algorithms, and the refused cases:
item 0 changed after signing, the protected-header hash or configuration changed, an unknown `v`, the old type, a missing
item 0. `tests/vectors.rs` runs every case.
