# Changelog

## [3.0.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v2.2.0...adam-cose-stream-v3.0.0) (2026-12-14)


### ⚠ BREAKING CHANGES

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20))

### Features

* **deps:** move signing from ring to aws-lc-rs and ban ring ([#20](https://github.com/vaam-apps/adam-stream/issues/20)) ([133a450](https://github.com/vaam-apps/adam-stream/commit/133a450a6fdba45690c73f40e611088254e92b69))

## [2.2.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v2.1.0...adam-cose-stream-v2.2.0) (2026-12-08)


### Features

* **cose-stream:** act_as in the signed configuration ([#14](https://github.com/vaam-apps/adam-stream/issues/14)) ([251a452](https://github.com/vaam-apps/adam-stream/commit/251a45290fe74dc27f8c09a6f9862b56d490b3e8))

## [2.1.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v2.0.0...adam-cose-stream-v2.1.0) (2026-12-05)


### Features

* **adam-cose-stream:** an answer codec, the config item 0 that states the server's choice ([#8](https://github.com/vaam-apps/adam-stream/issues/8)) ([5ffd71c](https://github.com/vaam-apps/adam-stream/commit/5ffd71cf13bca6ecd1475b0c32c6bab62a7f837e))

## [2.0.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v1.1.0...adam-cose-stream-v2.0.0) (2026-12-05)


### ⚠ BREAKING CHANGES

* **adam-cose-stream:** new media type, new stream layout, new Params, StreamBody::new and Error variants; see docs/adr/0001-one-short-media-type-and-a-signed-configuration-item.md.

### Features

* **adam-cose-stream:** a MediaType that parses and writes every parameter, keys=cmp+cstack, and an incremental encoder ([#5](https://github.com/vaam-apps/adam-stream/issues/5)) ([36590e1](https://github.com/vaam-apps/adam-stream/commit/36590e163ee5aad4b308a8429a53a278f3000511))
* **adam-cose-stream:** one short media type, a signed configuration item, and a single-message form ([#7](https://github.com/vaam-apps/adam-stream/issues/7)) ([b63b28b](https://github.com/vaam-apps/adam-stream/commit/b63b28be4d368fb65b46e6343dc639c6ca405cd8))

## [1.1.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v1.0.3...adam-cose-stream-v1.1.0) (2026-12-04)


### Features

* import the compact answer stream and the COSE stream codecs ([#1](https://github.com/vaam-apps/adam-stream/issues/1)) ([1576baf](https://github.com/vaam-apps/adam-stream/commit/1576bafe42b5f61f0dca4f25e030aaa0948b814c))


### Documentation

* name no private repository in this public one ([#2](https://github.com/vaam-apps/adam-stream/issues/2)) ([832b57d](https://github.com/vaam-apps/adam-stream/commit/832b57da23433afeda05e86ceadd31fcf8879865))

## Changelog

This crate was extracted on 2026-12-03 (the owner's decision) as `adam-cose-stream`, keeping its version 1.0.3 and its wire. It was earlier named `another-cose-stream`.

### Unreleased

**Additive: the answer form** ([ADR-0002](../../docs/adr/0002-the-answer-form-an-unsigned-configuration-item-that-states-the-servers-choice.md)). An unsigned answer is item 0, an `AnswerConfig` (`kind`, `keys`, a dictionary) that states the server's choice, then the service's items unchanged. `chunk` and `mode` mean nothing on an answer: never written, ignored on read. New `AnswerConfig`, `encode_answer_head`, `AnswerDecoder` (incremental, item 0 bounded by `MAX_ANSWER_CONFIG`), `Pushed`, and vectors in `vectors/cose-answer/answers.json`. No existing item changes.

**Breaking, a hard cutover of the wire** ([ADR-0001](../../docs/adr/0001-one-short-media-type-and-a-signed-configuration-item.md)). Nothing of the old wire is accepted.

* The media type is `application/vnd.another.cose+cbor-seq; v=1`, for both body forms. `MEDIA_TYPE` changes. `MediaType` has only `v`. The old type and the parameters `chunk`, `alg`, `kind`, `mode` and `keys` are gone.
* New `StreamConfig` (chunk, kind, mode, `keys=cmp+cstack`, a dictionary id and version, `accept_keys`, `accept_dicts`), a deterministic CBOR map with integer labels.
* The stream is item 0 (the config), item 1 (the header, whose protected header holds `SHA-256(item 0)` under `-70001`), then the chunks. The header's claims no longer hold `-4`, `-7`, `-11`, `-12`, `-13`. `Stream-Header` is items 0 and 1. `MAX_HEADER_B64` is 4096.
* The old `mode=single` stream (a header with a digest and one unsigned chunk) is removed, replaced by the single-message form: one `COSE_Sign1` with the body attached (`encode_message`, `MessageItem`, `Message`). `Incoming` picks the form by the first item.
* New errors `unsupported_media_type`, `config_mismatch`, `missing_config`. `Error` is not `#[non_exhaustive]`, so an exhaustive `match` on it stops compiling.
* `Params` drops `chunk` and `keys` for `config: StreamConfig`; `StreamBody::new` drops its `declared` argument; `StreamHeader::kind` is a `Kind`. `StreamEncoder::media_type` is an associated function.
* `vectors/cose-signatures/forms.json` replaces `streams.json` and `streams-p256.json`.
