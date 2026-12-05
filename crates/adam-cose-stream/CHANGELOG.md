# Changelog

## [1.1.0](https://github.com/vaam-apps/adam-stream/compare/adam-cose-stream-v1.0.3...adam-cose-stream-v1.1.0) (2026-12-04)


### Features

* import the compact answer stream and the COSE stream codecs ([#1](https://github.com/vaam-apps/adam-stream/issues/1)) ([1576baf](https://github.com/vaam-apps/adam-stream/commit/1576bafe42b5f61f0dca4f25e030aaa0948b814c))


### Documentation

* name no private repository in this public one ([#2](https://github.com/vaam-apps/adam-stream/issues/2)) ([832b57d](https://github.com/vaam-apps/adam-stream/commit/832b57da23433afeda05e86ceadd31fcf8879865))

## Changelog

This crate was extracted on 2026-12-03 (the owner's decision) as `adam-cose-stream`, keeping its version 1.0.3 and its wire. It was earlier named `another-cose-stream`.

### Unreleased

* Added `MediaType` (parse and write every parameter), `Keys` (`keys=cmp+cstack`), `Kind`, `MediaTypeError` and `StreamEncoder` (an incremental `mode=sig` encoder). The wire is unchanged: with `keys: None` the output is byte-identical to before.
* `Params` has a new field, `keys: Option<Keys>`. `Params` is not `#[non_exhaustive]`, so a struct literal outside this crate stops compiling until it adds `keys: None`.
