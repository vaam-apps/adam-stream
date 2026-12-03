# adam-stream

Two pure Rust crates that define the compact streams of the Another and Adam services: no I/O, no async runtime, no HTTP
types. They were extracted from the private monorepo skyengpro/another-backend (commit 2b3586a) so that the gateway
and the backend share one copy ([ADR-0080](https://github.com/skyengpro/another-context/blob/main/adr/another-backend/0080-the-model-gateway-moves-to-its-own-public-repository-vaam-apps-adam-gateway.md),
in a private repository, amended 2026-12-03).

| Crate | What it is | Wire |
|---|---|---|
| [`adam-llm-stream`](crates/adam-llm-stream/README.md) | The compact answer stream: items, encoder, incremental decoder and the flush rule. It has no dependency. | `application/cbor-seq`, response header `another-stream: llm/1` |
| [`adam-cose-stream`](crates/adam-cose-stream/README.md) | The COSE-signed request stream: deterministic CBOR, an incremental verifier and an encoder. It depends on `ciborium`, `ring` and `thiserror`. | `application/vnd.another.cose-stream+cbor-seq` |

Both keep their names on the wire (`another-stream`, `vnd.another.cose-stream`). Only the crate names are `adam-`.

## Depend on a crate

Pin a full revision of this repository, one entry per crate:

```toml
adam-llm-stream = { git = "https://github.com/vaam-apps/adam-stream", rev = "<sha>" }
adam-cose-stream = { git = "https://github.com/vaam-apps/adam-stream", rev = "<sha>" }
```

Nothing is published to crates.io. If you run `cargo deny`, allow this repository in `[sources] allow-git`.

## Change the wire

A wire change lands here first, with its ADR and its vectors. Then each consumer bumps its pin in its own pull
request. A consumer never keeps a patched copy.

## Layout

- `crates/`: the two crates, each with its README, CHANGELOG and tests.
- `vectors/`: the test vectors the tests read. Their keys are made up for tests and marked `test-only`.
- `tools/ci/`: the scripts CI runs. `just check` runs them on your tools.
- [docs/how-we-work.md](docs/how-we-work.md): the method every pull request follows.

No licence is granted yet: the owner chooses one.
