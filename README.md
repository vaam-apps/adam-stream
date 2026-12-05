# adam-stream

Two pure Rust crates that define the compact streams of the Another and Adam services (no I/O, no async runtime, no HTTP
types), and the signer that workloads use on them. They were extracted by the owner's decision of 2026-12-03 (ADR-0080, as amended that day), so that every
service that speaks these streams shares one copy.

| Crate | What it is | Wire |
|---|---|---|
| [`adam-llm-stream`](crates/adam-llm-stream/README.md) | The compact answer stream: items, encoder, incremental decoder and the flush rule. It has no dependency. | `application/cbor-seq`, response header `another-stream: llm/1` |
| [`adam-leaf`](crates/adam-leaf/README.md) | A workload's own leaf: a key in memory, a CSR to the issuer by the `leaf/v1` contract ([`schema/leaf.cstack`](schema/leaf.cstack)), renewal, and a signer over `adam-cose-stream`. It has I/O and a runtime; the two codecs do not depend on it. | `leaf/v1`: plain CrateStack CBOR to the issuer |
| [`adam-cose-stream`](crates/adam-cose-stream/README.md) | The COSE-signed request body, as a stream or a single message, and the unsigned answer that states the server's choice: deterministic CBOR, a verifier and encoders. It depends on `ciborium`, `ring` and `thiserror`. | `application/vnd.another.cose+cbor-seq; v=1` |

Both keep their names on the wire (`another-stream`, `vnd.another.cose`). Only the crate names are `adam-`.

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

- `crates/`: the crates, each with its README, CHANGELOG and tests.
- `schema/`: the CrateStack contracts an issuer implements.
- `vectors/`: the test vectors the tests read. Their keys are made up for tests and marked `test-only`.
- `tools/ci/`: the scripts CI runs. `just check` runs them on your tools.
- [docs/how-we-work.md](docs/how-we-work.md): the method every pull request follows.

## License

Apache-2.0, see [LICENSE](LICENSE).
