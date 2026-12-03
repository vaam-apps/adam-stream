# Test vectors

The files the crates' tests read. They are byte-identical to the ones in skyengpro/another-backend
(`docs/adr/vectors/`) at commit 2b3586a. A change to one is a wire change: see [How we work](../docs/how-we-work.md).

| File | Read by |
|---|---|
| `llm-stream/items.json` | `adam-llm-stream`, `tests/vectors.rs` |
| `cose-signatures/records.json`, `streams.json` | `adam-cose-stream`, `tests/vectors.rs` |
| `cose-signatures/streams-p256.json`, `keys/request-p256.test-only.key.pem` | `adam-cose-stream`, `tests/p256_vectors.rs` |

The keys are made up for these tests and guard nothing.
