# Test vectors

The files the crates' tests read. A change to one is a wire change: see [How we work](../docs/how-we-work.md).

| File | Read by |
|---|---|
| `llm-stream/items.json` | `adam-llm-stream`, `tests/vectors.rs` |
| `cose-signatures/forms.json`, `keys/request-p256.test-only.key.pem` | `adam-cose-stream`, `tests/vectors.rs` (the file is written by its `write_the_vectors`) |
| `cose-signatures/act-as.json` | a single message and a stream whose signed config carries `act_as`; `adam-cose-stream`, `tests/act_as.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift) |
| `cose-answer/answers.json` | `adam-cose-stream`, `tests/answer.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift) |
| `cose-signatures/records.json` | sealed records of test keys; `adam-request-verify`, `tests/vectors.rs` |
| `cose-signatures/calls.json`, `cose-signatures/assertions.json` | the request signatures and the identity provider's key of the same vectors; `adam-request-verify`, `tests/vectors.rs` |
| `pq-composite/composite-ml-dsa-65-ed25519.json` | the composite signature ML-DSA-65 + Ed25519: valid cases and refusals; `adam-pq-sig`, `tests/vectors.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift) |
| `pq-composite/rfc10073-mldsa65-ed25519.test-only.json` | the known-answer test of RFC 10073 Appendix E, copied by hand; `adam-pq-sig`, `tests/vectors.rs` |

The keys are made up for these tests and guard nothing.
