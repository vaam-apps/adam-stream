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
| `pq-composite/ml-dsa-*.json` (five files, one per composite signature) | valid cases and refusals; `adam-pq-sig`, `tests/vectors.rs` (written by its `write_the_vectors`; `the_vectors_are_current` fails on drift). Signing is hedged, so it compares everything but the signatures; `every_vector` verifies each signature. `ml-dsa-44-ed25519.json` and `ml-dsa-65-es256.json` keep the signatures made before signing became hedged |
| `pq-composite/draft-07-examples.test-only.json` | the COSE examples of `draft-ietf-jose-pq-composite-sigs-07` Appendix A.2 for all five algorithms, copied; `adam-pq-sig`, `tests/vectors.rs` |
| `pq-composite/rfc10073-known-answers.test-only.json` | the known-answer tests of RFC 10073 Appendix E for the five algorithms, copied; `adam-pq-sig`, `tests/vectors.rs` |

The keys are made up for these tests and guard nothing.
