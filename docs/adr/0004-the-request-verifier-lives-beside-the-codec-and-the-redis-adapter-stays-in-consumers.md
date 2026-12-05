---
status: proposed
date: 2026-12-05
decision-makers: the maintainer
---

# The request verifier lives beside the codec, and the Redis adapter stays in consumers

This ADR is numbered in this repository. It carries out decision 6 of adam-rs ADR 0109 ("the shared code lives beside
the codec, in the public stream repository"), slice L2. It changes no wire value of ADR-0001 and ADR-0002.

## Context and problem statement

The edge and the model gateway check a signed request with one crate, `adam-request-verify`, which lived in the gateway's
repository. The agents and the orchestrator must check the same signed calls with the same code, not a copy. The crate
holds the ports, the pure decision, the record parsing, the record cache and an in-memory testkit, and also a Redis adapter.

## Decision drivers

* One verifier for every service, pinned like the codec.
* This repository's licence list (Apache-2.0, ISC, MIT, Unicode-3.0) stays as it is. The `redis` crate is not on it.
* A gateway that shares one replay set with the edge must not change behaviour.
* A workload must be able to write only its own keys, with its own Redis user.

## Considered options

* Move the whole crate, Redis adapter included, and widen the licence list.
* **Move the crate without the Redis adapter, which each consumer keeps.**
* Leave the crate in the gateway's repository and let the others pin it there.

## Decision outcome

Chosen: move the crate without the adapter.

1. **`adam-request-verify`** is a member here: `ports`, `verify`, `record`, `record_cache`, `shed`, `cose`, `stream`,
   `error`, `sign` (the signing side the tests use) and `testkit` (an in-memory store and the conformance suite an adapter
   runs). It has no Redis dependency.
2. **The Redis adapter stays in each consumer** for now, because this repository's licence list does not cover the `redis`
   crate. It implements the three ports (`CredentialStore`, `ReplayStore`, `RateStore`) and builds its key names with
   `keys::KeyPrefixes`. A follow-up moves it here when the licence list is decided.
3. **A replay prefix per verifier.** `keys::KeyPrefixes` holds two prefixes: `records`, for the identity provider's records
   and the deny lists, and `replay`, for the replay claims, the rate counters and the WebSocket seats. `replay` defaults to
   `records`, so the gateway's shared replay set is unchanged. An agent or the orchestrator sets its own, so it writes
   only its own keys.
4. **A record's kind is read from the verified identity** (`Identity::kind`: `agent`, `orchestrator`, ...). A consumer
   refuses a kind it does not accept. The test vectors cover a record of each workload kind.

### Consequences

* Good: the agents, the orchestrator and the gateway check a call with the same code. Tests moved with it.
* Bad: each consumer carries a copy of the Redis adapter until it moves. The copies must follow the key layout of
  `keys::KeyPrefixes`.
* Bad: a change to the verifier now lands here first, then each consumer bumps its pin.

### Confirmation

`crates/adam-request-verify/tests`: the vectors of ADR-0033 and ADR-0034 (`vectors.rs`), the decision around the signed
body (`signed_body.rs`), the record cache, the conformance suite on the in-memory store (`stores.rs`), one record per
workload kind (`kinds.rs`), and the key names under both prefixes (`src/keys.rs`). `cargo deny check` passes with the
unchanged `deny.toml`.

## Amendment, 2026-12-05: the Redis adapter moves here

The owner allowed the two licences the `redis` crate's graph needs, BSD-3-Clause and BSL-1.0 ("Allow both", 2026-12-05).
Decision 2 is replaced: `redis_store::RedisStore` lives in this crate behind the feature `redis`, off by default, so the
pure verifier still links no network client. Consumers take it from here and drop their copies. CI builds and tests every
feature, and runs the store's conformance suite against a Redis service.
