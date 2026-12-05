---
status: proposed
date: 2026-12-05
decision-makers: the maintainer
---

# The leaf/v1 contract and the workload signer live beside the codec

This ADR is numbered in this repository. It carries out decision 6 of adam-rs ADR 0109 ("the shared code lives beside
the codec, in the public stream repository"). It changes no part of the request or the answer wire of ADR-0001 and
ADR-0002.

## Context and problem statement

A workload we build (an agent, the orchestrator) signs its own calls on the compact signed wire with a short leaf it
holds in memory. It gets the leaf from its deployment's issuer by a certificate request, proven by the pod's projected
service-account token. Two repositories link the same signer, and any issuer must be able to implement the call. The
contract and the client need one home that both can pin.

## Decision drivers

* One copy of the issuer contract and of the signer, shared by every workload.
* The codecs stay pure: no I/O and no runtime in `adam-cose-stream` or `adam-llm-stream`.
* No key on disk or in the environment; renewal without people.

## Considered options

* Each workload keeps its own signer and its own copy of the contract.
* **A schema `schema/leaf.cstack` and a crate `adam-leaf` here, apart from the two codecs.**

## Decision outcome

Chosen: the schema and a separate crate.

1. **`schema/leaf.cstack`** is the `leaf/v1` contract: one CrateStack `transport rpc` procedure, `issueLeaf`, input
   `csr` (PKCS#10 DER, base64url without padding, Ed25519 or P-256) and `audience` (the issuer's name), answer `chain`
   (leaf then intermediate), `kid` (first 8 bytes of SHA-256 of the leaf's DER, hex), `notBefore`, `notAfter`. The
   credential is `Authorization: Bearer <projected service-account token>`. It is plain CrateStack CBOR on the issuer's
   in-cluster listener, the one call made before a leaf exists. An issuer copies the file byte for byte.
2. **`adam-leaf`** holds the key in memory (`SigningKey`), writes the request, implements the `LeafSource` port with an
   `Issuer` adapter (leaf/v1) and a `Files` adapter (a chain and a key, for tests and operators), renews at two thirds of
   the leaf's life with a new key (`LeafHolder`), and signs with `adam-cose-stream` (`CallSigner`). When the leaf ends
   without a renewal it stops signing and its holder is not ready. `forbid_memory_dumps` makes the process not
   dumpable on Linux.
3. `adam-leaf` has I/O (plain HTTP to the issuer, the token file). The codecs do not depend on it.

### Consequences

* Good: the orchestrator and every agent sign the same way, and a change to the contract lands once.
* Bad: this repository now has a crate with a runtime. It is kept apart, so the codecs' pins do not pull it in.

### Confirmation

`crates/adam-leaf/tests`: the request's signature verifies (and `openssl req -verify` reads it where installed); a chain
for another key and a wrong `kid` are refused; renewal at 16 hours of a 24-hour leaf makes a new key; with the issuer
down, signing stops when the leaf ends and resumes when the issuer answers; each refusal of leaf/v1 maps to its error;
a signed message verifies with `adam-cose-stream`.
