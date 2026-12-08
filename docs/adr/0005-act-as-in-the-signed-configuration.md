---
status: proposed
date: 2026-12-08
decision-makers: the owner
---

# `act_as` in the signed configuration

This ADR is numbered in this repository. It adds one label to the configuration item of ADR-0001 and follows ADR-0093 on
who may act for an organisation. It is the owner's decision of 2026-12-08.

## Context and problem statement

A client that acts for an organisation must name the account it acts for. A verifier, the edge, reads that name from the
verified request and decides whether the signer may act for it.

A header cannot carry the name on this wire. The signature covers the method and the path, but not the headers, so a
header could be added or changed after signing. Item 0 of a request (the stream form) and the `-70002` entry of a single
message are signed, so a field there is covered.

## Decision outcome

Chosen: a new optional field of `StreamConfig`, in the signed item 0.

1. **Label 9, `act_as`**: a text string of 1 to 64 bytes, each byte in `A-Za-z0-9_-` (an account id). Absent means the
   sender acts for itself.
2. **Both request forms.** The field is in item 0 of a stream and in the config of a single message, so the signature
   covers it. A verifier reads it from the verified config (`Verified::Stream(h).config.act_as`,
   `Verified::Message(m).config.act_as`).
3. **Decoding.** A present label 9 with a bad value (not text, empty, over 64 bytes, a byte outside the set) is
   `Error::Malformed`, like any known label with a bad value. Unknown labels stay ignored.
4. **Encoding.** Deterministic CBOR with the labels in order; label 9 comes last and only when `act_as` is set.
5. **Request only.** An answer's config never carries `act_as`: the answer encoder cannot write it. The answer decoder
   ignores label 9, whatever its value, as it ignores labels 7 and 8 (ADR-0002).
6. **API.** `StreamConfig::act_as: Option<String>`, `StreamConfig::with_act_as`, `is_account_id`, `L_ACT_AS` = 9 and
   `MAX_ACT_AS` = 64. `StreamConfig` is `#[non_exhaustive]`, so callers outside this crate build it with
   `StreamConfig::new`, and existing code keeps compiling.

### Consequences

* Good: the name of the account is signed and cannot be changed in transit. A verifier needs no header.
* Good: no change to the media type or to `v`. A config without `act_as` encodes to the same bytes as before, and the
  existing vectors do not change.
* Bad: a verifier that does not know label 9 ignores it and treats the request as the signer's own, so it acts for the
  signer, not for the account. A client sends `act_as` only to verifiers that honour it. The field is safe to use once
  every verifier that can receive it is upgraded.
* Bad: this ADR only carries the name. Whether the signer may act for the account is the verifier's decision (ADR-0093).

### Confirmation

`crates/adam-cose-stream/tests/act_as.rs`: the round trip with and without the field, the label order, each bad value, a
config with `act_as` inside a signed single message and a signed stream, a changed or removed `act_as` refused, an answer
that ignores label 9, and the vectors `vectors/cose-signatures/act-as.json`.
