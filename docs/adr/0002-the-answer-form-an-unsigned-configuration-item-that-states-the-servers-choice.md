---
status: proposed
date: 2026-12-05
decision-makers: the maintainer
---

# The answer form: an unsigned configuration item that states the server's choice

This ADR is numbered in this repository, like [ADR-0001](0001-one-short-media-type-and-a-signed-configuration-item.md),
which it extends. It changes no part of the request wire.

## Context and problem statement

ADR-0001 negotiates in band: item 0 of a request lists what the client accepts (`accept_keys`, `accept_dicts`), and item 0
of an answer states what the server chose. It defines the labels but not the answer. A gateway in front of a service has
to write that item 0 and then pass the service's body through. Today each consumer builds it by hand from `StreamConfig`
with a made-up `mode` and a `chunk` nobody reads. A client has no shared way to read it, to tell where the service's
bytes begin, or to name the content type of what follows.

## Decision drivers

* One codec for both ends, in this repository, so a consumer builds nothing by hand.
* A gateway streams the body: it must not buffer it, and the service's bytes must reach the client unchanged.
* No fake values. A field that means nothing on an answer is absent, not set to a placeholder.
* Forward compatibility, as for the request: unknown labels are ignored.

## Considered options

* Reuse `StreamConfig` as is, with `chunk` and `mode` set to placeholders.
* Reuse `StreamConfig` and make `chunk` and `mode` optional.
* A separate item 0 for answers that uses only the labels that describe a choice (chosen).

## Decision outcome

Chosen: a separate item 0 for answers, `AnswerConfig`.

1. **Media type.** The same, `application/vnd.another.cose+cbor-seq; v=1`. An answer is told from a request by the
   direction of the exchange, not by the type.
2. **Body.** Item 0, then the service's items, byte for byte. The service's body is one CBOR item or a CBOR sequence; the
   codec does not read it, check it or re-encode it.
3. **Item 0** is a deterministic CBOR map with the integer labels of `StreamConfig`:
   * `2` `kind`, required. `1` `bytes`: the body after item 0 is one CBOR item. `2` `events`: it is a CBOR sequence.
   * `4` `keys`: `1` `cmp+cstack`. Absent: named keys.
   * `5` `dict_id` and `6` `dict_version`: the dictionary the keys come from. Together, and only with `keys`.
4. **`chunk` and `mode` mean nothing on an answer.** An answer is not chunked and has no signing mode. An encoder never
   writes labels `1` and `3`. A decoder ignores them, whatever their value, as it ignores `accept_keys` (`7`),
   `accept_dicts` (`8`) and every unknown label. So the item 0 that consumers build by hand today still reads. A known
   label this form uses (`2`, `4`, `5`, `6`) with a bad value, a missing `kind`, a dictionary without `keys` or given
   half, an item 0 that is not a map or not its own deterministic encoding: all are `malformed`.
5. **The inner content type** of what follows item 0 comes from `keys` and `kind`, the same mapping the request side uses
   for `Keys`:

   | `keys` | `kind` `bytes` | `kind` `events` |
   |---|---|---|
   | `cmp+cstack` | `application/vnd.cratestack.compact+cbor` | `application/vnd.cratestack.compact+cbor-seq` |
   | absent | `application/cbor` | `application/cbor-seq` |

6. **An answer is not signed.** TLS covers it. Item 0 has no hash, no header and no signature, and nothing binds it to
   the request. A client that needs to know the answer belongs to its request relies on the connection.
7. **Limit.** A decoder reads at most 1024 bytes of item 0 (`MAX_ANSWER_CONFIG`; a real one is under 100) and answers
   `oversize` beyond that, whichever way the bytes were split. It buffers nothing else.
8. **A body with no item 0** ends early (`truncated`) or starts with something that is not a map (`malformed`).

### Consequences

* Good: a gateway writes one function call and then copies the service's bytes. A client feeds bytes as they arrive and
  gets the choice, then the body as slices of its input, with no copy.
* Good: no new media type, no new error kind, no change to a request. It is additive.
* Bad: a client cannot tell an answer from a request by bytes alone. The direction says which.
* Bad: an answer is only as trustworthy as the connection it came over.

### Confirmation

`vectors/cose-answer/answers.json` holds answers with and without keys, with a dictionary, a request-shaped item 0, unknown
labels, and the refused cases: not a map, a bad or missing `kind`, a bad `keys`, a half or keyless dictionary, a
non-deterministic item 0, an item 0 over the limit, no item 0 and a cut item 0. `tests/answer.rs` feeds every case split
at every byte and one byte at a time.
