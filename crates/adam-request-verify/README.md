# adam-request-verify

The check of a signed request. The edge, the model gateway, the agents and the orchestrator link this one copy.
Its home is this repository, beside the codec (`adam-cose-stream`): see
[ADR-0004](../../docs/adr/0004-the-request-verifier-lives-beside-the-codec-and-the-redis-adapter-stays-in-consumers.md).

| Piece | What |
|---|---|
| `verify::Verifier` | the decision: `admit` for a request (`Request-Signature` for a call with no body, or a signed body: see [the signed body](#the-signed-body)), `admit_ws` for a WebSocket ticket, `prompt_record` for the key that signed a prompt envelope (purpose `prompt`, issuer class devices, an allowed kind, not denylisted; nothing claimed, since an envelope is reused until it expires) |
| `verify::Identity` | what a passed request says: `sub`, `device`, `kind` (`agent`, `orchestrator`, ...), `kid`. A consumer refuses a `kind` it does not accept |
| `cose::Binding`, `cose::USE_PROMPT` | the strict read of a prompt's binding `[agent, content_sha256, msg, props_sha256, thread]` and the envelope's use number |
| `record::open` | the identity provider's sealed record (`[record, seal]`), opened under one of its seal keys |
| `ports` | `CredentialStore`, `ReplayStore` (its `denied` is a read of the two deny lists, with no claim), `RateStore`, `Clock`. A consumer implements the three stores |
| `keys::KeyPrefixes` | the key names and the two prefixes, see [the prefixes](#the-prefixes) |
| `record_cache`, `shed` | the short in-process memories: opened records, and refusals the store gave |
| `sign` | the signing side, for tests, tools and the load generator |
| `redis_store::RedisStore` | the three stores over Redis, one node or a cluster. Only with the `redis` feature (off by default) |
| `testkit` | the in-memory fakes and the conformance suite every store adapter passes |

The Redis adapter is here too: `redis_store::RedisStore`, behind the `redis` feature. The feature is off by default, so
the pure verifier links no network client. `RedisStore` implements `CredentialStore`, `ReplayStore` and `RateStore` for one
node or a cluster, with TLS under a private CA, and it passes `testkit::conformance` (`tests/store_conformance.rs`, against
a real Redis in CI). A consumer takes it from here and keeps no copy. The amendment of 2026-12-05 in ADR-0004 records the
move.

The order is cheap before dear: size, strict decode, the time window, one store round trip for the record and the deny
list, the signature, and only then the replay claim, so a forged request never writes to the store. A refusal is a
`error::Reason` from a closed set; the caller chooses the HTTP answer.

## The prefixes

`keys::KeyPrefixes::new(records)` names the prefix of the identity provider's records and the deny lists
(`<records>cert:{<kid>}`, `<records>deny:...`). The replay claims, the rate counters and the WebSocket seats
(`<replay>replay:...`, `<replay>rl:...`, `<replay>ws:...`) go under a second prefix, set with `.with_replay(...)`. It
defaults to the first, so services that share one replay set (the gateway and the edge) change nothing. A service that
must write only its own keys, with its own Redis user, sets its own replay prefix: it needs read access to the records'
and the deny lists' keys and write access to its own.

## The signed body

The only wire for a body is `application/vnd.another.cose+cbor-seq; v=1`, whose codec is `adam-cose-stream`. It has two
forms, told apart by the first item (`Incoming::parse`):

| Form | When | How the verifier decides |
|---|---|---|
| Single message | A body of at most 4096 bytes. One `COSE_Sign1` that attaches the body, with the configuration and the claims in its protected header. There is no `Stream-Header`. | `admit` checks the media type and returns `Plan::Message`; the caller reads the body (at most `verify::MAX_MESSAGE_WIRE` bytes) and calls `PendingMessage::finish`, which returns the identity, the inner content type and the inner body. |
| Stream | A larger body. Item 0 is the configuration, item 1 the header, then chained chunks. `Stream-Header` holds items 0 and 1 (at most 4096 characters). | `admit` decides on the header and returns `Plan::Stream`; the caller feeds the body to its `StreamBody` and forwards what verifies. |

A request with a signed body but no `Request-Signature` and no `Stream-Header` is a single message when its `Content-Type`
is of the family `application/vnd.another.cose` (`verify::is_signed_body`). An unknown `v`, no `v`, or the type of the
wire before this one is `Reason::UnsupportedMediaType`, which a caller answers with 415. A stream's item 0 that is not the
one its header signs is `Reason::ConfigMismatch`, and a stream whose first item is the header is `Reason::MissingConfig`.
`Reason::as_str` gives their names for logs and metrics.

`sign::Signer::signed_body` writes what a client sends: a single message up to `sign::MESSAGE_MAX` (4096) bytes, a stream
of `sign::STREAM_CHUNK` bytes above that.

The caller supplies the audience a signature must name (`verify::Policy`). Services that share one replay prefix also
share the replay set and the key's rate counter: a signature made for one audience never verifies for the other.

## Tests

```sh
cargo test -p adam-request-verify
```

They run the [vectors](../../vectors/README.md) (`cose-signatures`: the request signatures, the sealed records and both
forms of the signed body), `tests/signed_body.rs` (the threshold, the 415, replay, size), the conformance suite on the
in-memory store, the record cache, one record per workload kind (`tests/kinds.rs`) and the key names (`src/keys.rs`).
