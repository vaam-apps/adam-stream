# adam-leaf

A workload's own signing leaf, for the agents and the orchestrator we build. The decision is
[ADR-0003](../../docs/adr/0003-the-leaf-contract-and-the-workload-signer-live-beside-the-codec.md) of this repository,
after adam-rs ADR 0109.

| Part | What it does |
|---|---|
| `SigningKey` | An Ed25519 key made in memory at start (or a P-256 or Ed25519 PKCS#8 key from the `Files` adapter). No accessor for the private half, no `Clone`, a `Debug` that prints only the algorithm. |
| `certificate_request` | The PKCS#10 request for the key, signed by it. The issuer ignores its subject. |
| `LeafSource` | The port. `Issuer` sends the request and the pod's projected service-account token to `POST <base>/rpc/procedure.issueLeaf` ([`schema/leaf.cstack`](../../schema/leaf.cstack)); `Files` reads a PEM chain and a PEM PKCS#8 key. |
| `LeafHolder` | Holds the leaf; `run` asks at start, then at two thirds of each leaf's life, with backoff after a failure; `ready` is the readiness check; a leaf that ends without a renewal is dropped. |
| `CallSigner` | Signs on the compact signed wire of `adam-cose-stream`: `sign_message` for a single message, `sign` for a stream encoder. It refuses once the leaf ended. |
| `forbid_memory_dumps` | `PR_SET_DUMPABLE` 0 on Linux: no core file, no same-user reader of the process's memory. |

## Use

```rust,ignore
adam_leaf::forbid_memory_dumps()?;                       // first thing in main
let holder = adam_leaf::LeafHolder::new();
let issuer = adam_leaf::Issuer::new(issuer_url, "another-idp", token_path)?;
tokio::spawn(holder.clone().run(std::sync::Arc::new(issuer), Default::default()));
// readiness: holder.ready(); signing: holder.signer()?.sign_message(&params, body).await?
```

The pod projects a service-account token with the issuer's name as its audience and a lifetime of at most 10 minutes;
the adapter reads the file at every call, because the kubelet rotates it. The issuer is reached over plain HTTP inside the
cluster: the crate links no TLS stack.

## Refusals

| Answer | Error | Retried |
|---|---|---|
| 403 `not_allowed` | `LeafError::NotAllowed` | yes, with backoff (an allow-list entry may be added) |
| 429 `cap` | `LeafError::Cap` | yes |
| 400 `bad_csr`, `bad_key` | `LeafError::BadRequest` | yes |
| 503, timeout, connection | `LeafError::Unavailable` | yes |
| a chain for another key, a wrong `kid` | `LeafError::BadAnswer` | yes |

Nothing logs a key or a token: a log line names the `kid`.
