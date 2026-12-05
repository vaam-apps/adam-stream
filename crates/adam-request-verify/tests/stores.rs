//! The in-memory store against the conformance suite every store adapter passes. An adapter (Redis, in each consumer) runs
//! the same `testkit::conformance` against its own store.

use adam_request_verify::testkit::{MemoryStore, conformance};

#[tokio::test]
async fn the_memory_store_conforms() {
    let store = MemoryStore::new();
    conformance(&*store, store.clone()).await;
}
