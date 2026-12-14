//! One test vector per workload kind: a record of kind `agent` and one of kind `orchestrator`, as the identity provider seals
//! them for a workload (sub `<kind>:<namespace>/<serviceaccount>`, device `<namespace>/<serviceaccount>`), verify and
//! expose their kind, so a consumer can refuse a kind it does not accept.

use adam_request_verify::cose::Key;
use adam_request_verify::error::Reason;
use adam_request_verify::sign::{Signer, seal};
use adam_request_verify::testkit::{FixedClock, MemoryStore};
use adam_request_verify::verify::{Identity, Limits, Plan, Policy, ReqView, Verifier};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

const NOW: i64 = 1_800_000_000;
const PATH: &str = "/v1/chat";

/// What a workload's record says, by kind.
struct Vector {
    kind: &'static str,
    namespace: &'static str,
    service_account: &'static str,
}

const VECTORS: [Vector; 2] = [
    Vector {
        kind: "agent",
        namespace: "agents-prod",
        service_account: "run-7f3a",
    },
    Vector {
        kind: "orchestrator",
        namespace: "orchestrator",
        service_account: "orchestrator",
    },
];

impl Vector {
    fn sub(&self) -> String {
        format!("{}:{}/{}", self.kind, self.namespace, self.service_account)
    }

    fn device(&self) -> String {
        format!("{}/{}", self.namespace, self.service_account)
    }
}

async fn admit(vector: &Vector, p256: bool) -> Result<Identity, Reason> {
    let idp = Ed25519KeyPair::from_pkcs8(
        Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    let signer = Signer::generate(!p256);
    let store = MemoryStore::new();
    let record = signer.record(
        &vector.sub(),
        &vector.device(),
        vector.kind,
        NOW - 100,
        NOW + 10_000,
    );
    store
        .put(&signer.kid, &seal(&idp, &signer.kid, &record))
        .await;
    let verifier = Verifier::new(
        store.clone(),
        store.clone(),
        store,
        FixedClock::at(NOW),
        Key {
            ed25519: true,
            public: idp.public_key().as_ref().to_vec(),
        },
        Limits::default(),
    );
    let signature = signer.request_signature("gateway", "GET", PATH, None, &[], NOW);
    let view = ReqView {
        method: "GET",
        addr: None,
        path: PATH,
        query: None,
        request_signature: Some(&signature),
        stream_header: None,
        content_type: None,
        has_body: false,
        content_length: None,
    };
    let policy = Policy {
        audience: "gateway",
        max_body: 1 << 20,
        max_stream: 1 << 20,
    };
    match verifier.admit(&view, &policy).await? {
        Plan::Done(identity) => Ok(identity),
        _ => panic!("a call with no body is decided at once"),
    }
}

#[tokio::test]
async fn a_workload_record_verifies_and_exposes_its_kind() {
    for vector in &VECTORS {
        for p256 in [false, true] {
            let id = admit(vector, p256).await.expect("the call verifies");
            assert_eq!(id.kind, vector.kind);
            assert_eq!(id.sub, vector.sub());
            assert_eq!(id.device, vector.device());
        }
    }
}

#[tokio::test]
async fn a_consumer_refuses_a_kind_it_does_not_accept() {
    let accepts_agents = ["agent"];
    let accepts_orchestrator = ["orchestrator"];
    for vector in &VECTORS {
        let id = admit(vector, false).await.unwrap();
        assert_eq!(
            accepts_agents.contains(&id.kind.as_str()),
            vector.kind == "agent"
        );
        assert_eq!(
            accepts_orchestrator.contains(&id.kind.as_str()),
            vector.kind == "orchestrator"
        );
    }
}
