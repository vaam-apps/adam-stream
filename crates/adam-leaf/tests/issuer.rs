//! The `issuer` adapter against a fake issuer on a loopback socket: the request it sends (path, bearer, CBOR input with
//! the CSR and the audience) and what it does with each answer of leaf/v1.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use adam_leaf::{Issuer, LeafError, LeafSource};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use common::{TestCa, csr_spki};
use jiff::{SignedDuration, Timestamp};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

/// What the fake issuer saw.
#[derive(Debug, Default)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn get<'a>(v: &'a Value, k: &str) -> &'a Value {
    &v.as_map()
        .unwrap()
        .iter()
        .find(|(kk, _)| kk.as_text() == Some(k))
        .unwrap()
        .1
}

/// Serves one request: answers `status` and the CBOR `answer(csr)` builds.
async fn serve_once(
    status: u16,
    answer: impl Fn(&[u8]) -> Value + Send + 'static,
) -> (String, tokio::task::JoinHandle<Seen>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let (head, body) = loop {
            let n = s.read(&mut chunk).await.unwrap();
            buf.extend_from_slice(&chunk[..n]);
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..i]).to_string();
                let len: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap();
                while buf.len() < i + 4 + len {
                    let n = s.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..n]);
                }
                break (head, buf[i + 4..i + 4 + len].to_vec());
            }
        };
        let input: Value = ciborium::from_reader(&body[..]).unwrap();
        let csr = URL_SAFE_NO_PAD
            .decode(get(get(&input, "args"), "csr").as_text().unwrap())
            .unwrap();
        let mut out = Vec::new();
        ciborium::into_writer(&answer(&csr), &mut out).unwrap();
        let reply = format!(
            "HTTP/1.1 {status} X\r\ncontent-type: application/cbor\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            out.len()
        );
        s.write_all(reply.as_bytes()).await.unwrap();
        s.write_all(&out).await.unwrap();
        Seen { head, body }
    });
    (base, task)
}

fn token_file() -> tempfile_path::Temp {
    tempfile_path::Temp::with("projected-token-value\n")
}

/// A temporary file without a dependency: removed on drop.
mod tempfile_path {
    pub struct Temp(pub std::path::PathBuf);
    impl Temp {
        pub fn with(content: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "adam-leaf-test-{}-{}",
                std::process::id(),
                rand()
            ));
            std::fs::write(&p, content).unwrap();
            Self(p)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    fn rand() -> u64 {
        let mut b = [0u8; 8];
        aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut b).unwrap();
        u64::from_le_bytes(b)
    }
}

#[tokio::test]
async fn an_issued_leaf_is_for_the_key_in_the_csr_and_the_call_carries_the_token_and_audience() {
    let ca = Arc::new(TestCa::new());
    let ca2 = ca.clone();
    let (base, seen) = serve_once(200, move |csr| {
        let now = Timestamp::now();
        let leaf = ca2.issue(&csr_spki(csr), now, now + SignedDuration::from_secs(86_400));
        let kid = hex::encode(&adam_cose_stream::sha256(&leaf)[..8]);
        Value::Map(vec![
            (
                text("chain"),
                Value::Array(vec![
                    text(&URL_SAFE_NO_PAD.encode(&leaf)),
                    text(&URL_SAFE_NO_PAD.encode(ca2.cert())),
                ]),
            ),
            (text("kid"), text(&kid)),
            (text("notBefore"), text(&now.to_string())),
            (
                text("notAfter"),
                text(&(now + SignedDuration::from_secs(86_400)).to_string()),
            ),
        ])
    })
    .await;
    let token = token_file();
    let issuer = Issuer::new(base, "another-idp", &token.0).unwrap();
    let leaf = issuer.leaf().await.unwrap();
    assert_eq!(leaf.chain().len(), 2);

    let seen = seen.await.unwrap();
    assert!(
        seen.head
            .starts_with("POST /rpc/procedure.issueLeaf HTTP/1.1"),
        "{}",
        seen.head
    );
    let lower = seen.head.to_ascii_lowercase();
    assert!(
        lower.contains("authorization: bearer projected-token-value\r\n"),
        "the token, trimmed"
    );
    assert!(lower.contains("content-type: application/cbor"));
    let input: Value = ciborium::from_reader(&seen.body[..]).unwrap();
    assert_eq!(
        get(get(&input, "args"), "audience").as_text(),
        Some("another-idp")
    );
}

#[tokio::test]
async fn a_kid_that_is_not_the_leafs_is_refused() {
    let ca = Arc::new(TestCa::new());
    let ca2 = ca.clone();
    let (base, _seen) = serve_once(200, move |csr| {
        let now = Timestamp::now();
        let leaf = ca2.issue(&csr_spki(csr), now, now + SignedDuration::from_secs(86_400));
        Value::Map(vec![
            (
                text("chain"),
                Value::Array(vec![text(&URL_SAFE_NO_PAD.encode(&leaf))]),
            ),
            (text("kid"), text("0000000000000000")),
        ])
    })
    .await;
    let token = token_file();
    let err = Issuer::new(base, "another-idp", &token.0)
        .unwrap()
        .leaf()
        .await
        .unwrap_err();
    assert!(matches!(err, LeafError::BadAnswer(_)), "{err}");
}

#[tokio::test]
async fn each_refusal_maps_to_its_error() {
    for (status, code, want) in [
        (403u16, "not_allowed", "NotAllowed"),
        (429, "cap", "Cap"),
        (400, "bad_csr", "BadRequest"),
        (503, "unavailable", "Unavailable"),
    ] {
        let (base, _seen) = serve_once(status, move |_| {
            Value::Map(vec![(
                text("error"),
                Value::Map(vec![(text("code"), text(code))]),
            )])
        })
        .await;
        let token = token_file();
        let err = Issuer::new(base, "another-idp", &token.0)
            .unwrap()
            .leaf()
            .await
            .unwrap_err();
        assert!(format!("{err:?}").starts_with(want), "{status}: {err:?}");
        if let LeafError::BadRequest(c) = &err {
            assert_eq!(c, "bad_csr");
        }
    }
}

#[tokio::test]
async fn no_token_file_is_an_error_before_any_call() {
    let issuer = Issuer::new("http://127.0.0.1:9", "another-idp", "/nonexistent/token").unwrap();
    assert!(matches!(
        issuer.leaf().await,
        Err(LeafError::Read {
            what: "the token",
            ..
        })
    ));
}
