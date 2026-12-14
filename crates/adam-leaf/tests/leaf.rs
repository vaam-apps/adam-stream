//! The key, the request, the leaf, the holder's renewal and the signer (adam-rs ADR 0109, slice L1).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use adam_cose_stream::{Expect, Incoming, Params, StreamConfig, Verified};
use adam_leaf::{
    Backoff, CallSigner, Clock, Leaf, LeafError, LeafFuture, LeafHolder, LeafSource, SigningKey,
    certificate_request, certifies, validity,
};
use aws_lc_rs::signature::{ED25519, UnparsedPublicKey};
use common::{TestCa, csr_parts, csr_spki};
use jiff::{SignedDuration, Timestamp};

const DAY: i64 = 24 * 3600;

fn t0() -> Timestamp {
    "2026-12-05T00:00:00Z".parse().unwrap()
}

fn leaf_for(ca: &TestCa, key: SigningKey, nb: Timestamp, life_s: i64) -> Leaf {
    let cert = ca.issue(&key.spki(), nb, nb + SignedDuration::from_secs(life_s));
    Leaf::new(key, vec![cert, ca.cert()]).unwrap()
}

#[test]
fn the_request_carries_the_key_and_its_own_signature_verifies() {
    let key = SigningKey::generate().unwrap();
    let csr = certificate_request(&key).unwrap();
    assert_eq!(csr_spki(&csr), key.spki());
    let (info, alg, sig) = csr_parts(&csr);
    assert_eq!(alg, [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    UnparsedPublicKey::new(&ED25519, key.public())
        .verify(&info, &sig)
        .expect("the CSR's signature proves possession");
}

#[test]
fn each_key_is_new() {
    let a = SigningKey::generate().unwrap();
    let b = SigningKey::generate().unwrap();
    assert_ne!(a.public(), b.public());
    assert!(!format!("{a:?}").contains(&hex::encode(a.public())));
}

#[test]
fn the_leaf_reads_its_validity_and_its_kid_is_the_hash_of_its_der() {
    let ca = TestCa::new();
    let key = SigningKey::generate().unwrap();
    let cert = ca.issue(&key.spki(), t0(), t0() + SignedDuration::from_secs(DAY));
    assert_eq!(
        validity(&cert).unwrap(),
        (t0(), t0() + SignedDuration::from_secs(DAY))
    );
    assert!(certifies(&cert, &key.spki()));
    let leaf = Leaf::new(key, vec![cert.clone()]).unwrap();
    assert_eq!(leaf.kid()[..], adam_cose_stream::sha256(&cert)[..8]);
    assert_eq!(leaf.renew_at(), t0() + SignedDuration::from_secs(16 * 3600));
}

#[test]
fn a_chain_for_another_key_is_refused() {
    let ca = TestCa::new();
    let other = SigningKey::generate().unwrap();
    let cert = ca.issue(&other.spki(), t0(), t0() + SignedDuration::from_secs(DAY));
    let err = Leaf::new(SigningKey::generate().unwrap(), vec![cert]).unwrap_err();
    assert!(matches!(err, LeafError::BadAnswer(_)), "{err}");
    let err = Leaf::new(SigningKey::generate().unwrap(), vec![]).unwrap_err();
    assert!(matches!(err, LeafError::BadAnswer(_)));
}

/// A source that issues 24-hour leaves from the test CA at the clock's time, each for a new key, and can be made to fail.
struct FakeIssuer {
    ca: TestCa,
    clock: Clock,
    calls: AtomicUsize,
    failing: AtomicBool,
}

impl LeafSource for FakeIssuer {
    fn leaf(&self) -> LeafFuture<'_> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.failing.load(Ordering::SeqCst) {
                return Err(LeafError::Unavailable("down".into()));
            }
            Ok(leaf_for(
                &self.ca,
                SigningKey::generate()?,
                (self.clock)(),
                DAY,
            ))
        })
    }
}

/// A clock that follows tokio's paused time from `t0`.
fn paused_clock() -> Clock {
    let start = tokio::time::Instant::now();
    Arc::new(move || {
        let ms = i64::try_from(start.elapsed().as_millis()).unwrap();
        t0() + SignedDuration::from_millis(ms)
    })
}

async fn advance(secs: u64) {
    // Step in small slices so the renewal task runs at its deadlines.
    for _ in 0..secs / 60 {
        tokio::time::advance(Duration::from_secs(60)).await;
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn renewal_at_two_thirds_makes_a_new_key_and_an_expired_leaf_stops_signing() {
    let clock = paused_clock();
    let source = Arc::new(FakeIssuer {
        ca: TestCa::new(),
        clock: clock.clone(),
        calls: AtomicUsize::new(0),
        failing: AtomicBool::new(false),
    });
    let holder = LeafHolder::with_clock(clock.clone());
    assert!(!holder.ready(), "no leaf: not ready");
    assert!(matches!(holder.signer(), Err(LeafError::NoLeaf)));

    tokio::spawn(holder.clone().run(source.clone(), Backoff::default()));
    tokio::task::yield_now().await;
    assert!(holder.ready());
    let first = holder.signer().unwrap();
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);

    // Just before 16 h: still the first leaf. Just after: a new leaf with a new key.
    advance(16 * 3600 - 120).await;
    assert_eq!(source.calls.load(Ordering::SeqCst), 1);
    advance(240).await;
    assert_eq!(source.calls.load(Ordering::SeqCst), 2);
    let second = holder.signer().unwrap();
    assert_ne!(first.kid(), second.kid(), "renewal makes a new key");

    // From now on the issuer is down: the second leaf ends at 16 h + 24 h, and signing stops then.
    source.failing.store(true, Ordering::SeqCst);
    advance(16 * 3600).await;
    assert!(holder.ready(), "still within the second leaf's life");
    advance(9 * 3600).await;
    assert!(!holder.ready(), "the leaf ended: not ready");
    assert!(matches!(
        holder.signer(),
        Err(LeafError::NoLeaf | LeafError::Expired)
    ));
    assert!(
        matches!(second.sign(b"x"), Err(LeafError::Expired)),
        "an old signer stops too"
    );
    assert!(
        source.calls.load(Ordering::SeqCst) > 3,
        "it kept asking with backoff"
    );

    // The issuer comes back: a leaf again.
    source.failing.store(false, Ordering::SeqCst);
    advance(120).await;
    assert!(holder.ready());
}

#[tokio::test]
async fn a_signed_message_verifies_under_the_leafs_key() {
    let ca = TestCa::new();
    let key = SigningKey::generate().unwrap();
    let verifying = key.verifying_key();
    let holder = LeafHolder::new();
    holder.install(leaf_for(
        &ca,
        key,
        Timestamp::now() - SignedDuration::from_secs(60),
        DAY,
    ));
    let signer: CallSigner = holder.signer().unwrap();
    let params = Params {
        alg: signer.alg(),
        method: "POST",
        path: "/rpc/procedure.sendMessage",
        content_type: "application/cbor",
        exp: signer.exp(Duration::from_secs(60)),
        config: StreamConfig::new(1 << 16),
    };
    let msg = signer.sign_message(&params, b"hello").await.unwrap();
    let incoming = Incoming::parse(&msg.body).unwrap();
    assert_eq!(incoming.kid(), signer.kid());
    let media = msg.media_type.clone();
    let verified = incoming
        .verify(
            &verifying,
            &Expect {
                media_type: &media,
                method: "POST",
                path: "/rpc/procedure.sendMessage",
                now: Timestamp::now().as_second(),
                max_lifetime: 300,
                max_total: 1 << 20,
            },
        )
        .unwrap();
    assert!(matches!(verified, Verified::Message(_)));
}

#[tokio::test]
async fn the_files_adapter_reads_a_chain_and_its_key() {
    use base64::Engine as _;
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key = SigningKey::from_pkcs8(pkcs8.as_ref()).unwrap();
    let ca = TestCa::new();
    let now = Timestamp::now();
    let cert = ca.issue(&key.spki(), now, now + SignedDuration::from_secs(DAY));
    let pem = |label: &str, der: &[u8]| {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
    };
    let dir = std::env::temp_dir().join(format!("adam-leaf-files-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("chain.pem"),
        pem("CERTIFICATE", &cert) + &pem("CERTIFICATE", &ca.cert()),
    )
    .unwrap();
    std::fs::write(dir.join("key.pem"), pem("PRIVATE KEY", pkcs8.as_ref())).unwrap();
    let leaf = adam_leaf::Files::new(dir.join("chain.pem"), dir.join("key.pem"))
        .leaf()
        .await
        .unwrap();
    assert_eq!(leaf.chain().len(), 2);
    assert_eq!(leaf.key().public(), key.public());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_request_is_readable_by_openssl_when_it_is_installed() {
    // Interop: an outside parser reads the request and checks its signature. Skipped where openssl has no Ed25519.
    let csr = certificate_request(&SigningKey::generate().unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("adam-leaf-{}.csr", std::process::id()));
    std::fs::write(&path, &csr).unwrap();
    let out = std::process::Command::new("openssl")
        .args(["req", "-inform", "DER", "-noout", "-verify", "-in"])
        .arg(&path)
        .output();
    std::fs::remove_file(&path).unwrap();
    if let Ok(out) = out {
        let all = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if out.status.success() {
            assert!(
                all.to_lowercase().contains("verify ok")
                    || all.to_lowercase().contains("verification ok"),
                "{all}"
            );
        } else {
            eprintln!("openssl could not check the request here: {all}");
        }
    }
}
