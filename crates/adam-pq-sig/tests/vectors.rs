//! The composite signature ML-DSA-65 + Ed25519 against two vector files.
//!
//! `vectors/pq-composite/rfc10073-mldsa65-ed25519.test-only.json` is the known-answer test of RFC 10073, copied by hand.
//! `vectors/pq-composite/composite-ml-dsa-65-ed25519.json` is written by `write_the_vectors` from the cases below, never
//! by hand; `the_vectors_are_current` fails when the file and the cases differ.
//!
//! ```sh
//! cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors
//! ```

use adam_pq_sig::{
    COSE_ALG, Error, JOSE_ALG, LABEL, PREFIX, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature,
    SigningKey,
};
use aws_lc_rs::signature::Ed25519KeyPair;
use ml_dsa::{MlDsa65, Seed, SigningKey as MlKey};
use serde_json::{Value as J, json};

fn dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/pq-composite")
}

fn unhex(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

/// Made-up keys: counting bytes. They guard nothing.
fn seeds(first: u8) -> Vec<u8> {
    (0..64u8).map(|i| first.wrapping_add(i)).collect()
}

fn key(first: u8) -> SigningKey {
    SigningKey::from_bytes(&seeds(first)).unwrap()
}

fn messages() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", vec![]),
        ("short", b"adam-pq-sig test message".to_vec()),
        ("long", (0..=255u8).cycle().take(1000).collect()),
    ]
}

/// A signature of `message` under `label` instead of the algorithm's own, built from the components.
fn sign_with_label(seed: &[u8], label: &[u8], message: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest::{SHA512, digest};
    let mut m = PREFIX.to_vec();
    m.extend_from_slice(label);
    m.push(0);
    m.extend_from_slice(digest(&SHA512, message).as_ref());
    let ml = MlKey::<MlDsa65>::from_seed(&Seed::try_from(&seed[..32]).unwrap());
    let ml_sig = ml
        .expanded_key()
        .sign_deterministic(&m, label)
        .unwrap()
        .encode();
    let ed = Ed25519KeyPair::from_seed_unchecked(&seed[32..]).unwrap();
    [ml_sig.as_slice(), ed.sign(&m).as_ref()].concat()
}

fn flip(mut b: Vec<u8>, at: usize) -> Vec<u8> {
    b[at] ^= 0x01;
    b
}

fn cases() -> Vec<J> {
    let k = key(0);
    let other = key(0x40);
    let mut out = Vec::new();
    for (name, m) in messages() {
        let sig = k.sign(&m).unwrap().as_bytes().to_vec();
        out.push(json!({"name": format!("valid_{name}"), "message": hex::encode(&m), "signature": hex::encode(&sig), "valid": true}));
    }
    let m = b"adam-pq-sig test message".to_vec();
    let good = k.sign(&m).unwrap().as_bytes().to_vec();
    let neg = |name: &str, msg: &[u8], sig: Vec<u8>, pk: &PublicKey, error: &str| json!({"name": name, "message": hex::encode(msg), "signature": hex::encode(sig), "public_key": hex::encode(pk.as_bytes()), "valid": false, "error": error});
    let pk = k.public_key();
    out.push(neg(
        "flipped_bit_in_ml_dsa_part",
        &m,
        flip(good.clone(), 100),
        pk,
        "bad_signature",
    ));
    out.push(neg(
        "flipped_bit_in_ed25519_part",
        &m,
        flip(good.clone(), SIGNATURE_LEN - 10),
        pk,
        "bad_signature",
    ));
    out.push(neg(
        "flipped_bit_in_message",
        b"adam-pq-sig test messagf",
        good.clone(),
        pk,
        "bad_signature",
    ));
    out.push(neg(
        "wrong_public_key",
        &m,
        good.clone(),
        other.public_key(),
        "bad_signature",
    ));
    let wrong = sign_with_label(&seeds(0), b"COMPSIG-MLDSA65-ECDSA-P256-SHA512", &m);
    out.push(neg("wrong_label", &m, wrong, pk, "bad_signature"));
    let no_label = sign_with_label(&seeds(0), b"", &m);
    out.push(neg("empty_label", &m, no_label, pk, "bad_signature"));
    out.push(neg(
        "truncated",
        &m,
        good[..SIGNATURE_LEN - 1].to_vec(),
        pk,
        "bad_signature_length",
    ));
    out.push(neg(
        "extended",
        &m,
        [good.clone(), vec![0]].concat(),
        pk,
        "bad_signature_length",
    ));
    out.push(neg(
        "ml_dsa_part_only",
        &m,
        good[..3309].to_vec(),
        pk,
        "bad_signature_length",
    ));
    let mut zero_ed = good.clone();
    zero_ed[3309..].fill(0);
    out.push(neg("ed25519_part_zeroed", &m, zero_ed, pk, "bad_signature"));
    let mut swapped = good[3309..].to_vec();
    swapped.extend_from_slice(&good[..3309]);
    out.push(neg(
        "parts_swapped",
        &m,
        swapped[..SIGNATURE_LEN].to_vec(),
        pk,
        "bad_signature",
    ));
    out
}

fn file() -> J {
    let k = key(0);
    json!({
        "about": "Test vectors of the composite signature ML-DSA-65 + Ed25519 (adam-pq-sig). Written by `write_the_vectors` in crates/adam-pq-sig/tests/vectors.rs. The keys are made up (counting bytes) and test-only.",
        "cose_alg": COSE_ALG,
        "cose_alg_status": "provisional: may change at IANA assignment",
        "jose_alg": JOSE_ALG,
        "label": std::str::from_utf8(LABEL).unwrap(),
        "prefix": std::str::from_utf8(PREFIX).unwrap(),
        "ml_dsa_context": "the label",
        "pre_hash": "SHA-512",
        "application_context": "empty",
        "private_key": hex::encode(seeds(0)),
        "public_key": hex::encode(k.public_key().as_bytes()),
        "cases": cases(),
    })
}

#[test]
#[ignore = "writes the vector file"]
fn write_the_vectors() {
    let mut s = serde_json::to_string_pretty(&file()).unwrap();
    s.push('\n');
    std::fs::write(dir().join("composite-ml-dsa-65-ed25519.json"), s).unwrap();
}

#[test]
fn the_vectors_are_current() {
    let on_disk: J = serde_json::from_str(
        &std::fs::read_to_string(dir().join("composite-ml-dsa-65-ed25519.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        on_disk,
        file(),
        "run: cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors"
    );
}

#[test]
fn every_vector() {
    let f: J = serde_json::from_str(
        &std::fs::read_to_string(dir().join("composite-ml-dsa-65-ed25519.json")).unwrap(),
    )
    .unwrap();
    let default_pk = PublicKey::from_bytes(&unhex(&f["public_key"])).unwrap();
    let mut valid = 0;
    let mut invalid = 0;
    for c in f["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let pk = c.get("public_key").map_or_else(
            || default_pk.clone(),
            |p| PublicKey::from_bytes(&unhex(p)).unwrap(),
        );
        let got = Signature::from_bytes(&unhex(&c["signature"]))
            .and_then(|s| pk.verify(&unhex(&c["message"]), &s));
        if c["valid"].as_bool().unwrap() {
            got.unwrap_or_else(|e| panic!("{name}: {e}"));
            valid += 1;
        } else {
            assert_eq!(
                got.unwrap_err().as_str(),
                c["error"].as_str().unwrap(),
                "{name}"
            );
            invalid += 1;
        }
    }
    assert!(valid >= 3 && invalid >= 10);
}

#[test]
fn the_rfc_10073_known_answer_verifies() {
    let f: J = serde_json::from_str(
        &std::fs::read_to_string(dir().join("rfc10073-mldsa65-ed25519.test-only.json")).unwrap(),
    )
    .unwrap();
    let m = f["message_ascii"].as_str().unwrap().as_bytes();
    let k = SigningKey::from_bytes(&unhex(&f["sk"])).unwrap();
    // The private key serialization and the key derivation are the RFC's.
    assert_eq!(
        k.public_key().as_bytes().as_slice(),
        unhex(&f["pk"]).as_slice()
    );
    assert_eq!(unhex(&f["pk"]).len(), PUBLIC_KEY_LEN);
    // The RFC's signature over the message with an empty context verifies: the prefix, the label, the pre-hash, the
    // ML-DSA context and the Ed25519 input are the RFC's.
    let pk = PublicKey::from_bytes(&unhex(&f["pk"])).unwrap();
    let s = Signature::from_bytes(&unhex(&f["s"])).unwrap();
    pk.verify(m, &s).unwrap();
    // The signature made with the application context does not verify as an empty-context signature.
    let sc = Signature::from_bytes(&unhex(&f["sWithContext"])).unwrap();
    assert_eq!(pk.verify(m, &sc), Err(Error::BadSignature));
    // Our own signature of the same message verifies too.
    pk.verify(m, &k.sign(m).unwrap()).unwrap();
}

#[test]
fn signing_is_deterministic_and_keys_are_checked() {
    let k = key(0);
    assert_eq!(k.sign(b"x").unwrap(), k.sign(b"x").unwrap());
    assert_eq!(SigningKey::from_bytes(&[0; 63]).unwrap_err(), Error::BadKey);
    assert_eq!(
        PublicKey::from_bytes(&[0; 1983]).unwrap_err(),
        Error::BadKey
    );
    assert_eq!(
        Signature::from_bytes(&[0; 3372]).unwrap_err(),
        Error::BadSignatureLength
    );
    assert_eq!(format!("{k:?}"), "SigningKey(ML-DSA-65-Ed25519)");
}

#[test]
fn the_message_representative_is_the_rfcs() {
    // RFC 10073 Appendix D builds M' for message 00..09 with the ECDSA label; the construction is the same for ours.
    // PH(M) of that message is SHA-512 and begins 0f89ee1f.
    let m: Vec<u8> = (0..10).collect();
    let r = adam_pq_sig::message_representative(&m);
    assert_eq!(&r[..32], PREFIX);
    assert_eq!(&r[32..62], LABEL);
    assert_eq!(r[62], 0);
    assert_eq!(hex::encode(&r[63..67]), "0f89ee1f");
    assert_eq!(r.len(), 32 + 30 + 1 + 64);
}
