//! The five composite signatures against four kinds of vectors.
//!
//! - `draft-07-examples.test-only.json`: the COSE examples of `draft-ietf-jose-pq-composite-sigs-07` Appendix A.2,
//!   copied by hand. The crate must verify the draft's own signatures.
//! - `rfc10073-known-answers.test-only.json`: the known-answer tests of RFC 10073 Appendix E, copied by hand.
//! - `ml-dsa-*.json`: written by `write_the_vectors` from the cases below, never by hand. Signing is hedged and ECDSA
//!   draws a random nonce, so a signature cannot be compared byte by byte. `the_vectors_are_current` compares the keys,
//!   the messages, the case names and the expected errors, and fails when a file and the cases differ; `every_vector`
//!   verifies every signature in full. `ml-dsa-44-ed25519.json` and `ml-dsa-65-es256.json` hold the signatures
//!   written before signing became hedged: `write_the_vectors` leaves them as they are, and they still verify.
//!
//! ```sh
//! cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors
//! ```

use adam_pq_sig::{Algorithm, Error, PREFIX, PublicKey, Signature, SigningKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
};
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, Seed, SigningKey as MlKey};
use serde_json::{Value as J, json};

use Algorithm::{
    MlDsa44Ed25519 as ED, MlDsa44Es256 as ES44, MlDsa65Es256 as ES, MlDsa65Es384 as ES65_384,
    MlDsa87Es384 as ES87,
};

/// ML-DSA signature sizes (RFC 10073 Table 1).
const fn ml_len(alg: Algorithm) -> usize {
    match alg {
        ED | ES44 => 2420,
        ES | ES65_384 => 3309,
        ES87 => 4627,
    }
}

/// ML-DSA public key sizes (RFC 10073 Table 1).
const fn ml_public_len(alg: Algorithm) -> usize {
    match alg {
        ED | ES44 => 1312,
        ES | ES65_384 => 1952,
        ES87 => 2592,
    }
}

const fn is_p384(alg: Algorithm) -> bool {
    matches!(alg, ES65_384 | ES87)
}

/// The two algorithms whose vector files were written before signing became hedged.
const fn kept_as_released(alg: Algorithm) -> bool {
    matches!(alg, ED | ES)
}

fn dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/pq-composite")
}

fn read(name: &str) -> J {
    serde_json::from_str(&std::fs::read_to_string(dir().join(name)).unwrap()).unwrap()
}

fn unhex(v: &J) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn file_name(alg: Algorithm) -> &'static str {
    match alg {
        ED => "ml-dsa-44-ed25519.json",
        ES => "ml-dsa-65-es256.json",
        ES44 => "ml-dsa-44-es256.json",
        ES65_384 => "ml-dsa-65-es384.json",
        ES87 => "ml-dsa-87-es384.json",
    }
}

/// The `ECPrivateKey` of draft-07 section 4.2.2 (Table 3) for the curve of `alg`: fixed bytes around `d`.
fn ec_private_key(alg: Algorithm, d: &[u8]) -> Vec<u8> {
    let (before, after): (&[u8], &[u8]) = if is_p384(alg) {
        (
            &[0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30],
            &[0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22],
        )
    } else {
        (
            &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20],
            &[
                0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            ],
        )
    };
    [before, d, after].concat()
}

/// Made-up private keys: counting bytes. They guard nothing.
fn private_key(alg: Algorithm, first: u8) -> Vec<u8> {
    let count = |from: u8, n: u8| (0..n).map(|i| from.wrapping_add(i)).collect::<Vec<u8>>();
    if alg == ED {
        return count(first, 64);
    }
    let dlen = if is_p384(alg) { 48 } else { 32 };
    [
        count(first, 32),
        ec_private_key(alg, &count(first.wrapping_add(32), dlen)),
    ]
    .concat()
}

fn key(alg: Algorithm, first: u8) -> SigningKey {
    SigningKey::from_bytes(alg, &private_key(alg, first)).unwrap()
}

fn messages() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("empty", vec![]),
        ("short", b"adam-pq-sig test message".to_vec()),
        ("long", (0..=255u8).cycle().take(1000).collect()),
    ]
}

/// A signature of `message` under `label` instead of the algorithm's own, built from the components. The ML-DSA part is
/// deterministic here, which also shows that verification does not depend on the signing mode.
fn sign_with_label(alg: Algorithm, sk: &[u8], label: &[u8], message: &[u8]) -> Vec<u8> {
    // The representative of the algorithm, with its own label replaced by `label`.
    let own = adam_pq_sig::message_representative(alg, message);
    let ph = &own[PREFIX.len() + alg.label().len() + 1..];
    let mut m = PREFIX.to_vec();
    m.extend_from_slice(label);
    m.push(0);
    m.extend_from_slice(ph);
    let seed = Seed::try_from(&sk[..32]).unwrap();
    let ml_sig = match alg {
        ED | ES44 => MlKey::<MlDsa44>::from_seed(&seed)
            .expanded_key()
            .sign_deterministic(&m, label)
            .unwrap()
            .encode()
            .to_vec(),
        ES | ES65_384 => MlKey::<MlDsa65>::from_seed(&seed)
            .expanded_key()
            .sign_deterministic(&m, label)
            .unwrap()
            .encode()
            .to_vec(),
        ES87 => MlKey::<MlDsa87>::from_seed(&seed)
            .expanded_key()
            .sign_deterministic(&m, label)
            .unwrap()
            .encode()
            .to_vec(),
    };
    let trad = if alg == ED {
        Ed25519KeyPair::from_seed_unchecked(&sk[32..])
            .unwrap()
            .sign(&m)
            .as_ref()
            .to_vec()
    } else {
        let a = if is_p384(alg) {
            &ECDSA_P384_SHA384_ASN1_SIGNING
        } else {
            &ECDSA_P256_SHA256_ASN1_SIGNING
        };
        EcdsaKeyPair::from_private_key_der(a, &sk[32..])
            .unwrap()
            .sign(&SystemRandom::new(), &m)
            .unwrap()
            .as_ref()
            .to_vec()
    };
    [ml_sig, trad].concat()
}

fn flip(mut b: Vec<u8>, at: usize) -> Vec<u8> {
    b[at] ^= 0x01;
    b
}

/// A signature of the message with a DER part of at most 71 bytes, so a longer DER part is still in the length range.
fn short_signature(k: &SigningKey, m: &[u8]) -> Vec<u8> {
    loop {
        let s = k.sign(m).unwrap().as_bytes().to_vec();
        if s.len() < k.algorithm().max_signature_len() || k.algorithm() == ED {
            return s;
        }
    }
}

/// The DER `Ecdsa-Sig-Value` with the integer of `r` written with one redundant leading zero byte.
fn der_with_padded_r(der: &[u8]) -> Vec<u8> {
    assert_eq!(der[0], 0x30);
    assert_eq!(der[2], 0x02);
    let rl = usize::from(der[3]);
    let r = &der[4..4 + rl];
    let rest = &der[4 + rl..];
    let mut body = vec![0x02, u8::try_from(rl + 1).unwrap(), 0x00];
    body.extend_from_slice(r);
    body.extend_from_slice(rest);
    let mut out = vec![0x30, u8::try_from(body.len()).unwrap()];
    out.extend_from_slice(&body);
    out
}

fn cases(alg: Algorithm) -> Vec<J> {
    let k = key(alg, 0);
    let other = key(alg, 0x40);
    let ml = ml_len(alg);
    let mut out = Vec::new();
    for (name, m) in messages() {
        let sig = k.sign(&m).unwrap().as_bytes().to_vec();
        out.push(json!({"name": format!("valid_{name}"), "message": hex::encode(&m), "signature": hex::encode(&sig), "valid": true}));
    }
    let m = b"adam-pq-sig test message".to_vec();
    let good = short_signature(&k, &m);
    let pk = k.public_key();
    let neg = |name: &str, msg: &[u8], sig: Vec<u8>, pk: &[u8], error: &str| json!({"name": name, "message": hex::encode(msg), "signature": hex::encode(sig), "public_key": hex::encode(pk), "valid": false, "error": error});
    let pkb = pk.as_bytes();
    out.push(neg(
        "flipped_bit_in_ml_dsa_part",
        &m,
        flip(good.clone(), 100),
        pkb,
        "bad_signature",
    ));
    out.push(neg(
        "flipped_bit_in_traditional_part",
        &m,
        flip(good.clone(), good.len() - 10),
        pkb,
        "bad_signature",
    ));
    out.push(neg(
        "flipped_bit_in_message",
        b"adam-pq-sig test messagf",
        good.clone(),
        pkb,
        "bad_signature",
    ));
    out.push(neg(
        "wrong_public_key",
        &m,
        good.clone(),
        other.public_key().as_bytes(),
        "bad_signature",
    ));
    let other_label = Algorithm::ALL
        .into_iter()
        .find(|a| *a != alg)
        .unwrap()
        .label();
    let ecdsa = alg != ED;
    let sk = private_key(alg, 0);
    out.push(neg(
        "wrong_label",
        &m,
        sign_with_label(alg, &sk, other_label, &m),
        pkb,
        "bad_signature",
    ));
    out.push(neg(
        "empty_label",
        &m,
        sign_with_label(alg, &sk, b"", &m),
        pkb,
        "bad_signature",
    ));
    out.push(neg(
        "truncated",
        &m,
        good[..alg.min_signature_len() - 1].to_vec(),
        pkb,
        "bad_signature_length",
    ));
    out.push(neg(
        "extended",
        &m,
        [
            good.clone(),
            vec![0; alg.max_signature_len() - good.len() + 1],
        ]
        .concat(),
        pkb,
        "bad_signature_length",
    ));
    out.push(neg(
        "ml_dsa_part_only",
        &m,
        good[..ml].to_vec(),
        pkb,
        "bad_signature_length",
    ));
    let mut zero_trad = good.clone();
    zero_trad[ml..].fill(0);
    out.push(neg(
        "traditional_part_zeroed",
        &m,
        zero_trad,
        pkb,
        "bad_signature",
    ));
    // Swap the parts: the traditional part first. The total length is the same.
    let swapped = [&good[ml..], &good[..ml]].concat();
    out.push(neg("parts_swapped", &m, swapped, pkb, "bad_signature"));
    if ecdsa {
        // r and s as 64 raw bytes (RFC 7518 form) instead of DER.
        let mut raw = good[..ml].to_vec();
        raw.extend_from_slice(&[0x11; 64]);
        out.push(neg("ecdsa_part_not_der", &m, raw, pkb, "bad_signature"));
        // The DER of the real signature with a redundant leading zero in r: a valid number, a non-DER encoding.
        let padded = [&good[..ml], &der_with_padded_r(&good[ml..])].concat();
        out.push(neg(
            "ecdsa_der_not_minimal",
            &m,
            padded,
            pkb,
            "bad_signature",
        ));
        // One byte after the DER structure, inside the length range.
        let trailing = [good.clone(), vec![0]].concat();
        out.push(neg(
            "ecdsa_der_trailing_byte",
            &m,
            trailing,
            pkb,
            "bad_signature",
        ));
        let mut compressed = pkb.to_vec();
        compressed[ml_public_len(alg)] = 0x02; // after the ML-DSA key
        out.push(neg(
            "public_key_not_uncompressed",
            &m,
            good.clone(),
            &compressed,
            "bad_key",
        ));
        let mut off_curve = pkb.to_vec();
        let last = off_curve.len() - 1;
        off_curve[last] ^= 0x01;
        out.push(neg(
            "public_key_point_off_curve",
            &m,
            good.clone(),
            &off_curve,
            "bad_signature",
        ));
    }
    out
}

fn file(alg: Algorithm) -> J {
    let k = key(alg, 0);
    let (trad, pre_hash) = match alg {
        ED => ("Ed25519", "SHA-512"),
        ES44 => (
            "ECDSA P-256 with SHA-256, signature as a DER Ecdsa-Sig-Value",
            "SHA-256",
        ),
        ES => (
            "ECDSA P-256 with SHA-256, signature as a DER Ecdsa-Sig-Value",
            "SHA-512",
        ),
        ES65_384 | ES87 => (
            "ECDSA P-384 with SHA-384, signature as a DER Ecdsa-Sig-Value",
            "SHA-512",
        ),
    };
    json!({
        "about": format!("Test vectors of the composite signature {} (adam-pq-sig). Written by `write_the_vectors` in crates/adam-pq-sig/tests/vectors.rs. The keys are made up (counting bytes) and test-only.", alg.jose_alg()),
        "jose_alg": alg.jose_alg(),
        "cose_alg": alg.cose_alg(),
        "cose_alg_status": "provisional: requested by draft-ietf-jose-pq-composite-sigs-07, may change at IANA assignment",
        "label": std::str::from_utf8(alg.label()).unwrap(),
        "prefix": std::str::from_utf8(PREFIX).unwrap(),
        "ml_dsa_context": "the label",
        "traditional": trad,
        "pre_hash": pre_hash,
        "application_context": "empty",
        "private_key": hex::encode(private_key(alg, 0)),
        "public_key": hex::encode(k.public_key().as_bytes()),
        "cases": cases(alg),
    })
}

#[test]
#[ignore = "writes the vector files"]
fn write_the_vectors() {
    for alg in Algorithm::ALL {
        if kept_as_released(alg) {
            continue;
        }
        let mut s = serde_json::to_string_pretty(&file(alg)).unwrap();
        s.push('\n');
        std::fs::write(dir().join(file_name(alg)), s).unwrap();
    }
}

/// Signing is hedged and ECDSA draws a random nonce: compare everything but the signatures.
fn without_signatures(mut f: J) -> J {
    for c in f["cases"].as_array_mut().unwrap() {
        c.as_object_mut().unwrap().remove("signature");
    }
    f
}

#[test]
fn the_vectors_are_current() {
    for alg in Algorithm::ALL {
        let on_disk = read(file_name(alg));
        let now = file(alg);
        let names = |f: &J| {
            f["cases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&on_disk), names(&now), "{}", alg.jose_alg());
        assert_eq!(
            without_signatures(on_disk),
            without_signatures(now),
            "{}: run: cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors",
            alg.jose_alg()
        );
    }
}

#[test]
fn every_vector() {
    for alg in Algorithm::ALL {
        let f = read(file_name(alg));
        assert_eq!(f["jose_alg"], alg.jose_alg());
        assert_eq!(f["cose_alg"], alg.cose_alg());
        let default_pk = unhex(&f["public_key"]);
        let mut valid = 0;
        let mut invalid = 0;
        for c in f["cases"].as_array().unwrap() {
            let name = c["name"].as_str().unwrap();
            let pk_bytes = c
                .get("public_key")
                .map_or_else(|| default_pk.clone(), unhex);
            let got = PublicKey::from_bytes(alg, &pk_bytes).and_then(|pk| {
                let s = Signature::from_bytes(alg, &unhex(&c["signature"]))?;
                pk.verify(&unhex(&c["message"]), &s)
            });
            if c["valid"].as_bool().unwrap() {
                got.unwrap_or_else(|e| panic!("{}: {name}: {e}", alg.jose_alg()));
                valid += 1;
            } else {
                assert_eq!(
                    got.unwrap_err().as_str(),
                    c["error"].as_str().unwrap(),
                    "{}: {name}",
                    alg.jose_alg()
                );
                invalid += 1;
            }
        }
        assert!(valid >= 3 && invalid >= 10, "{}", alg.jose_alg());
    }
}

fn sorted(mut v: Vec<Algorithm>) -> Vec<i64> {
    v.sort_by_key(|a| a.cose_alg());
    v.iter().map(|a| a.cose_alg()).collect()
}

fn alg_of(name: &str) -> Algorithm {
    Algorithm::from_jose_alg(name).unwrap()
}

/// The COSE `Sig_structure` of a `COSE_Sign1` with the protected header `{1: alg, 4: kid}`, an empty `external_aad` and
/// `payload` (RFC 9052 section 4.4).
fn sig_structure(cose_alg: i64, kid: &[u8], payload: &[u8]) -> Vec<u8> {
    fn head(major: u8, n: usize) -> Vec<u8> {
        match n {
            0..=23 => vec![major << 5 | u8::try_from(n).unwrap()],
            24..=255 => vec![major << 5 | 24, u8::try_from(n).unwrap()],
            _ => panic!("too long for this helper"),
        }
    }
    let neg = usize::try_from(-1 - cose_alg).unwrap();
    let mut protected = vec![0xA2, 0x01];
    protected.extend(head(1, neg));
    protected.push(0x04);
    protected.extend(head(2, kid.len()));
    protected.extend_from_slice(kid);
    let mut out = vec![0x84];
    out.extend(head(3, 10));
    out.extend_from_slice(b"Signature1");
    out.extend(head(2, protected.len()));
    out.extend(protected);
    out.extend(head(2, 0));
    out.extend(head(2, payload.len()));
    out.extend_from_slice(payload);
    out
}

#[test]
fn the_draft_07_examples_verify() {
    let f = read("draft-07-examples.test-only.json");
    let mut seen = Vec::new();
    for e in f["examples"].as_array().unwrap() {
        let alg = alg_of(e["alg"].as_str().unwrap());
        seen.push(alg);
        assert_eq!(e["cose_alg"].as_i64().unwrap(), alg.cose_alg());
        let m = sig_structure(alg.cose_alg(), &unhex(&e["kid"]), &unhex(&e["payload"]));
        // The message representative is the draft's: the prefix, the label, the pre-hash and the Sig_structure.
        assert_eq!(
            adam_pq_sig::message_representative(alg, &m),
            unhex(&e["message_representative"]),
            "{}",
            alg.jose_alg()
        );
        // The draft's private key gives the draft's public key.
        let k = SigningKey::from_bytes(alg, &unhex(&e["private_key"])).unwrap();
        assert_eq!(
            k.public_key().as_bytes(),
            unhex(&e["public_key"]).as_slice()
        );
        // The draft's own signature verifies.
        let pk = PublicKey::from_bytes(alg, &unhex(&e["public_key"])).unwrap();
        let s = Signature::from_bytes(alg, &unhex(&e["signature"])).unwrap();
        pk.verify(&m, &s)
            .unwrap_or_else(|e| panic!("{}: {e}", alg.jose_alg()));
        // It is bound to the message.
        let other = sig_structure(alg.cose_alg(), &unhex(&e["kid"]), b"other payload");
        assert_eq!(pk.verify(&other, &s), Err(Error::BadSignature));
        // Our signature of the same message verifies too, and verifies under the draft's public key.
        pk.verify(&m, &k.sign(&m).unwrap()).unwrap();
    }
    assert_eq!(sorted(seen), sorted(Algorithm::ALL.to_vec()));
}

#[test]
fn the_rfc_10073_known_answers_verify() {
    let f = read("rfc10073-known-answers.test-only.json");
    let m = f["message_ascii"].as_str().unwrap().as_bytes();
    let mut seen = Vec::new();
    for c in f["cases"].as_array().unwrap() {
        let alg = alg_of(c["alg"].as_str().unwrap());
        seen.push(alg);
        let k = SigningKey::from_bytes(alg, &unhex(&c["sk"])).unwrap();
        // The private key serialization and the key derivation are the RFC's.
        assert_eq!(k.public_key().as_bytes(), unhex(&c["pk"]).as_slice());
        // The RFC's signature over the message with an empty context verifies: the prefix, the label, the pre-hash,
        // the ML-DSA context and the traditional input are the RFC's.
        let pk = PublicKey::from_bytes(alg, &unhex(&c["pk"])).unwrap();
        let s = Signature::from_bytes(alg, &unhex(&c["s"])).unwrap();
        pk.verify(m, &s).unwrap();
        // The signature made with the application context does not verify as an empty-context signature.
        let sc = Signature::from_bytes(alg, &unhex(&c["sWithContext"])).unwrap();
        assert_eq!(pk.verify(m, &sc), Err(Error::BadSignature));
        pk.verify(m, &k.sign(m).unwrap()).unwrap();
    }
    assert_eq!(sorted(seen), sorted(Algorithm::ALL.to_vec()));
}

#[test]
fn the_wire_values_are_the_drafts() {
    // Draft-07 Tables 4, 5 and 6: name, COSE number, label in hex, then the sizes of RFC 10073 Table 1 and the draft's
    // Table 1 for the traditional part: public key, private key, shortest and longest signature.
    type Row = (
        Algorithm,
        &'static str,
        i64,
        &'static str,
        (usize, usize, usize, usize),
    );
    let table: [Row; 5] = [
        (
            ES44,
            "ML-DSA-44-ES256",
            -54,
            "434f4d505349472d4d4c44534134342d45434453412d503235362d534841323536",
            (1312 + 65, 32 + 51, 2420 + 8, 2420 + 72),
        ),
        (
            ES,
            "ML-DSA-65-ES256",
            -55,
            "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132",
            (1952 + 65, 32 + 51, 3309 + 8, 3309 + 72),
        ),
        (
            ES65_384,
            "ML-DSA-65-ES384",
            -56,
            "434f4d505349472d4d4c44534136352d45434453412d503338342d534841353132",
            (1952 + 97, 32 + 64, 3309 + 8, 3309 + 104),
        ),
        (
            ES87,
            "ML-DSA-87-ES384",
            -57,
            "434f4d505349472d4d4c44534138372d45434453412d503338342d534841353132",
            (2592 + 97, 32 + 64, 4627 + 8, 4627 + 104),
        ),
        (
            ED,
            "ML-DSA-44-Ed25519",
            -58,
            "434f4d505349472d4d4c44534134342d456432353531392d534841353132",
            (1312 + 32, 32 + 32, 2420 + 64, 2420 + 64),
        ),
    ];
    for (a, name, cose, label, (pk, sk, min, max)) in table {
        assert_eq!(a.jose_alg(), name);
        assert_eq!(a.cose_alg(), cose);
        assert_eq!(hex::encode(a.label()), label);
        assert_eq!((a.public_key_len(), a.private_key_len()), (pk, sk));
        assert_eq!((a.min_signature_len(), a.max_signature_len()), (min, max));
        assert_eq!(Algorithm::from_cose_alg(cose), Some(a));
        assert_eq!(Algorithm::from_jose_alg(name), Some(a));
    }
    assert_eq!(
        hex::encode(PREFIX),
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
    );
    // Draft-06's algorithm and number are gone, and the numbers around the five are not ours.
    assert_eq!(Algorithm::from_cose_alg(-59), None);
    assert_eq!(Algorithm::from_cose_alg(-53), None);
    assert_eq!(Algorithm::from_jose_alg("ML-DSA-65-Ed25519"), None);
}

#[test]
fn signing_is_hedged_and_verification_is_not_changed() {
    for alg in Algorithm::ALL {
        let k = key(alg, 0);
        let (a, b) = (k.sign(b"x").unwrap(), k.sign(b"x").unwrap());
        let ml = ml_len(alg);
        // Two hedged ML-DSA parts of one message differ (the chance of a clash is 2^-256 and more).
        assert_ne!(a.as_bytes()[..ml], b.as_bytes()[..ml], "{}", alg.jose_alg());
        k.public_key().verify(b"x", &a).unwrap();
        k.public_key().verify(b"x", &b).unwrap();
        // A deterministic ML-DSA part, as before, still verifies under the same check.
        let sk = private_key(alg, 0);
        let det = sign_with_label(alg, &sk, alg.label(), b"x");
        let det = Signature::from_bytes(alg, &det).unwrap();
        k.public_key().verify(b"x", &det).unwrap();
    }
}

#[test]
fn the_released_vectors_still_verify() {
    // The two files written when signing was deterministic hold signatures that must keep verifying.
    for alg in [ED, ES] {
        let f = read(file_name(alg));
        let pk = PublicKey::from_bytes(alg, &unhex(&f["public_key"])).unwrap();
        for c in f["cases"].as_array().unwrap() {
            if c["valid"] == J::Bool(true) {
                let s = Signature::from_bytes(alg, &unhex(&c["signature"])).unwrap();
                pk.verify(&unhex(&c["message"]), &s).unwrap();
            }
        }
    }
}

#[test]
fn signing_and_keys() {
    let k = key(ED, 0);
    let a = key(ES, 0).sign(b"x").unwrap();
    assert_eq!(
        k.public_key().verify(b"x", &a),
        Err(Error::BadSignature),
        "a signature of another algorithm"
    );
    // The same ML-DSA size and traditional size, another algorithm: still no.
    let (p, q) = (key(ES65_384, 0), key(ES87, 0));
    assert_eq!(
        q.public_key().verify(b"x", &p.sign(b"x").unwrap()),
        Err(Error::BadSignature)
    );
    for alg in Algorithm::ALL {
        assert_eq!(
            SigningKey::from_bytes(alg, &vec![0; alg.private_key_len() - 1]).unwrap_err(),
            Error::BadKey
        );
        assert_eq!(
            PublicKey::from_bytes(alg, &vec![0; alg.public_key_len() - 1]).unwrap_err(),
            Error::BadKey
        );
        assert_eq!(
            Signature::from_bytes(alg, &vec![0; alg.min_signature_len() - 1]).unwrap_err(),
            Error::BadSignatureLength
        );
        assert_eq!(
            Signature::from_bytes(alg, &vec![0; alg.max_signature_len() + 1]).unwrap_err(),
            Error::BadSignatureLength
        );
        assert_eq!(
            format!("{:?}", key(alg, 0)),
            format!("SigningKey({})", alg.jose_alg())
        );
    }
}

#[test]
fn swapped_components_never_verify() {
    // The ML-DSA part of one key's signature with the traditional part of another key's signature.
    for alg in Algorithm::ALL {
        let (k1, k2) = (key(alg, 0), key(alg, 0x40));
        let m = b"message";
        let (s1, s2) = (k1.sign(m).unwrap(), k2.sign(m).unwrap());
        let ml = ml_len(alg);
        let joined = [&s1.as_bytes()[..ml], &s2.as_bytes()[ml..]].concat();
        let joined = Signature::from_bytes(alg, &joined).unwrap();
        assert_eq!(k1.public_key().verify(m, &joined), Err(Error::BadSignature));
        assert_eq!(k2.public_key().verify(m, &joined), Err(Error::BadSignature));
        let joined = [&s2.as_bytes()[..ml], &s1.as_bytes()[ml..]].concat();
        let joined = Signature::from_bytes(alg, &joined).unwrap();
        assert_eq!(k1.public_key().verify(m, &joined), Err(Error::BadSignature));
    }
}

#[test]
fn an_ec_private_key_must_have_the_drafts_exact_form() {
    for alg in [ES44, ES, ES65_384, ES87] {
        let sk = private_key(alg, 0);
        let n = sk.len() - 32;
        // Another curve OID, a changed version, and an ECPrivateKey with a publicKey field (draft-07 section 4.2.2).
        for at in [sk.len() - 3, 32 + 4] {
            let mut bad = sk.clone();
            bad[at] ^= 0x01;
            assert_eq!(
                SigningKey::from_bytes(alg, &bad).unwrap_err(),
                Error::BadKey
            );
        }
        let d_len = if is_p384(alg) { 48 } else { 32 };
        let mut with_public = ec_private_key(alg, &vec![7; d_len]);
        with_public.extend_from_slice(&[0xA1, 0x44, 0x03, 0x42, 0x00, 0x04]);
        with_public.extend_from_slice(&[9; 64]);
        assert!(with_public.len() > n);
        let bad = [sk[..32].to_vec(), with_public].concat();
        assert_eq!(
            SigningKey::from_bytes(alg, &bad).unwrap_err(),
            Error::BadKey
        );
        // The other curve's form is not accepted.
        let other = if is_p384(alg) { ES } else { ES65_384 };
        let wrong = [sk[..32].to_vec(), private_key(other, 0)[32..].to_vec()].concat();
        assert_eq!(
            SigningKey::from_bytes(alg, &wrong).unwrap_err(),
            Error::BadKey
        );
        // d = 0 is not a key.
        let zero = [sk[..32].to_vec(), ec_private_key(alg, &vec![0; d_len])].concat();
        assert_eq!(
            SigningKey::from_bytes(alg, &zero).unwrap_err(),
            Error::BadKey
        );
    }
}

#[test]
fn the_message_representative_is_the_rfcs() {
    // RFC 10073 Appendix D builds M' for message 00..09 with a label; the construction is the same for ours.
    // PH(M) of that message begins 0f89ee1f with SHA-512 and 1f825aa2 with SHA-256 (checked by the test below).
    let m: Vec<u8> = (0..10).collect();
    for alg in Algorithm::ALL {
        let r = adam_pq_sig::message_representative(alg, &m);
        let l = alg.label().len();
        assert_eq!(&r[..32], PREFIX);
        assert_eq!(&r[32..32 + l], alg.label());
        assert_eq!(r[32 + l], 0);
        // PH(M) is SHA-256 for ML-DSA-44-ES256 and SHA-512 for the rest (draft-07 Table 5).
        if alg == ES44 {
            assert_eq!(hex::encode(&r[33 + l..37 + l]), "1f825aa2");
            assert_eq!(r.len(), 32 + l + 1 + 32);
        } else {
            assert_eq!(hex::encode(&r[33 + l..37 + l]), "0f89ee1f");
            assert_eq!(r.len(), 32 + l + 1 + 64);
        }
    }
}
