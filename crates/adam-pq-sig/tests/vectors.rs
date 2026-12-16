//! The composite signatures ML-DSA-44-Ed25519 and ML-DSA-65-ES256 against four kinds of vectors.
//!
//! - `draft-07-examples.test-only.json`: the COSE examples of `draft-ietf-jose-pq-composite-sigs-07` Appendix A.2,
//!   copied by hand. The crate must verify the draft's own signatures.
//! - `rfc10073-known-answers.test-only.json`: the known-answer tests of RFC 10073 Appendix E, copied by hand.
//! - `ml-dsa-44-ed25519.json` and `ml-dsa-65-es256.json`: written by `write_the_vectors` from the cases below, never
//!   by hand. `the_vectors_are_current` fails when a file and the cases differ. ECDSA draws a random nonce, so for
//!   ML-DSA-65-ES256 the comparison covers the keys, the messages, the names and the ML-DSA part of each signature,
//!   not the ECDSA part; `every_vector` checks every signature in full.
//!
//! ```sh
//! cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors
//! ```

use adam_pq_sig::{Algorithm, Error, PREFIX, PublicKey, Signature, SigningKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair};
use ml_dsa::{MlDsa44, MlDsa65, Seed, SigningKey as MlKey};
use serde_json::{Value as J, json};

const ED: Algorithm = Algorithm::MlDsa44Ed25519;
const ES: Algorithm = Algorithm::MlDsa65Es256;

/// ML-DSA signature sizes.
const fn ml_len(alg: Algorithm) -> usize {
    match alg {
        ED => 2420,
        ES => 3309,
    }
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
    }
}

/// The `ECPrivateKey` of draft-07 section 4.2.2 for P-256: fixed bytes around `d`.
fn ec_private_key(d: &[u8]) -> Vec<u8> {
    let mut v = vec![0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
    v.extend_from_slice(d);
    v.extend_from_slice(&[
        0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    ]);
    v
}

/// Made-up private keys: counting bytes. They guard nothing.
fn private_key(alg: Algorithm, first: u8) -> Vec<u8> {
    let count = |from: u8, n: u8| (0..n).map(|i| from.wrapping_add(i)).collect::<Vec<u8>>();
    match alg {
        ED => count(first, 64),
        ES => [
            count(first, 32),
            ec_private_key(&count(first.wrapping_add(32), 32)),
        ]
        .concat(),
    }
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

/// A signature of `message` under `label` instead of the algorithm's own, built from the components.
fn sign_with_label(alg: Algorithm, sk: &[u8], label: &[u8], message: &[u8]) -> Vec<u8> {
    use aws_lc_rs::digest::{SHA512, digest};
    let mut m = PREFIX.to_vec();
    m.extend_from_slice(label);
    m.push(0);
    m.extend_from_slice(digest(&SHA512, message).as_ref());
    let seed = Seed::try_from(&sk[..32]).unwrap();
    match alg {
        ED => {
            let ml = MlKey::<MlDsa44>::from_seed(&seed);
            let ml_sig = ml.expanded_key().sign_deterministic(&m, label).unwrap();
            let ed = Ed25519KeyPair::from_seed_unchecked(&sk[32..]).unwrap();
            [ml_sig.encode().as_slice(), ed.sign(&m).as_ref()].concat()
        }
        ES => {
            let ml = MlKey::<MlDsa65>::from_seed(&seed);
            let ml_sig = ml.expanded_key().sign_deterministic(&m, label).unwrap();
            let ec = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, &sk[32..])
                .unwrap();
            let e = ec.sign(&SystemRandom::new(), &m).unwrap();
            [ml_sig.encode().as_slice(), e.as_ref()].concat()
        }
    }
}

fn flip(mut b: Vec<u8>, at: usize) -> Vec<u8> {
    b[at] ^= 0x01;
    b
}

/// A signature of the message with a DER part of at most 71 bytes, so a longer DER part is still in the length range.
fn short_signature(k: &SigningKey, m: &[u8]) -> Vec<u8> {
    loop {
        let s = k.sign(m).unwrap().as_bytes().to_vec();
        if s.len() < ES.max_signature_len() {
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
    if alg == ES {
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
        compressed[1952] = 0x02; // after the 1952-byte ML-DSA-65 key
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
        ES => (
            "ECDSA P-256 with SHA-256, signature as a DER Ecdsa-Sig-Value",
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
        let mut s = serde_json::to_string_pretty(&file(alg)).unwrap();
        s.push('\n');
        std::fs::write(dir().join(file_name(alg)), s).unwrap();
    }
}

/// ECDSA signs with a random nonce: keep only the ML-DSA part of each signature.
fn without_ecdsa_parts(mut f: J) -> J {
    for c in f["cases"].as_array_mut().unwrap() {
        let s = c["signature"].as_str().unwrap();
        let keep = s.len().min(ml_len(ES) * 2);
        c["signature"] = J::from(s[..keep].to_owned());
    }
    f
}

#[test]
fn the_vectors_are_current() {
    for alg in Algorithm::ALL {
        let on_disk = read(file_name(alg));
        let now = file(alg);
        let (on_disk, now) = if alg == ES {
            (without_ecdsa_parts(on_disk), without_ecdsa_parts(now))
        } else {
            (on_disk, now)
        };
        // Both sides have the same case names in the same order, and the same everything else that is fixed.
        let names = |f: &J| {
            f["cases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c["name"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&on_disk), names(&now));
        let strip = |mut f: J| {
            // The ECDSA flips and the DER cases depend on the random signature; compare their other fields only.
            for c in f["cases"].as_array_mut().unwrap() {
                if alg == ES && c["valid"] == J::Bool(false) {
                    c.as_object_mut().unwrap().remove("signature");
                }
            }
            f
        };
        assert_eq!(
            strip(on_disk),
            strip(now),
            "run: cargo test -p adam-pq-sig --test vectors -- --ignored write_the_vectors"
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
    assert_eq!(seen, Algorithm::ALL.to_vec());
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
    assert_eq!(seen, Algorithm::ALL.to_vec());
}

#[test]
fn the_wire_values_are_the_drafts() {
    assert_eq!(ED.cose_alg(), -58);
    assert_eq!(ES.cose_alg(), -55);
    assert_eq!(ED.jose_alg(), "ML-DSA-44-Ed25519");
    assert_eq!(ES.jose_alg(), "ML-DSA-65-ES256");
    // Draft-07 Table 6, in hex.
    assert_eq!(
        hex::encode(ED.label()),
        "434f4d505349472d4d4c44534134342d45643235353139 2d534841353132".replace(' ', "")
    );
    assert_eq!(
        hex::encode(ES.label()),
        "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
    );
    assert_eq!(
        hex::encode(PREFIX),
        "436f6d706f73697465416c676f726974686d5369676e61747572657332303235"
    );
    // Draft-06's algorithm and number are gone.
    assert_eq!(Algorithm::from_cose_alg(-59), None);
    assert_eq!(Algorithm::from_jose_alg("ML-DSA-65-Ed25519"), None);
    for a in Algorithm::ALL {
        assert_eq!(Algorithm::from_cose_alg(a.cose_alg()), Some(a));
        assert_eq!(Algorithm::from_jose_alg(a.jose_alg()), Some(a));
    }
    assert_eq!((ED.public_key_len(), ED.private_key_len()), (1344, 64));
    assert_eq!((ES.public_key_len(), ES.private_key_len()), (2017, 83));
    assert_eq!(
        (ED.min_signature_len(), ED.max_signature_len()),
        (2484, 2484)
    );
    assert_eq!(
        (ES.min_signature_len(), ES.max_signature_len()),
        (3317, 3381)
    );
}

#[test]
fn signing_and_keys() {
    let k = key(ED, 0);
    assert_eq!(k.sign(b"x").unwrap(), k.sign(b"x").unwrap());
    let e = key(ES, 0);
    let (a, b) = (e.sign(b"x").unwrap(), e.sign(b"x").unwrap());
    e.public_key().verify(b"x", &a).unwrap();
    e.public_key().verify(b"x", &b).unwrap();
    assert_eq!(
        k.public_key().verify(b"x", &a),
        Err(Error::BadSignature),
        "a signature of another algorithm"
    );
    assert_eq!(
        SigningKey::from_bytes(ED, &[0; 63]).unwrap_err(),
        Error::BadKey
    );
    assert_eq!(
        SigningKey::from_bytes(ES, &[0; 82]).unwrap_err(),
        Error::BadKey
    );
    assert_eq!(
        PublicKey::from_bytes(ED, &[0; 1343]).unwrap_err(),
        Error::BadKey
    );
    assert_eq!(
        Signature::from_bytes(ED, &[0; 2483]).unwrap_err(),
        Error::BadSignatureLength
    );
    assert_eq!(
        Signature::from_bytes(ES, &[0; 3382]).unwrap_err(),
        Error::BadSignatureLength
    );
    assert_eq!(format!("{k:?}"), "SigningKey(ML-DSA-44-Ed25519)");
    assert_eq!(format!("{e:?}"), "SigningKey(ML-DSA-65-ES256)");
}

#[test]
fn an_ec_private_key_must_have_the_drafts_exact_form() {
    let sk = private_key(ES, 0);
    // Another curve OID, a changed version, and an ECPrivateKey with a publicKey field (draft-07 section 4.2.2).
    for at in [7 + 32 + 32 + 2, 32 + 4] {
        let mut bad = sk.clone();
        bad[at] ^= 0x01;
        assert_eq!(SigningKey::from_bytes(ES, &bad).unwrap_err(), Error::BadKey);
    }
    let mut with_public = vec![0x30, 0x81, 0x87, 0x02, 0x01, 0x01, 0x04, 0x20];
    with_public.extend_from_slice(&[7; 32]);
    with_public.extend_from_slice(&[
        0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
    ]);
    with_public.extend_from_slice(&[0xA1, 0x44, 0x03, 0x42, 0x00, 0x04]);
    with_public.extend_from_slice(&[9; 64]);
    let bad = [sk[..32].to_vec(), with_public].concat();
    assert_eq!(SigningKey::from_bytes(ES, &bad).unwrap_err(), Error::BadKey);
    // d = 0 is not a key.
    let zero = [sk[..32].to_vec(), ec_private_key(&[0; 32])].concat();
    assert_eq!(
        SigningKey::from_bytes(ES, &zero).unwrap_err(),
        Error::BadKey
    );
}

#[test]
fn the_message_representative_is_the_rfcs() {
    // RFC 10073 Appendix D builds M' for message 00..09 with a label; the construction is the same for ours.
    // PH(M) of that message is SHA-512 and begins 0f89ee1f.
    let m: Vec<u8> = (0..10).collect();
    for alg in Algorithm::ALL {
        let r = adam_pq_sig::message_representative(alg, &m);
        let l = alg.label().len();
        assert_eq!(&r[..32], PREFIX);
        assert_eq!(&r[32..32 + l], alg.label());
        assert_eq!(r[32 + l], 0);
        assert_eq!(hex::encode(&r[33 + l..37 + l]), "0f89ee1f");
        assert_eq!(r.len(), 32 + l + 1 + 64);
    }
}
