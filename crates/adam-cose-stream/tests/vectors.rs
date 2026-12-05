//! `vectors/cose-signatures/forms.json`: both body forms, with and without `keys`, in both algorithms, and the cases a
//! verifier must refuse. The decoder tests run every case, and feed streams however they arrive.
//!
//! The file is never edited by hand. To write it again (Ed25519 is deterministic; ECDSA with a random nonce writes new
//! bytes that verify the same):
//!
//! ```sh
//! cargo test -p adam-cose-stream --test vectors -- --ignored write_the_vectors
//! ```

use adam_cose_stream::cbor::{Next, encode, next_item, strict};
use adam_cose_stream::{
    Alg, Dict, Error, Expect, Incoming, Key, Keys, Kind, Params, StreamBody, StreamConfig,
    Verified, encode_message, encode_stream,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ciborium::Value;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair};
use serde_json::{Value as J, json};

const NOW: i64 = 1_795_000_000;
const MEDIA: &str = "application/vnd.another.cose+cbor-seq; v=1";
/// A made-up seed. It guards nothing.
const ED_SEED: [u8; 32] = [7; 32];
const ED_KID: [u8; 8] = [0xed; 8];
const P256_KID: [u8; 8] = [0x25; 8];

fn dir() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/cose-signatures")
}

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn ed() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&ED_SEED).unwrap()
}

fn p256() -> EcdsaKeyPair {
    let pem =
        std::fs::read_to_string(dir().join("keys/request-p256.test-only.key.pem")).expect("key");
    let body: String = pem
        .lines()
        .filter(|l| !l.starts_with('-') && !l.starts_with("TEST"))
        .collect();
    EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &STANDARD.decode(body).unwrap(),
        &SystemRandom::new(),
    )
    .expect("a P-256 key")
}

/// The keys of the file: `(name, alg, kid, signer)`.
type Signer = Box<dyn Fn(&[u8]) -> Vec<u8>>;

fn signer(name: &str) -> (Alg, [u8; 8], Signer) {
    if name == "ed25519" {
        let k = ed();
        (
            Alg::Ed25519,
            ED_KID,
            Box::new(move |m| k.sign(m).as_ref().to_vec()),
        )
    } else {
        let k = p256();
        let rng = SystemRandom::new();
        (
            Alg::Esp256,
            P256_KID,
            Box::new(move |m| k.sign(&rng, m).unwrap().as_ref().to_vec()),
        )
    }
}

fn key_of(file: &J, name: &str) -> Key {
    let k = &file["keys"][name];
    Key {
        ed25519: name == "ed25519",
        public: hex::decode(k["public"].as_str().unwrap()).unwrap(),
    }
}

fn expect(media_type: &str) -> Expect<'_> {
    Expect {
        media_type,
        method: "PUT",
        path: "/upload/golden",
        now: NOW,
        max_lifetime: 900,
        max_total: 64 << 20,
    }
}

/// What a verifier does with a case: the form from the first item, the verdict on the head, then the body.
fn run(file: &J, case: &J, parse: &[u8], body: &[u8], piece: usize) -> Result<Vec<u8>, Error> {
    let key = key_of(file, case["alg"].as_str().unwrap());
    let media = case["media_type"].as_str().unwrap();
    let incoming = Incoming::parse(parse)?;
    assert_eq!(
        incoming.form(),
        if case["form"] == "stream" {
            adam_cose_stream::Form::Stream
        } else {
            adam_cose_stream::Form::Message
        },
        "{}",
        case["id"]
    );
    match incoming.verify(&key, &expect(media))? {
        Verified::Message(m) => {
            assert_eq!(m.config.keys.is_some(), case["keys"] == "cmp+cstack");
            Ok(m.body)
        }
        Verified::Stream(h) => {
            let mut sb = StreamBody::new(h, key, 64 << 20);
            let mut out = Vec::new();
            for part in body.chunks(piece.max(1)) {
                for c in sb.push(part)? {
                    out.extend(c);
                }
            }
            sb.finish()?;
            Ok(out)
        }
    }
}

fn items(stream: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut at) = (Vec::new(), 0);
    while at < stream.len() {
        let Next::Item(_, used) = next_item(&stream[at..]) else {
            panic!("a whole stream")
        };
        out.push(&stream[at..at + used]);
        at += used;
    }
    out
}

/// Change the protected header of a `COSE_Sign1`, leaving the signature as it was.
fn tamper_protected(item: &[u8], f: impl FnOnce(&mut Vec<(Value, Value)>)) -> Vec<u8> {
    let Value::Array(mut a) = strict(item).unwrap() else {
        panic!()
    };
    let Value::Bytes(prot) = &a[0] else { panic!() };
    let Value::Map(mut m) = strict(prot).unwrap() else {
        panic!()
    };
    f(&mut m);
    a[0] = Value::Bytes(encode(&Value::Map(m)).unwrap());
    encode(&Value::Array(a)).unwrap()
}

fn entry(m: &mut [(Value, Value)], label: i64) -> &mut Value {
    &mut m
        .iter_mut()
        .find(|(k, _)| *k == Value::Integer(label.into()))
        .unwrap()
        .1
}

fn config(chunk: usize, keys: Option<Keys>) -> StreamConfig {
    let mut c = StreamConfig::new(chunk);
    c.keys = keys;
    c
}

fn params(alg: Alg, config: StreamConfig) -> Params<'static> {
    Params {
        alg,
        method: "PUT",
        path: "/upload/golden",
        content_type: "application/octet-stream",
        exp: NOW + 600,
        config,
    }
}

fn data() -> Vec<u8> {
    (0..70u32).map(|i| ((i * 3 + 1) & 255) as u8).collect()
}

const JSON_BODY: &[u8] = br#"{"model":"test-model","content":"hello"}"#;

fn keys_label(k: Option<Keys>) -> &'static str {
    k.map_or("named", Keys::as_str)
}

#[ignore = "writes the vectors; see the module's comment"]
#[test]
fn write_the_vectors() {
    let mut cases: Vec<J> = Vec::new();
    let positive = |id: String,
                    form: &str,
                    alg: &str,
                    keys: Option<Keys>,
                    head: Option<&[u8]>,
                    body: &[u8],
                    plain: &[u8]| {
        let mut c = json!({"id": id, "form": form, "alg": alg, "keys": keys_label(keys), "media_type": MEDIA,
            "body": b64u(body), "data": b64u(plain)});
        if let Some(h) = head {
            c["stream_header"] = json!(b64u(h));
        }
        c
    };
    for name in ["ed25519", "p256"] {
        let (alg, kid, sign) = signer(name);
        for keys in [None, Some(Keys::Compact)] {
            let tag = keys_label(keys);
            let p = params(alg, config(32, keys));
            let honest = encode_stream(&*sign, kid, [1; 16], [2; 16], &p, &data());
            cases.push(positive(
                format!("{name}_{tag}_stream"),
                "stream",
                name,
                keys,
                Some(&honest.header),
                &honest.body,
                &data(),
            ));
            let empty = encode_stream(&*sign, kid, [3; 16], [4; 16], &p, b"");
            cases.push(positive(
                format!("{name}_{tag}_stream_empty"),
                "stream",
                name,
                keys,
                Some(&empty.header),
                &empty.body,
                b"",
            ));
            let pm = params(alg, config(1 << 20, keys));
            let m = encode_message(&*sign, kid, [5; 16], &pm, JSON_BODY);
            cases.push(positive(
                format!("{name}_{tag}_message"),
                "message",
                name,
                keys,
                None,
                &m.body,
                JSON_BODY,
            ));
        }
    }
    // the config with everything: events, compact keys from a dictionary, what the sender accepts back
    let (alg, kid, sign) = signer("ed25519");
    let mut full = config(32, Some(Keys::Compact));
    full.kind = Kind::Events;
    full.dict = Some(Dict {
        id: "orders".into(),
        version: 3,
    });
    full.accept_keys = vec![Keys::Compact];
    full.accept_dicts = vec![
        Dict {
            id: "orders".into(),
            version: 3,
        },
        Dict {
            id: "orders".into(),
            version: 2,
        },
    ];
    let s = encode_stream(
        &*sign,
        kid,
        [6; 16],
        [7; 16],
        &params(alg, full.clone()),
        &data(),
    );
    cases.push(positive(
        "ed25519_full_config_stream".into(),
        "stream",
        "ed25519",
        full.keys,
        Some(&s.header),
        &s.body,
        &data(),
    ));
    let mut fm = full;
    fm.chunk = 1 << 20;
    let m = encode_message(&*sign, kid, [8; 16], &params(alg, fm.clone()), JSON_BODY);
    cases.push(positive(
        "ed25519_full_config_message".into(),
        "message",
        "ed25519",
        fm.keys,
        None,
        &m.body,
        JSON_BODY,
    ));

    // the refused cases, on Ed25519 with named keys and with compact keys where the keys matter
    let p = params(alg, config(32, None));
    let honest = encode_stream(&*sign, kid, [1; 16], [2; 16], &p, &data());
    let parts = items(&honest.body);
    // parts: item 0, item 1, then the chunks
    let negative = |id: &str,
                    form: &str,
                    head: Option<Vec<u8>>,
                    body: Vec<u8>,
                    expect: &str,
                    media: Option<&str>| {
        let mut c = json!({"id": id, "form": form, "alg": "ed25519", "keys": "named", "media_type": media.unwrap_or(MEDIA),
            "body": b64u(&body), "expect": expect});
        if let Some(h) = head {
            c["stream_header"] = json!(b64u(&h));
        }
        c
    };
    let head = honest.header.clone();
    let item1_only = parts[1].to_vec();
    let other_config = config(33, None).encode();
    let mut changed = parts.concat();
    let at = parts[..3].iter().map(|p| p.len()).sum::<usize>() - 70;
    changed[at] ^= 1;
    let mut after = honest.body.clone();
    after.push(0);
    let new_prot_config_hash = tamper_protected(parts[1], |m| {
        if let Value::Bytes(h) = entry(m, -70001) {
            h[0] ^= 1;
        }
    });
    let changed_item0_head = [other_config.as_slice(), parts[1]].concat();
    let changed_item0_body = [&other_config[..], parts[1], parts[2], parts[3], parts[4]].concat();
    cases.push(negative(
        "stream_unknown_v_in_the_media_type",
        "stream",
        Some(head.clone()),
        honest.body.clone(),
        "unsupported_media_type",
        Some("application/vnd.another.cose+cbor-seq; v=2"),
    ));
    cases.push(negative("stream_old_media_type", "stream", Some(head.clone()), honest.body.clone(), "unsupported_media_type", Some("application/vnd.another.cose-stream+cbor-seq; v=1; chunk=32; alg=-19; kind=bytes; mode=sig")));
    cases.push(negative(
        "stream_item0_changed_after_signing",
        "stream",
        Some(changed_item0_head.clone()),
        changed_item0_head.clone(),
        "config_mismatch",
        None,
    ));
    cases.push(negative(
        "stream_protected_header_hash_changed",
        "stream",
        Some([parts[0], &new_prot_config_hash].concat()),
        honest.body.clone(),
        "config_mismatch",
        None,
    ));
    cases.push(negative(
        "stream_item0_in_the_body_differs_from_the_stream_header",
        "stream",
        Some(head.clone()),
        changed_item0_body,
        "mismatch",
        None,
    ));
    cases.push(negative(
        "stream_missing_item0_in_the_body",
        "stream",
        Some(head.clone()),
        parts[1..].concat(),
        "missing_config",
        None,
    ));
    cases.push(negative(
        "stream_missing_item0_in_the_stream_header",
        "stream",
        Some(item1_only.clone()),
        honest.body.clone(),
        "malformed",
        None,
    ));
    cases.push(negative(
        "stream_no_final_chunk",
        "stream",
        Some(head.clone()),
        parts[..parts.len() - 1].concat(),
        "truncated",
        None,
    ));
    cases.push(negative(
        "stream_cut_mid_chunk",
        "stream",
        Some(head.clone()),
        honest.body[..honest.body.len() - 30].to_vec(),
        "truncated",
        None,
    ));
    cases.push(negative(
        "stream_reordered",
        "stream",
        Some(head.clone()),
        [parts[0], parts[1], parts[3], parts[2], parts[4]].concat(),
        "out_of_order",
        None,
    ));
    cases.push(negative(
        "stream_missing_chunk",
        "stream",
        Some(head.clone()),
        [parts[0], parts[1], parts[2], parts[4]].concat(),
        "out_of_order",
        None,
    ));
    cases.push(negative(
        "stream_changed_data",
        "stream",
        Some(head.clone()),
        changed,
        "bad_signature",
        None,
    ));
    cases.push(negative(
        "stream_bytes_after_the_final_chunk",
        "stream",
        Some(head),
        after,
        "malformed",
        None,
    ));

    let pm = params(alg, config(1 << 20, None));
    let msg = encode_message(&*sign, kid, [5; 16], &pm, JSON_BODY);
    let changed_config = tamper_protected(&msg.body, |m| {
        let Value::Map(c) = entry(m, -70002) else {
            panic!()
        };
        *entry(c, 1) = Value::Integer(2_000_000.into());
    });
    let changed_keys = tamper_protected(&msg.body, |m| {
        let Value::Map(c) = entry(m, -70002) else {
            panic!()
        };
        c.push((Value::Integer(4.into()), Value::Integer(1.into())));
    });
    let changed_path = tamper_protected(&msg.body, |m| {
        let Value::Map(c) = entry(m, -70003) else {
            panic!()
        };
        *entry(c, -9) = Value::Text("/upload/other".into());
    });
    let mut changed_body = msg.body.clone();
    let at = changed_body.len() - 70;
    changed_body[at] ^= 1;
    let mut after = msg.body.clone();
    after.push(0);
    let long = encode_message(
        &*sign,
        kid,
        [5; 16],
        &params(alg, config(8, None)),
        JSON_BODY,
    );
    cases.push(negative(
        "message_unknown_v_in_the_media_type",
        "message",
        None,
        msg.body.clone(),
        "unsupported_media_type",
        Some("application/vnd.another.cose+cbor-seq; v=2"),
    ));
    cases.push(negative(
        "message_protected_header_config_changed",
        "message",
        None,
        changed_config,
        "bad_signature",
        None,
    ));
    cases.push(negative(
        "message_protected_header_keys_added",
        "message",
        None,
        changed_keys,
        "bad_signature",
        None,
    ));
    cases.push(negative(
        "message_protected_header_path_changed",
        "message",
        None,
        changed_path,
        "bad_signature",
        None,
    ));
    cases.push(negative(
        "message_changed_body",
        "message",
        None,
        changed_body,
        "bad_signature",
        None,
    ));
    cases.push(negative(
        "message_bytes_after_it",
        "message",
        None,
        after,
        "malformed",
        None,
    ));
    cases.push(negative(
        "message_body_over_the_config_chunk",
        "message",
        None,
        long.body,
        "oversize",
        None,
    ));

    let doc = json!({
        "test_only": true,
        "description": "Both body forms of application/vnd.another.cose+cbor-seq; v=1, signed with made-up test-only keys. A stream is item 0 (the config map), item 1 (the header COSE_Sign1, whose protected header holds SHA-256(item 0) under -70001), then chained chunks. A message is one COSE_Sign1 with the config under -70002 and the claims under -70003 of its protected header. Written by `write_the_vectors` in crates/adam-cose-stream/tests/vectors.rs, never by hand. Each case names its form, its algorithm and its keys; `body` is the bytes of the body and `stream_header` (streams only) is the bytes of the Stream-Header, items 0 and 1. Run: parse the Stream-Header (or, for a message, the body) with Incoming::parse, verify it with the case's `media_type` and the request PUT /upload/golden at `now`, then feed a stream's body. A positive case yields `data`; a negative case ends in the error named by `expect`.",
        "now": NOW,
        "keys": {
            "ed25519": {"kid": hex::encode(ED_KID), "seed": hex::encode(ED_SEED), "public": hex::encode(ed().public_key().as_ref())},
            "p256": {"kid": hex::encode(P256_KID), "pem": "keys/request-p256.test-only.key.pem", "public": hex::encode(p256().public_key().as_ref())},
        },
        "cases": cases,
    });
    std::fs::write(
        dir().join("forms.json"),
        serde_json::to_string_pretty(&doc).unwrap() + "\n",
    )
    .unwrap();
}

fn load() -> J {
    serde_json::from_str(&std::fs::read_to_string(dir().join("forms.json")).unwrap()).unwrap()
}

fn parse_bytes(case: &J) -> Vec<u8> {
    unb64(
        case.get("stream_header")
            .unwrap_or(&case["body"])
            .as_str()
            .unwrap(),
    )
}

#[test]
fn the_honest_cases_verify_however_they_arrive() {
    let file = load();
    let mut seen = std::collections::BTreeSet::new();
    for case in file["cases"].as_array().unwrap() {
        let Some(want) = case.get("data") else {
            continue;
        };
        let want = unb64(want.as_str().unwrap());
        let body = unb64(case["body"].as_str().unwrap());
        for piece in [body.len(), 1, 7, 33] {
            let got = run(&file, case, &parse_bytes(case), &body, piece)
                .unwrap_or_else(|e| panic!("{}/{piece}: {e}", case["id"]));
            assert_eq!(got, want, "{}/{piece}", case["id"]);
        }
        seen.insert((
            case["form"].as_str().unwrap().to_owned(),
            case["alg"].as_str().unwrap().to_owned(),
            case["keys"].as_str().unwrap().to_owned(),
        ));
    }
    // both forms, both algorithms, with and without keys
    for form in ["stream", "message"] {
        for alg in ["ed25519", "p256"] {
            for keys in ["named", "cmp+cstack"] {
                assert!(
                    seen.contains(&(form.into(), alg.into(), keys.into())),
                    "{form} {alg} {keys}"
                );
            }
        }
    }
}

#[test]
fn every_refused_case_has_its_reason() {
    let file = load();
    let mut refused = 0;
    for case in file["cases"].as_array().unwrap() {
        let Some(why) = case.get("expect") else {
            continue;
        };
        refused += 1;
        let body = unb64(case["body"].as_str().unwrap());
        for piece in [body.len(), 5] {
            assert_eq!(
                run(&file, case, &parse_bytes(case), &body, piece).map_err(Error::as_str),
                Err(why.as_str().unwrap()),
                "{}/{piece}",
                case["id"]
            );
        }
    }
    assert!(refused >= 19, "{refused}");
}

#[test]
fn the_vector_keys_match_the_files() {
    let file = load();
    assert_eq!(
        hex::encode(ed().public_key().as_ref()),
        file["keys"]["ed25519"]["public"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(p256().public_key().as_ref()),
        file["keys"]["p256"]["public"].as_str().unwrap()
    );
}
