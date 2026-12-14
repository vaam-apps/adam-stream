//! `act_as` (label 9, ADR-0005 of this repository): the wire, the refusals, the signature over it, and the vectors in
//! `vectors/cose-signatures/act-as.json`.
//!
//! The file is never edited by hand. To write it again (Ed25519 is deterministic, so the bytes do not change):
//!
//! ```sh
//! cargo test -p adam-cose-stream --test act_as -- --ignored write_the_vectors
//! ```

use adam_cose_stream::cbor::{encode, int, text};
use adam_cose_stream::{
    Alg, AnswerConfig, Error, Expect, Incoming, Key, Keys, Kind, Params, StreamBody, StreamConfig,
    Verified, encode_answer_head, encode_message, encode_stream,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value;
use serde_json::{Value as J, json};

const NOW: i64 = 1_795_000_000;
const MEDIA: &str = "application/vnd.another.cose+cbor-seq; v=1";
/// A made-up seed. It guards nothing.
const SEED: [u8; 32] = [7; 32];
const KID: [u8; 8] = [0xed; 8];
const BODY: &[u8] = br#"{"model":"test-model","content":"hello"}"#;

fn pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&SEED).unwrap()
}

fn key() -> Key {
    Key {
        ed25519: true,
        public: pair().public_key().as_ref().to_vec(),
    }
}

fn expect() -> Expect<'static> {
    Expect {
        media_type: MEDIA,
        method: "PUT",
        path: "/upload/golden",
        now: NOW,
        max_lifetime: 900,
        max_total: 64 << 20,
    }
}

fn params(config: StreamConfig) -> Params<'static> {
    Params {
        alg: Alg::Ed25519,
        method: "PUT",
        path: "/upload/golden",
        content_type: "application/octet-stream",
        exp: NOW + 600,
        config,
    }
}

fn sign(m: &[u8]) -> Vec<u8> {
    pair().sign(m).as_ref().to_vec()
}

fn acting(chunk: usize) -> StreamConfig {
    StreamConfig::new(chunk).with_act_as("org_acme-1").unwrap()
}

fn map(entries: &[(i64, Value)]) -> Vec<u8> {
    encode(&Value::Map(
        entries.iter().map(|(k, v)| (int(*k), v.clone())).collect(),
    ))
    .unwrap()
}

fn base() -> Vec<(i64, Value)> {
    vec![(1, int(32)), (2, int(1)), (3, int(2))]
}

fn with9(v: Value) -> Result<StreamConfig, Error> {
    let mut e = base();
    e.push((9, v));
    StreamConfig::decode(&map(&e))
}

#[test]
fn it_round_trips_with_and_without_act_as() {
    let none = StreamConfig::new(32);
    assert_eq!(none.act_as, None);
    assert_eq!(StreamConfig::decode(&none.encode()), Ok(none.clone()));
    // absent means no label 9 on the wire
    assert_eq!(hex::encode(none.encode()), "a301182002010302");

    let c = acting(32);
    assert_eq!(c.act_as.as_deref(), Some("org_acme-1"));
    assert_eq!(StreamConfig::decode(&c.encode()), Ok(c));

    let mut full = StreamConfig::new(32).with_act_as("a").unwrap();
    full.kind = Kind::Events;
    full.keys = Some(Keys::Compact);
    full.accept_keys = vec![Keys::Compact];
    assert_eq!(StreamConfig::decode(&full.encode()), Ok(full));
}

#[test]
fn label_9_is_last_and_the_bytes_are_deterministic() {
    let c = acting(32);
    // {1: 32, 2: 1, 3: 2, 9: "org_acme-1"}
    assert_eq!(
        hex::encode(c.encode()),
        "a40118200201030209".to_owned() + "6a" + &hex::encode("org_acme-1")
    );
    assert_eq!(c.encode(), c.clone().encode());
    // with every other label, 9 still comes after 8
    let mut full = acting(32);
    full.keys = Some(Keys::Compact);
    full.accept_keys = vec![Keys::Compact];
    let Value::Map(m) = full.to_value() else {
        panic!()
    };
    let labels: Vec<i128> = m
        .iter()
        .map(|(k, _)| k.as_integer().unwrap().into())
        .collect();
    assert_eq!(labels, [1, 2, 3, 4, 7, 9]);
}

#[test]
fn the_limits_are_one_to_64_bytes_of_the_set() {
    let ok = |s: &str| with9(text(s)).map(|c| c.act_as);
    assert_eq!(ok("a"), Ok(Some("a".into())));
    assert_eq!(ok("AZaz09_-"), Ok(Some("AZaz09_-".into())));
    let max = "x".repeat(64);
    assert_eq!(ok(&max), Ok(Some(max.clone())));
    for bad in [
        "",
        &"x".repeat(65),
        "a b",
        "a.b",
        "a/b",
        "a:b",
        "é",
        "a\n",
        "a\0",
    ] {
        assert_eq!(ok(bad), Err(Error::Malformed), "{bad:?}");
    }
}

#[test]
fn a_bad_label_9_is_an_error() {
    for v in [
        int(1),
        int(-1),
        Value::Bytes(b"abc".to_vec()),
        Value::Null,
        Value::Bool(true),
        Value::Array(vec![text("a")]),
        Value::Map(vec![]),
    ] {
        assert_eq!(with9(v.clone()), Err(Error::Malformed), "{v:?}");
    }
}

#[test]
fn the_builder_refuses_what_the_decoder_refuses() {
    for bad in ["", "a b", &"x".repeat(65)] {
        assert_eq!(
            StreamConfig::new(1).with_act_as(bad),
            Err(Error::Malformed),
            "{bad:?}"
        );
    }
}

#[test]
fn unknown_labels_are_still_ignored_next_to_act_as() {
    let mut e = base();
    e.push((9, text("acme")));
    e.push((10, text("later")));
    assert_eq!(
        StreamConfig::decode(&map(&e)).unwrap().act_as.as_deref(),
        Some("acme")
    );
}

#[test]
fn an_answer_never_carries_act_as_and_ignores_it() {
    // the answer's encoder has no way to write it
    let head = encode_answer_head(&AnswerConfig::named(Kind::Bytes));
    assert!(!hex::encode(&head).contains("09"));
    // the decoder ignores label 9, even with a value no request could carry
    for v in [text("acme"), int(5), text("")] {
        let item0 = map(&[(2, int(1)), (9, v)]);
        let wire = [item0, encode(&int(1)).unwrap()].concat();
        let mut d = adam_cose_stream::AnswerDecoder::new();
        let pushed = d.push(&wire).unwrap();
        assert_eq!(pushed.choice, Some(AnswerConfig::named(Kind::Bytes)));
    }
}

fn verify_message(body: &[u8]) -> Result<StreamConfig, Error> {
    match Incoming::parse(body)?.verify(&key(), &expect())? {
        Verified::Message(m) => Ok(m.config),
        Verified::Stream(_) => panic!("a stream"),
    }
}

fn verify_stream(header: &[u8], body: &[u8]) -> Result<StreamConfig, Error> {
    let Verified::Stream(h) = Incoming::parse(header)?.verify(&key(), &expect())? else {
        panic!("a message")
    };
    let config = h.config.clone();
    let mut sb = StreamBody::new(h, key(), 64 << 20);
    sb.push(body)?;
    sb.finish()?;
    Ok(config)
}

#[test]
fn a_signed_single_message_carries_act_as() {
    let m = encode_message(&sign, KID, [5; 16], &params(acting(1 << 20)), BODY);
    assert_eq!(
        verify_message(&m.body).unwrap().act_as.as_deref(),
        Some("org_acme-1")
    );
    let plain = encode_message(
        &sign,
        KID,
        [5; 16],
        &params(StreamConfig::new(1 << 20)),
        BODY,
    );
    assert_eq!(verify_message(&plain.body).unwrap().act_as, None);
}

#[test]
fn a_signed_stream_carries_act_as() {
    let data: Vec<u8> = (0..70u8).collect();
    let s = encode_stream(&sign, KID, [1; 16], [2; 16], &params(acting(32)), &data);
    assert_eq!(
        verify_stream(&s.header, &s.body).unwrap().act_as.as_deref(),
        Some("org_acme-1")
    );
}

#[test]
fn the_signature_covers_act_as() {
    let data: Vec<u8> = (0..70u8).collect();
    // a stream: item 0 swapped for the same config with another account is not the one the header hashes
    let s = encode_stream(&sign, KID, [1; 16], [2; 16], &params(acting(32)), &data);
    let other = acting(32).with_act_as("org_evil").unwrap().encode();
    let own = acting(32).encode();
    assert!(s.header.starts_with(&own));
    let forged = [other.as_slice(), &s.header[own.len()..]].concat();
    assert_eq!(
        verify_stream(&forged, &s.body).map_err(Error::as_str),
        Err("config_mismatch")
    );
    // a config without act_as is not the signed one either
    let stripped = [
        StreamConfig::new(32).encode().as_slice(),
        &s.header[own.len()..],
    ]
    .concat();
    assert_eq!(
        verify_stream(&stripped, &s.body).map_err(Error::as_str),
        Err("config_mismatch")
    );
    // a message: act_as added to a signed config breaks the signature
    let m = encode_message(
        &sign,
        KID,
        [5; 16],
        &params(StreamConfig::new(1 << 20)),
        BODY,
    );
    let tampered = tamper_message(&m.body, "org_evil");
    assert_eq!(
        verify_message(&tampered).map_err(Error::as_str),
        Err("bad_signature")
    );
}

/// The message with `act_as` added to the config in its protected header.
fn tamper_message(body: &[u8], id: &str) -> Vec<u8> {
    use adam_cose_stream::cbor::strict;
    let Value::Array(mut parts) = strict(body).unwrap() else {
        panic!()
    };
    let Value::Bytes(prot) = &parts[0] else {
        panic!()
    };
    let Value::Map(mut p) = strict(prot).unwrap() else {
        panic!()
    };
    for (k, v) in &mut p {
        if *k == int(-70002) {
            let Value::Map(c) = v else { panic!() };
            c.push((int(9), text(id)));
        }
    }
    parts[0] = Value::Bytes(encode(&Value::Map(p)).unwrap());
    encode(&Value::Array(parts)).unwrap()
}

fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn unb64(s: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(s).unwrap()
}

fn path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/cose-signatures/act-as.json")
}

fn data() -> Vec<u8> {
    (0..70u32).map(|i| ((i * 3 + 1) & 255) as u8).collect()
}

fn build() -> J {
    let m = encode_message(&sign, KID, [8; 16], &params(acting(1 << 20)), BODY);
    let s = encode_stream(&sign, KID, [6; 16], [7; 16], &params(acting(32)), &data());
    json!({
        "test_only": true,
        "description": "Requests whose signed configuration carries act_as (label 9): a single message and a stream, signed with the made-up test-only Ed25519 key of forms.json. Each case names its form and the `act_as` a verifier reads from the verified config. Written by `write_the_vectors` in crates/adam-cose-stream/tests/act_as.rs, never by hand. Run: parse `stream_header` (a stream) or `body` (a message) with Incoming::parse, verify it with `media_type` and the request PUT /upload/golden at `now`, feed a stream's `body`, and compare the config's act_as and the data with `act_as` and `data`.",
        "now": NOW,
        "keys": {"ed25519": {"kid": hex::encode(KID), "seed": hex::encode(SEED), "public": hex::encode(pair().public_key().as_ref())}},
        "cases": [
            {"id": "ed25519_act_as_message", "form": "message", "alg": "ed25519", "media_type": MEDIA,
             "act_as": "org_acme-1", "body": b64u(&m.body), "data": b64u(BODY)},
            {"id": "ed25519_act_as_stream", "form": "stream", "alg": "ed25519", "media_type": MEDIA,
             "act_as": "org_acme-1", "body": b64u(&s.body), "stream_header": b64u(&s.header), "data": b64u(&data())},
        ],
    })
}

fn render(doc: &J) -> String {
    serde_json::to_string_pretty(doc).unwrap() + "\n"
}

#[ignore = "writes the vectors; see the module's comment"]
#[test]
fn write_the_vectors() {
    std::fs::write(path(), render(&build())).unwrap();
}

#[test]
fn the_vectors_are_current() {
    let on_disk = std::fs::read_to_string(path()).unwrap();
    assert_eq!(on_disk, render(&build()), "run write_the_vectors");
}

#[test]
fn the_vectors_verify_and_name_the_account() {
    let file: J = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(
        file["keys"]["ed25519"]["public"].as_str().unwrap(),
        hex::encode(pair().public_key().as_ref())
    );
    let cases = file["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for case in cases {
        let body = unb64(case["body"].as_str().unwrap());
        let want = unb64(case["data"].as_str().unwrap());
        let config = if case["form"] == "stream" {
            let header = unb64(case["stream_header"].as_str().unwrap());
            // the body of a stream, however it arrives
            for piece in [body.len(), 1, 7] {
                let Verified::Stream(h) = Incoming::parse(&header)
                    .unwrap()
                    .verify(&key(), &expect())
                    .unwrap()
                else {
                    panic!()
                };
                let mut sb = StreamBody::new(h, key(), 64 << 20);
                let mut out = Vec::new();
                for part in body.chunks(piece) {
                    for c in sb.push(part).unwrap() {
                        out.extend(c);
                    }
                }
                sb.finish().unwrap();
                assert_eq!(out, want);
            }
            verify_stream(&header, &body).unwrap()
        } else {
            let Verified::Message(m) = Incoming::parse(&body)
                .unwrap()
                .verify(&key(), &expect())
                .unwrap()
            else {
                panic!()
            };
            assert_eq!(m.body, want);
            m.config
        };
        assert_eq!(
            config.act_as.as_deref(),
            case["act_as"].as_str(),
            "{}",
            case["id"]
        );
    }
}
