//! The answer form (ADR-0002): item 0 states the server's choice, then the service's items pass through.
//!
//! `vectors/cose-answer/answers.json` is written by `write_the_vectors` from the cases below, never by hand. The test
//! `the_vectors_are_current` fails when the file and the cases differ. `every_vector` reads only the file and feeds each
//! wire split at every byte, and one byte at a time.
//!
//! ```sh
//! cargo test -p adam-cose-stream --test answer -- --ignored write_the_vectors
//! ```

use adam_cose_stream::cbor::{encode, int, text};
use adam_cose_stream::{
    AnswerConfig, AnswerDecoder, Dict, Error, Keys, Kind, MAX_ANSWER_CONFIG, StreamConfig,
    encode_answer_head,
};
use ciborium::Value;
use serde_json::{Value as J, json};

fn path() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../vectors/cose-answer/answers.json")
}

fn item(pairs: &[(&str, i64)]) -> Vec<u8> {
    let m = pairs
        .iter()
        .map(|(k, v)| (text(k), int(*v)))
        .collect::<Vec<_>>();
    encode(&Value::Map(m)).unwrap()
}

fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    items.concat()
}

fn dict() -> Dict {
    Dict {
        id: "d-test".into(),
        version: 3,
    }
}

fn map(entries: Vec<(Value, Value)>) -> Vec<u8> {
    encode(&Value::Map(entries)).unwrap()
}

fn ok(name: &str, head: &[u8], body: &[u8], c: &AnswerConfig) -> J {
    let wire = [head, body].concat();
    json!({
        "name": name,
        "wire_hex": hex::encode(wire),
        "ok": {
            "kind": c.kind.as_str(),
            "keys": c.keys.map(Keys::as_str),
            "dict": c.dict.as_ref().map(|d| json!({"id": d.id, "version": d.version})),
            "content_type": c.inner_content_type(),
            "body_hex": hex::encode(body),
        }
    })
}

fn err(name: &str, wire: &[u8], e: Error) -> J {
    json!({"name": name, "wire_hex": hex::encode(wire), "error": e.as_str()})
}

fn cases() -> Vec<J> {
    let one = item(&[("a", 1)]);
    let two = seq(&[item(&[("a", 1)]), item(&[("b", 2)])]);
    let mut out = Vec::new();
    for (name, c, body) in [
        ("named_bytes", AnswerConfig::named(Kind::Bytes), one.clone()),
        (
            "named_events",
            AnswerConfig::named(Kind::Events),
            two.clone(),
        ),
        (
            "compact_bytes",
            AnswerConfig::compact(Kind::Bytes, None),
            one.clone(),
        ),
        (
            "compact_events_with_dict",
            AnswerConfig::compact(Kind::Events, Some(dict())),
            two.clone(),
        ),
        ("empty_body", AnswerConfig::named(Kind::Events), vec![]),
    ] {
        out.push(ok(name, &encode_answer_head(&c), &body, &c));
    }
    // the item 0 a consumer used to build by hand from a request config: chunk and mode are there and are ignored
    let mut legacy = StreamConfig::new(65536);
    legacy.kind = Kind::Events;
    legacy.keys = Some(Keys::Compact);
    let c = AnswerConfig::compact(Kind::Events, None);
    out.push(ok("request_shaped_item_0", &legacy.encode(), &two, &c));
    // unknown labels, a text label, and a bad value under labels an answer ignores
    let head = map(vec![
        (int(2), int(1)),
        (int(99), text("x")),
        (text("t"), int(1)),
        (int(1), text("not a chunk size")),
        (int(3), int(9)),
        (int(7), int(5)),
    ]);
    let c = AnswerConfig::named(Kind::Bytes);
    out.push(ok("unknown_labels_ignored", &head, &one, &c));

    let tail = one.clone();
    let bad = |entries: Vec<(Value, Value)>| [map(entries), tail.clone()].concat();
    let m = Error::Malformed;
    out.push(err(
        "item_0_is_an_array",
        &[
            encode(&Value::Array(vec![int(2), int(1)])).unwrap(),
            tail.clone(),
        ]
        .concat(),
        m,
    ));
    out.push(err(
        "item_0_is_an_integer",
        &[encode(&int(1)).unwrap(), tail.clone()].concat(),
        m,
    ));
    out.push(err("kind_missing", &bad(vec![(int(4), int(1))]), m));
    out.push(err("kind_unknown", &bad(vec![(int(2), int(3))]), m));
    out.push(err(
        "kind_not_a_number",
        &bad(vec![(int(2), text("events"))]),
        m,
    ));
    out.push(err(
        "keys_unknown",
        &bad(vec![(int(2), int(1)), (int(4), int(9))]),
        m,
    ));
    out.push(err(
        "dict_half_given",
        &bad(vec![
            (int(2), int(1)),
            (int(4), int(1)),
            (int(5), text("d")),
        ]),
        m,
    ));
    out.push(err(
        "dict_without_keys",
        &bad(vec![
            (int(2), int(1)),
            (int(5), text("d")),
            (int(6), int(1)),
        ]),
        m,
    ));
    out.push(err(
        "dict_id_empty",
        &bad(vec![
            (int(2), int(1)),
            (int(4), int(1)),
            (int(5), text("")),
            (int(6), int(1)),
        ]),
        m,
    ));
    // {4: 1, 2: 1}: keys out of order, so not the deterministic encoding
    out.push(err(
        "item_0_not_deterministic",
        &[vec![0xa2, 0x04, 0x01, 0x02, 0x01], tail.clone()].concat(),
        m,
    ));
    out.push(err(
        "item_0_oversize",
        &bad(vec![
            (int(2), int(1)),
            (int(99), text(&"x".repeat(MAX_ANSWER_CONFIG + 100))),
        ]),
        Error::Oversize,
    ));
    out.push(err("no_item_0", &[], Error::Truncated));
    let head = encode_answer_head(&AnswerConfig::compact(Kind::Bytes, Some(dict())));
    out.push(err("item_0_cut", &head[..head.len() - 1], Error::Truncated));
    out
}

fn file() -> J {
    json!({
        "about": "Answers of application/vnd.another.cose+cbor-seq; v=1 (ADR-0002). Item 0 states the server's choice, then the service's items follow unchanged. Written by `write_the_vectors` in crates/adam-cose-stream/tests/answer.rs.",
        "media_type": "application/vnd.another.cose+cbor-seq; v=1",
        "max_answer_config": MAX_ANSWER_CONFIG,
        "cases": cases(),
    })
}

#[test]
#[ignore = "writes the vector file"]
fn write_the_vectors() {
    let mut s = serde_json::to_string_pretty(&file()).unwrap();
    s.push('\n');
    std::fs::write(path(), s).unwrap();
}

#[test]
fn the_vectors_are_current() {
    let on_disk: J = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    assert_eq!(
        on_disk,
        file(),
        "run: cargo test -p adam-cose-stream --test answer -- --ignored write_the_vectors"
    );
}

fn drive(parts: &[&[u8]]) -> Result<(AnswerConfig, Vec<u8>), Error> {
    let mut d = AnswerDecoder::new();
    let (mut choice, mut body) = (None, Vec::new());
    for p in parts {
        let pushed = d.push(p)?;
        if let Some(c) = pushed.choice {
            assert!(choice.replace(c).is_none(), "the choice comes once");
        }
        assert!(choice.is_some() || pushed.body.is_empty());
        body.extend_from_slice(pushed.body);
    }
    let fin = d.finish()?;
    assert_eq!(Some(&fin), choice.as_ref());
    Ok((fin, body))
}

fn check(case: &J, parts: &[&[u8]]) {
    let name = case["name"].as_str().unwrap();
    let got = drive(parts);
    if let Some(e) = case.get("error") {
        assert_eq!(got.unwrap_err().as_str(), e.as_str().unwrap(), "{name}");
        return;
    }
    let want = &case["ok"];
    let (c, body) = got.unwrap_or_else(|e| panic!("{name}: {e}"));
    assert_eq!(c.kind.as_str(), want["kind"], "{name}");
    assert_eq!(
        c.keys.map(Keys::as_str).map(J::from).unwrap_or(J::Null),
        want["keys"],
        "{name}"
    );
    let d = c
        .dict
        .as_ref()
        .map_or(J::Null, |d| json!({"id": d.id, "version": d.version}));
    assert_eq!(d, want["dict"], "{name}");
    assert_eq!(c.inner_content_type(), want["content_type"], "{name}");
    assert_eq!(
        hex::encode(body),
        want["body_hex"].as_str().unwrap(),
        "{name}"
    );
}

#[test]
fn every_vector() {
    let v: J = serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap();
    let cases = v["cases"].as_array().unwrap();
    assert!(cases.len() >= 15);
    for case in cases {
        let wire = hex::decode(case["wire_hex"].as_str().unwrap()).unwrap();
        check(case, &[&wire]);
        for at in 0..=wire.len() {
            check(case, &[&wire[..at], &wire[at..]]);
        }
        let singles: Vec<&[u8]> = wire.chunks(1).collect();
        check(case, &singles);
    }
}

#[test]
fn the_head_has_known_bytes() {
    let h = |c: &AnswerConfig| hex::encode(encode_answer_head(c));
    assert_eq!(h(&AnswerConfig::named(Kind::Bytes)), "a10201");
    assert_eq!(
        h(&AnswerConfig::compact(Kind::Events, None)),
        "a2020204 01".replace(' ', "")
    );
    assert_eq!(
        h(&AnswerConfig::compact(Kind::Events, Some(dict()))),
        "a4020204010566642d7465737406 03".replace(' ', "")
    );
}

#[test]
fn a_dictionary_without_keys_is_not_written() {
    let mut c = AnswerConfig::named(Kind::Bytes);
    c.dict = Some(dict());
    assert_eq!(
        encode_answer_head(&c),
        encode_answer_head(&AnswerConfig::named(Kind::Bytes))
    );
}

#[test]
fn the_content_type_follows_keys_and_kind() {
    for (c, t) in [
        (AnswerConfig::named(Kind::Bytes), "application/cbor"),
        (AnswerConfig::named(Kind::Events), "application/cbor-seq"),
        (
            AnswerConfig::compact(Kind::Bytes, None),
            "application/vnd.cratestack.compact+cbor",
        ),
        (
            AnswerConfig::compact(Kind::Events, None),
            "application/vnd.cratestack.compact+cbor-seq",
        ),
    ] {
        assert_eq!(c.inner_content_type(), t);
        assert_eq!(AnswerConfig::from_inner_content_type(t), Some(c.clone()));
        let loud = format!("{}; charset=x", t.to_uppercase());
        assert_eq!(AnswerConfig::from_inner_content_type(&loud), Some(c));
    }
    assert_eq!(
        Keys::Compact.inner_content_type(),
        "application/vnd.cratestack.compact+cbor"
    );
    assert_eq!(
        AnswerConfig::from_inner_content_type("application/json"),
        None
    );
}

#[test]
fn the_body_is_handed_back_as_a_slice_of_the_input() {
    let head = encode_answer_head(&AnswerConfig::named(Kind::Events));
    let wire = [head.clone(), b"\x01\x02\x03".to_vec()].concat();
    let mut d = AnswerDecoder::new();
    let p = d.push(&wire).unwrap();
    assert_eq!(p.body, b"\x01\x02\x03");
    assert!(std::ptr::eq(p.body.as_ptr(), wire[head.len()..].as_ptr()));
    // after the head, bytes pass through whatever they hold
    let junk = [0xff, 0xff, 0xff];
    let p = d.push(&junk).unwrap();
    assert!(p.choice.is_none());
    assert_eq!(p.body, junk);
    assert!(d.choice().is_some());
}

#[test]
fn an_error_stays() {
    let mut d = AnswerDecoder::new();
    assert_eq!(d.push(&[0x01]).unwrap_err(), Error::Malformed);
    assert_eq!(d.push(&[0xa1, 0x02, 0x01]).unwrap_err(), Error::Malformed);
    assert_eq!(d.finish().unwrap_err(), Error::Malformed);
}

#[test]
fn item_0_alone_is_a_whole_answer() {
    let c = AnswerConfig::compact(Kind::Bytes, Some(dict()));
    let (got, body) = drive(&[&encode_answer_head(&c)]).unwrap();
    assert_eq!(got, c);
    assert!(body.is_empty());
}

#[test]
fn the_limit_does_not_depend_on_the_split() {
    // exactly the limit is read; one byte more is not
    let pad = |n: usize| {
        let mut h = map(vec![(int(2), int(1)), (int(99), text(&"x".repeat(n)))]);
        // fit the item to a total length by trimming the text
        let over = h.len().saturating_sub(MAX_ANSWER_CONFIG);
        if over > 0 {
            h = map(vec![
                (int(2), int(1)),
                (int(99), text(&"x".repeat(n - over))),
            ]);
        }
        h
    };
    let at_limit = pad(MAX_ANSWER_CONFIG);
    assert_eq!(at_limit.len(), MAX_ANSWER_CONFIG);
    assert!(drive(&[&at_limit]).is_ok());
    let over = map(vec![
        (int(2), int(1)),
        (int(99), text(&"x".repeat(MAX_ANSWER_CONFIG))),
    ]);
    assert!(over.len() > MAX_ANSWER_CONFIG);
    for at in [0, 1, 500, MAX_ANSWER_CONFIG, over.len() - 1, over.len()] {
        assert_eq!(
            drive(&[&over[..at], &over[at..]]).unwrap_err(),
            Error::Oversize
        );
    }
}
