//! `StreamConfig`: the labels, forward compatibility and the refusals.

use adam_cose_stream::cbor::{encode, int, text};
use adam_cose_stream::{Dict, Error, Keys, Kind, Mode, StreamConfig};
use ciborium::Value;

fn map(entries: &[(i64, Value)]) -> Vec<u8> {
    encode(&Value::Map(
        entries.iter().map(|(k, v)| (int(*k), v.clone())).collect(),
    ))
    .unwrap()
}

#[test]
fn the_labels_are_the_documented_ones() {
    let mut c = StreamConfig::new(32);
    c.keys = Some(Keys::Compact);
    c.dict = Some(Dict {
        id: "d".into(),
        version: 3,
    });
    c.accept_keys = vec![Keys::Compact];
    c.accept_dicts = vec![Dict {
        id: "d".into(),
        version: 2,
    }];
    // {1: 32, 2: 1, 3: 2, 4: 1, 5: "d", 6: 3, 7: [1], 8: [["d", 2]]}
    assert_eq!(
        hex::encode(c.encode()),
        "a8011820020103020401056164060307810108818261640 2".replace(' ', "")
    );
    assert_eq!(StreamConfig::decode(&c.encode()), Ok(c));
}

#[test]
fn a_minimal_config_is_a_three_entry_map() {
    let c = StreamConfig::new(32);
    assert_eq!(hex::encode(c.encode()), "a301182002010302");
    assert_eq!((c.kind, c.mode, c.keys), (Kind::Bytes, Mode::Sig, None));
}

#[test]
fn unknown_labels_are_ignored() {
    let bytes = map(&[
        (1, int(32)),
        (2, int(1)),
        (3, int(2)),
        (99, text("later")),
        (-5, int(1)),
    ]);
    assert_eq!(StreamConfig::decode(&bytes), Ok(StreamConfig::new(32)));
}

#[test]
fn an_unknown_entry_of_accept_keys_is_dropped_but_a_known_label_with_a_bad_value_is_an_error() {
    let base = [(1, int(32)), (2, int(1)), (3, int(2))];
    let with = |extra: (i64, Value)| {
        let mut e = base.to_vec();
        e.push(extra);
        StreamConfig::decode(&map(&e))
    };
    let got = with((7, Value::Array(vec![int(9), int(1)]))).unwrap();
    assert_eq!(got.accept_keys, vec![Keys::Compact]);
    for bad in [
        (1, int(0)),
        (1, text("32")),
        (2, int(3)),
        (3, int(0)),
        (4, int(2)),
        (7, int(1)),
        (7, Value::Array(vec![text("x")])),
        (7, Value::Array((0..17).map(|_| int(1)).collect())),
        (8, Value::Array(vec![Value::Array(vec![text("d")])])),
        (5, text("")),
    ] {
        // the duplicates of a base label cannot be built in a map, so replace instead
        let mut e: Vec<_> = base.to_vec();
        if let Some(slot) = e.iter_mut().find(|(k, _)| *k == bad.0) {
            *slot = bad;
        } else {
            e.push(bad);
        }
        assert_eq!(StreamConfig::decode(&map(&e)), Err(Error::Malformed));
    }
}

#[test]
fn required_labels_and_dictionary_rules() {
    assert_eq!(
        StreamConfig::decode(&map(&[(1, int(32)), (2, int(1))])),
        Err(Error::Malformed)
    );
    let d = |e: &[(i64, Value)]| {
        let mut all = vec![(1, int(32)), (2, int(1)), (3, int(2))];
        all.extend(e.iter().cloned());
        StreamConfig::decode(&map(&all))
    };
    // half a dictionary, and a dictionary without compact keys
    assert_eq!(d(&[(4, int(1)), (5, text("d"))]), Err(Error::Malformed));
    assert_eq!(d(&[(4, int(1)), (6, int(1))]), Err(Error::Malformed));
    assert_eq!(d(&[(5, text("d")), (6, int(1))]), Err(Error::Malformed));
    assert!(d(&[(4, int(1)), (5, text("d")), (6, int(1))]).is_ok());
}

#[test]
fn a_config_that_is_not_deterministic_cbor_is_refused() {
    // a map whose keys are out of order: {3: 2, 2: 1, 1: 32}
    let unordered = hex::decode("a3030202010118 20".replace(' ', "")).unwrap();
    assert_eq!(StreamConfig::decode(&unordered), Err(Error::Malformed));
}

#[test]
fn keys_name_their_inner_content_type() {
    assert_eq!(
        Keys::Compact.inner_content_type(),
        "application/vnd.cratestack.compact+cbor"
    );
    assert_eq!(
        Keys::from_inner_content_type("Application/vnd.cratestack.compact+cbor; charset=x"),
        Some(Keys::Compact)
    );
    assert_eq!(Keys::from_inner_content_type("application/cbor"), None);
}
