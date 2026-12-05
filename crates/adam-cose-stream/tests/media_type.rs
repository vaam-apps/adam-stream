//! The media type: every parameter parsed and written, with and without `keys`.

use adam_cose_stream::{Alg, Keys, Kind, MEDIA_TYPE, MediaType, MediaTypeError, Mode};

fn base() -> String {
    format!("{MEDIA_TYPE}; v=1; chunk=1048576; alg=-19; kind=bytes; mode=sig")
}

#[test]
fn the_canonical_form_round_trips_without_keys() {
    let s = base();
    let m = MediaType::parse(&s).unwrap();
    assert_eq!(
        m,
        MediaType {
            chunk: 1_048_576,
            alg: Alg::Ed25519,
            kind: Kind::Bytes,
            mode: Mode::Sig,
            keys: None
        }
    );
    assert_eq!(m.to_string(), s);
}

#[test]
fn the_canonical_form_round_trips_with_keys() {
    let s =
        format!("{MEDIA_TYPE}; v=1; chunk=4096; alg=-9; kind=events; mode=single; keys=cmp+cstack");
    let m = MediaType::parse(&s).unwrap();
    assert_eq!(m.keys, Some(Keys::Compact));
    assert_eq!(m.alg, Alg::Esp256);
    assert_eq!(m.kind, Kind::Events);
    assert_eq!(m.mode, Mode::Single);
    assert_eq!(m.to_string(), s);
}

#[test]
fn case_space_quotes_order_and_unknown_names_are_tolerated() {
    let s = format!(
        "{} ;  MODE = \"sig\" ;V=1;Chunk=\"16\";ALG=-19 ;kind=bytes;future=\"a;b\"; Keys=cmp+cstack;",
        MEDIA_TYPE.to_uppercase()
    );
    let m = MediaType::parse(&s).unwrap();
    assert_eq!(m.chunk, 16);
    assert_eq!(m.mode, Mode::Sig);
    assert_eq!(m.keys, Some(Keys::Compact));
}

#[test]
fn what_a_verifier_must_refuse() {
    let with = |extra: &str| format!("{}; {extra}", base());
    let e = |s: &str| MediaType::parse(s).unwrap_err();
    assert_eq!(e("application/json"), MediaTypeError::WrongType);
    assert_eq!(e(&with("alg=-9")), MediaTypeError::Duplicate("alg"));
    assert_eq!(e(&with("ALG=-9")), MediaTypeError::Duplicate("alg"));
    assert_eq!(e(&with("keys=named")), MediaTypeError::InvalidValue("keys"));
    assert_eq!(
        e(&with("keys=cmp+cstack; keys=cmp+cstack")),
        MediaTypeError::Duplicate("keys")
    );
    assert_eq!(e(&with("novalue")), MediaTypeError::Syntax);
    assert_eq!(e(&with("future=\"open")), MediaTypeError::Syntax);
    let swap = |from: &str, to: &str| base().replace(from, to);
    assert_eq!(e(&swap("v=1", "v=2")), MediaTypeError::UnsupportedVersion);
    assert_eq!(e(&swap("v=1", "v=x")), MediaTypeError::InvalidValue("v"));
    assert_eq!(
        e(&swap("alg=-19", "alg=-7")),
        MediaTypeError::InvalidValue("alg")
    );
    assert_eq!(
        e(&swap("kind=bytes", "kind=text")),
        MediaTypeError::InvalidValue("kind")
    );
    assert_eq!(
        e(&swap("mode=sig", "mode=other")),
        MediaTypeError::InvalidValue("mode")
    );
    assert_eq!(
        e(&swap("chunk=1048576", "chunk=0")),
        MediaTypeError::InvalidValue("chunk")
    );
    assert_eq!(
        e(&swap("chunk=1048576", "chunk=+5")),
        MediaTypeError::InvalidValue("chunk")
    );
    assert_eq!(e(&swap("; v=1", "")), MediaTypeError::Missing("v"));
    assert_eq!(e(&swap("; mode=sig", "")), MediaTypeError::Missing("mode"));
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
