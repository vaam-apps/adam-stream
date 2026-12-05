//! The media type has one parameter, `v`. The configuration is in the signed item, not here.

use adam_cose_stream::{MEDIA_TYPE, MediaType, MediaTypeError};

#[test]
fn the_type_is_short_and_the_same_for_both_forms() {
    assert_eq!(MEDIA_TYPE, "application/vnd.another.cose+cbor-seq");
    assert_eq!(
        MediaType.to_string(),
        "application/vnd.another.cose+cbor-seq; v=1"
    );
    assert_eq!(MediaType::parse(&MediaType.to_string()), Ok(MediaType));
}

#[test]
fn case_space_quotes_and_unknown_names_are_tolerated() {
    for s in [
        format!("{}; v=1", MEDIA_TYPE.to_uppercase()),
        format!("{} ;  V = \"1\" ;", MEDIA_TYPE),
        format!("{MEDIA_TYPE}; future=\"a;b\"; v=1"),
        // the old parameters are only unknown names now
        format!("{MEDIA_TYPE}; v=1; chunk=1048576; keys=cmp+cstack"),
    ] {
        assert_eq!(MediaType::parse(&s), Ok(MediaType), "{s}");
    }
}

#[test]
fn what_a_verifier_answers_415_to() {
    let e = |s: &str| MediaType::parse(s).unwrap_err();
    assert_eq!(e("application/json; v=1"), MediaTypeError::WrongType);
    // the type before the cutover is not accepted
    assert_eq!(
        e(
            "application/vnd.another.cose-stream+cbor-seq; v=1; chunk=32; alg=-19; kind=bytes; mode=sig"
        ),
        MediaTypeError::WrongType
    );
    assert_eq!(e(MEDIA_TYPE), MediaTypeError::Missing("v"));
    assert_eq!(
        e(&format!("{MEDIA_TYPE}; v=2")),
        MediaTypeError::UnsupportedVersion
    );
    assert_eq!(
        e(&format!("{MEDIA_TYPE}; v=0")),
        MediaTypeError::UnsupportedVersion
    );
    assert_eq!(
        e(&format!("{MEDIA_TYPE}; v=x")),
        MediaTypeError::InvalidValue("v")
    );
    assert_eq!(
        e(&format!("{MEDIA_TYPE}; v=1; V=1")),
        MediaTypeError::Duplicate("v")
    );
    assert_eq!(e(&format!("{MEDIA_TYPE}; v")), MediaTypeError::Syntax);
    assert_eq!(e(&format!("{MEDIA_TYPE}; v=\"1")), MediaTypeError::Syntax);
}
