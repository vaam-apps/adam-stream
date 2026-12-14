//! The encoder that may wait (a keystore, a prompt) writes the same bytes as the one that answers at once, in both forms.

use std::convert::Infallible;

use adam_cose_stream::{
    Alg, Params, StreamConfig, encode_message, encode_message_with, encode_stream,
    encode_stream_with,
};
use aws_lc_rs::signature::Ed25519KeyPair;

fn key() -> Ed25519KeyPair {
    // a fixed test seed: Ed25519 is deterministic, so the encoders can be compared byte for byte
    Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("a seed")
}

/// Drive a future that never really waits.
fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("pending"),
    }
}

fn params(chunk: usize) -> Params<'static> {
    Params {
        alg: Alg::Ed25519,
        method: "POST",
        path: "/v1/responses",
        content_type: "application/json",
        exp: 1_795_000_060,
        config: StreamConfig::new(chunk),
    }
}

#[test]
fn the_waiting_encoder_writes_the_same_bytes_in_both_forms() {
    let k = key();
    let sync_sign = |m: &[u8]| k.sign(m).as_ref().to_vec();
    let sign = |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(k.sign(&m).as_ref().to_vec()));
    let (data, p) = (vec![2u8; 2500], params(1000));
    let now = encode_stream(&sync_sign, [3; 8], [4; 16], [5; 16], &p, &data);
    let later = ready(encode_stream_with(
        sign, [3; 8], [4; 16], [5; 16], &p, &data,
    ))
    .unwrap();
    assert_eq!(now.body, later.body);
    assert_eq!(now.media_type, later.media_type);

    let now = encode_message(&sync_sign, [3; 8], [4; 16], &p, &data[..100]);
    let later = ready(encode_message_with(sign, [3; 8], [4; 16], &p, &data[..100])).unwrap();
    assert_eq!(now.body, later.body);
    assert_eq!(now.media_type, later.media_type);
}

#[test]
fn a_signer_that_fails_ends_the_encoding_with_its_error() {
    let p = params(1 << 20);
    let out = ready(encode_stream_with(
        |_m: Vec<u8>| std::future::ready(Err::<Vec<u8>, &str>("locked")),
        [0; 8],
        [0; 16],
        [0; 16],
        &p,
        b"x",
    ));
    assert_eq!(out.err(), Some("locked"));
    let out = ready(encode_message_with(
        |_m: Vec<u8>| std::future::ready(Err::<Vec<u8>, &str>("locked")),
        [0; 8],
        [0; 16],
        &p,
        b"x",
    ));
    assert_eq!(out.err(), Some("locked"));
}
