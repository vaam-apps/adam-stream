//! The incremental encoder writes the bytes of `encode_stream_with`, however the data is split, and the decoder accepts them.

use std::convert::Infallible;

use adam_cose_stream::{
    Alg, Expect, HeaderItem, Key, Keys, MediaType, Params, StreamBody, StreamConfig, StreamEncoder,
    encode_stream_with,
};
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};

const CHUNK: usize = 64;
const KID: [u8; 8] = [3; 8];
const NONCE: [u8; 16] = [4; 16];
const SID: [u8; 16] = [5; 16];

fn pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[9u8; 32]).expect("a seed")
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("pending"),
    }
}

fn params(keys: Option<Keys>) -> Params<'static> {
    let mut config = StreamConfig::new(CHUNK);
    config.keys = keys;
    Params {
        alg: Alg::Ed25519,
        method: "POST",
        path: "/v1/upload",
        content_type: "application/octet-stream",
        exp: 1_795_000_060,
        config,
    }
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 7 % 251) as u8).collect()
}

/// The whole stream through the incremental encoder, with the data cut into pieces of `piece` bytes (0: an empty body, one
/// empty push). Also returns the most the encoder held and the media type.
fn incremental(p: &Params<'_>, body: &[u8], piece: usize) -> (Vec<u8>, String) {
    let k = pair();
    let mut sign =
        |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(k.sign(&m).as_ref().to_vec()));
    let (mut enc, header) = ready(StreamEncoder::start(&mut sign, KID, NONCE, SID, p)).unwrap();
    let media = StreamEncoder::media_type().to_string();
    let mut out = header;
    let mut pieces: Vec<&[u8]> = if piece == 0 {
        vec![]
    } else {
        body.chunks(piece).collect()
    };
    if pieces.is_empty() {
        pieces.push(&[]);
    }
    for part in pieces {
        for item in ready(enc.push(&mut sign, part)).unwrap() {
            out.extend(item);
        }
    }
    out.extend(ready(enc.finish(&mut sign)).unwrap());
    (out, media)
}

fn whole(p: &Params<'_>, body: &[u8]) -> (Vec<u8>, String, Vec<u8>) {
    let k = pair();
    let e = ready(encode_stream_with(
        |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(k.sign(&m).as_ref().to_vec())),
        KID,
        NONCE,
        SID,
        p,
        body,
    ))
    .unwrap();
    (e.body, e.media_type, e.header)
}

/// The wire written out by hand from the layout in the README, so that the encoder's bytes are compared with something
/// other than themselves.
fn reference(p: &Params<'_>, data: &[u8]) -> Vec<u8> {
    use adam_cose_stream::{cbor::encode, sha256, to_be_signed};
    use ciborium::Value;
    let k = pair();
    let chunk = p.config.chunk;
    let b = |x: &[u8]| Value::Bytes(x.to_vec());
    let t = |x: &str| Value::Text(x.to_owned());
    let i = |x: i64| Value::Integer(x.into());
    let mut cfg = vec![(i(1), i(chunk as i64)), (i(2), i(1)), (i(3), i(2))];
    if p.config.keys.is_some() {
        cfg.push((i(4), i(1)));
    }
    let item0 = encode(&Value::Map(cfg)).unwrap();
    let prot = encode(&Value::Map(vec![
        (i(1), i(-19)),
        (i(4), b(&KID)),
        (i(-70000), i(-16)),
        (i(-70001), b(&sha256(&item0))),
    ]))
    .unwrap();
    let payload = encode(&Value::Map(vec![
        (i(4), i(p.exp)),
        (i(7), b(&NONCE)),
        (i(-1), i(1)),
        (i(-2), b(&SID)),
        (i(-3), i(-19)),
        (i(-5), i(-16)),
        (i(-6), t(p.content_type)),
        (i(-8), t(p.method)),
        (i(-9), t(p.path)),
        (i(-10), t("req")),
    ]))
    .unwrap();
    let sig = k
        .sign(&to_be_signed(&prot, &[], &payload))
        .as_ref()
        .to_vec();
    let header = encode(&Value::Array(vec![
        b(&prot),
        Value::Map(vec![]),
        b(&payload),
        b(&sig),
    ]))
    .unwrap();
    let mut body = item0.clone();
    body.extend(&header);
    let hh = sha256(&header);
    let mut prev = hh.clone();
    let pieces: Vec<&[u8]> = if data.is_empty() {
        vec![&[][..]]
    } else {
        data.chunks(chunk).collect()
    };
    let mut sent = 0u64;
    for (n, piece) in pieces.iter().enumerate() {
        let fin = n == pieces.len() - 1;
        sent += piece.len() as u64;
        let mut pl = SID.to_vec();
        pl.extend((n as u64).to_be_bytes());
        pl.push(u8::from(fin));
        pl.extend(&prev);
        pl.extend(sha256(piece));
        if fin {
            pl.extend(sent.to_be_bytes());
        }
        let tbs = encode(&Value::Array(vec![
            t("AnotherStreamChunk/1"),
            b(&hh),
            b(&[]),
            b(&pl),
        ]))
        .unwrap();
        let csig = k.sign(&tbs).as_ref().to_vec();
        prev = sha256(&csig);
        body.extend(
            encode(&Value::Array(vec![
                i(n as i64),
                Value::Bool(fin),
                b(piece),
                b(&csig),
            ]))
            .unwrap(),
        );
    }
    body
}

fn verify(media: &str, header: &[u8], stream: &[u8]) -> Vec<u8> {
    let key = Key {
        ed25519: true,
        public: pair().public_key().as_ref().to_vec(),
    };
    let hdr = HeaderItem::parse(header)
        .unwrap()
        .verify(
            &key,
            &Expect {
                media_type: media,
                method: "POST",
                path: "/v1/upload",
                now: 1_795_000_000,
                max_lifetime: 3600,
                max_total: 1 << 30,
            },
        )
        .unwrap();
    let mut sb = StreamBody::new(hdr, key, 1 << 30);
    let mut out = Vec::new();
    for c in sb.push(stream).unwrap() {
        out.extend(c);
    }
    sb.finish().unwrap();
    out
}

#[test]
fn any_split_of_the_data_gives_the_bytes_of_the_whole_encoder() {
    for keys in [None, Some(Keys::Compact)] {
        let p = params(keys);
        let sizes = [
            0,
            1,
            CHUNK - 1,
            CHUNK,
            CHUNK + 1,
            2 * CHUNK,
            2 * CHUNK + 1,
            5 * CHUNK,
            5 * CHUNK + 17,
        ];
        for n in sizes {
            let body = data(n);
            let (expected, media, header) = whole(&p, &body);
            assert_eq!(expected, reference(&p, &body), "n={n}");
            for piece in [0, 1, 2, 3, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 1000] {
                if piece == 0 && n != 0 {
                    continue;
                }
                let (got, got_media) = incremental(&p, &body, piece);
                assert_eq!(got, expected, "n={n} piece={piece} keys={keys:?}");
                assert_eq!(got_media, media);
            }
            // the decoder accepts it and returns the data
            assert_eq!(verify(&media, &header, &expected), body, "n={n}");
            assert_eq!(MediaType::parse(&media), Ok(MediaType));
            let head = HeaderItem::parse(&header).unwrap();
            assert_eq!(head.config.keys, keys);
            assert_eq!(head.config.chunk, CHUNK);
        }
    }
}

#[test]
fn an_exact_multiple_ends_with_a_full_final_chunk() {
    let p = params(None);
    let body = data(2 * CHUNK);
    let k = pair();
    let mut sign =
        |m: Vec<u8>| std::future::ready(Ok::<_, Infallible>(k.sign(&m).as_ref().to_vec()));
    let (mut enc, _) = ready(StreamEncoder::start(&mut sign, KID, NONCE, SID, &p)).unwrap();
    // the second chunk is held until the end shows it is the last
    assert_eq!(ready(enc.push(&mut sign, &body)).unwrap().len(), 1);
    assert!(!ready(enc.finish(&mut sign)).unwrap().is_empty());
}

#[test]
fn both_forms_have_the_short_media_type() {
    let (_, media, _) = whole(&params(None), &[1, 2, 3]);
    assert_eq!(media, "application/vnd.another.cose+cbor-seq; v=1");
}

#[test]
fn a_signer_that_fails_ends_the_push_with_its_error() {
    let p = params(None);
    let mut calls = 0;
    let k = pair();
    let mut sign = |m: Vec<u8>| {
        calls += 1;
        std::future::ready(if calls < 2 {
            Ok(k.sign(&m).as_ref().to_vec())
        } else {
            Err("keystore locked")
        })
    };
    let (mut enc, _) = ready(StreamEncoder::start(&mut sign, KID, NONCE, SID, &p)).unwrap();
    assert_eq!(
        ready(enc.push(&mut sign, &data(3 * CHUNK))).unwrap_err(),
        "keystore locked"
    );
}
