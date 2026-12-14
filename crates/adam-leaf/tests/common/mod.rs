//! A test CA that writes certificates by hand (DER), and a DER reader for the tests. Test-only: no key here is real.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use jiff::Timestamp;

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend_from_slice(&[0x81, n as u8]);
    } else {
        out.extend_from_slice(&[0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

/// One element: tag, content, whole element, rest.
pub fn next(der: &[u8]) -> (u8, &[u8], &[u8], &[u8]) {
    let tag = der[0];
    let (len, hdr) = match der[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (der[2] as usize, 3),
        0x82 => (((der[2] as usize) << 8) | der[3] as usize, 4),
        _ => panic!("length"),
    };
    (
        tag,
        &der[hdr..hdr + len],
        &der[..hdr + len],
        &der[hdr + len..],
    )
}

/// The SubjectPublicKeyInfo element of a certificate request.
pub fn csr_spki(csr: &[u8]) -> Vec<u8> {
    let (_, req, _, _) = next(csr);
    let (_, info, _, _) = next(req);
    let (_, _, _, rest) = next(info); // version
    let (_, _, _, rest) = next(rest); // subject
    let (_, _, spki, _) = next(rest);
    spki.to_vec()
}

/// The info, the algorithm and the signature of a certificate request.
pub fn csr_parts(csr: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (_, req, _, _) = next(csr);
    let (_, _, info, rest) = next(req);
    let (_, _, alg, rest) = next(rest);
    let (_, bits, _, _) = next(rest);
    (info.to_vec(), alg.to_vec(), bits[1..].to_vec())
}

fn gtime(t: Timestamp) -> Vec<u8> {
    let s = t.strftime("%Y%m%d%H%M%SZ").to_string();
    tlv(0x18, s.as_bytes())
}

pub struct TestCa {
    key: Ed25519KeyPair,
    serial: std::sync::atomic::AtomicU8,
}

impl TestCa {
    pub fn new() -> Self {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        Self {
            key: Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap(),
            serial: std::sync::atomic::AtomicU8::new(1),
        }
    }

    /// A certificate for `spki`, valid from `nb` to `na`, signed by this CA.
    pub fn issue(&self, spki: &[u8], nb: Timestamp, na: Timestamp) -> Vec<u8> {
        let ed = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
        let name = tlv(
            0x30,
            &tlv(
                0x31,
                &tlv(
                    0x30,
                    &[&[0x06, 0x03, 0x55, 0x04, 0x03][..], &tlv(0x0c, b"test")].concat(),
                ),
            ),
        );
        let serial = self
            .serial
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tbs = tlv(
            0x30,
            &[
                &tlv(0xa0, &[0x02, 0x01, 0x02])[..],
                &[0x02, 0x01, serial],
                &ed,
                &name,
                &tlv(0x30, &[gtime(nb), gtime(na)].concat()),
                &name,
                spki,
            ]
            .concat(),
        );
        let sig = self.key.sign(&tbs);
        tlv(
            0x30,
            &[
                &tbs[..],
                &ed,
                &tlv(0x03, &[&[0][..], sig.as_ref()].concat()),
            ]
            .concat(),
        )
    }

    pub fn cert(&self) -> Vec<u8> {
        let spki = [
            &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ][..],
            self.key.public_key().as_ref(),
        ]
        .concat();
        self.issue(
            &spki,
            Timestamp::UNIX_EPOCH,
            "2100-01-01T00:00:00Z".parse().unwrap(),
        )
    }
}
