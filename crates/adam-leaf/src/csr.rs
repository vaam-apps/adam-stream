//! A PKCS#10 certificate request (RFC 2986) for the key in memory. The issuer ignores its subject, attributes and
//! extensions and names the workload itself (leaf/v1), so the request carries a fixed common name and nothing else.

use adam_cose_stream::Alg;

use crate::error::LeafError;
use crate::key::SigningKey;

/// `id-Ed25519` (RFC 8410), as an `AlgorithmIdentifier`.
const ALG_ED25519: [u8; 7] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
/// `ecdsa-with-SHA256` (RFC 5758), as an `AlgorithmIdentifier`.
const ALG_ECDSA_SHA256: [u8; 12] = [
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];
/// `id-at-commonName`.
const OID_CN: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
/// The common name. The issuer replaces the subject; this only keeps strict parsers content.
const CN: &[u8] = b"workload";

/// A DER tag-length-value.
pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(u8::try_from(n).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(content);
    out
}

/// A DER INTEGER from unsigned big-endian bytes.
fn uint(be: &[u8]) -> Vec<u8> {
    let trimmed: &[u8] = {
        let start = be
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(be.len().saturating_sub(1));
        &be[start..]
    };
    let mut v = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.first().is_some_and(|b| b & 0x80 != 0) {
        v.push(0);
    }
    v.extend_from_slice(trimmed);
    tlv(0x02, &v)
}

/// The fixed `r || s` of P-256 as the DER `Ecdsa-Sig-Value` a certificate request carries.
fn ecdsa_der(fixed: &[u8]) -> Vec<u8> {
    let (r, s) = fixed.split_at(fixed.len() / 2);
    tlv(0x30, &[uint(r), uint(s)].concat())
}

/// The DER certificate request for `key`, signed by it.
///
/// # Errors
/// [`LeafError::Key`] when the key cannot sign.
pub fn certificate_request(key: &SigningKey) -> Result<Vec<u8>, LeafError> {
    let cn = tlv(0x30, &[&OID_CN[..], &tlv(0x0c, CN)].concat());
    let subject = tlv(0x30, &tlv(0x31, &cn));
    let info = tlv(
        0x30,
        &[
            &[0x02, 0x01, 0x00][..], // version v1(0)
            &subject,
            &key.spki(),
            &[0xa0, 0x00][..], // attributes: none
        ]
        .concat(),
    );
    let raw = key.sign(&info)?;
    let (alg, sig): (&[u8], Vec<u8>) = match key.alg() {
        Alg::Ed25519 => (&ALG_ED25519, raw),
        Alg::Esp256 => (&ALG_ECDSA_SHA256, ecdsa_der(&raw)),
    };
    let bits = [&[0x00][..], &sig].concat();
    Ok(tlv(0x30, &[&info[..], alg, &tlv(0x03, &bits)].concat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_lengths_use_the_long_form() {
        assert_eq!(&tlv(0x04, &[0; 200])[..3], &[0x04, 0x81, 200]);
        assert_eq!(&tlv(0x04, &[0; 300])[..4], &[0x04, 0x82, 0x01, 0x2c]);
    }

    #[test]
    fn an_integer_with_the_high_bit_gets_a_leading_zero() {
        assert_eq!(uint(&[0x00, 0x80]), vec![0x02, 0x02, 0x00, 0x80]);
        assert_eq!(uint(&[0x00, 0x01]), vec![0x02, 0x01, 0x01]);
    }
}
