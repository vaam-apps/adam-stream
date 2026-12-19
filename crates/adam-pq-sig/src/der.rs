//! The `ECPrivateKey` of draft-07 section 4.2.2 (P-256 and P-384). The draft fixes every byte but the key (Table 3).

use crate::Trad;

/// Bytes before `d` and after `d` (draft-07 Table 3), and the length of `d`.
const fn form(t: Trad) -> (&'static [u8], &'static [u8], usize) {
    match t {
        Trad::P256 => (
            &[0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20],
            &[
                0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
            ],
            32,
        ),
        Trad::P384 => (
            &[0x30, 0x3E, 0x02, 0x01, 0x01, 0x04, 0x30],
            &[0xA0, 0x07, 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22],
            48,
        ),
        Trad::Ed25519 => (&[], &[], 32),
    }
}

/// True when `b` has exactly the form of the draft for the curve: the fixed bytes around `d`, and no `publicKey` field.
pub fn is_ec_private_key(t: Trad, b: &[u8]) -> bool {
    let (before, after, n) = form(t);
    b.len() == before.len() + n + after.len() && b.starts_with(before) && b.ends_with(after)
}
