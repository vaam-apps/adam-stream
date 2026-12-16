//! The `ECPrivateKey` of draft-07 section 4.2.2 (P-256 only). The draft fixes every byte but the key.

/// Bytes before `d` (draft-07 Table 3, P-256).
const BEFORE: [u8; 7] = [0x30, 0x31, 0x02, 0x01, 0x01, 0x04, 0x20];
/// Bytes after `d`: `[0]` parameters holding the OID of P-256 (draft-07 Table 3).
const AFTER: [u8; 12] = [
    0xA0, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07,
];

/// Length of the P-256 `ECPrivateKey`: 7 + 32 + 12.
pub const EC_PRIVATE_KEY_LEN: usize = 51;

/// True when `b` has exactly the form of the draft: the fixed bytes around a 32-byte `d`, and no `publicKey` field.
pub fn is_p256_ec_private_key(b: &[u8]) -> bool {
    b.len() == EC_PRIVATE_KEY_LEN && b[..7] == BEFORE && b[39..] == AFTER
}
