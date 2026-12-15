//! The keys and the signature, as byte strings of fixed sizes.

use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa65, Seed, Signature as MlSignature,
    SigningKey as MlSigningKey, VerifyingKey,
};

use crate::error::Error;
use crate::{
    LABEL, MLDSA_PUBLIC_LEN, MLDSA_SIGNATURE_LEN, PRIVATE_KEY_LEN, PUBLIC_KEY_LEN, SEED_LEN,
    SIGNATURE_LEN, representative,
};

/// A composite public key: the 1952-byte ML-DSA-65 key, then the 32-byte Ed25519 key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    bytes: [u8; PUBLIC_KEY_LEN],
}

/// A composite signature: 3373 bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    bytes: [u8; SIGNATURE_LEN],
}

/// A composite private key. No `Clone`, no accessor for the private half, a `Debug` that prints no key.
pub struct SigningKey {
    ml: MlSigningKey<MlDsa65>,
    ed: Ed25519KeyPair,
    public: PublicKey,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PublicKey(ML-DSA-65-Ed25519)")
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Signature(ML-DSA-65-Ed25519)")
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(ML-DSA-65-Ed25519)")
    }
}

impl PublicKey {
    /// From the 1984 bytes `SerializePublicKey` produces.
    ///
    /// # Errors
    /// [`Error::BadKey`] when the length is not 1984.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; PUBLIC_KEY_LEN] = b.try_into().map_err(|_| Error::BadKey)?;
        Ok(Self { bytes })
    }

    /// The 1984 bytes of `SerializePublicKey`.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Checks `sig` over `message`. Both parts must verify.
    ///
    /// # Errors
    /// [`Error::BadSignature`] when either part fails.
    pub fn verify(&self, message: &[u8], sig: &Signature) -> Result<(), Error> {
        let (ml_pk, ed_pk) = self.bytes.split_at(MLDSA_PUBLIC_LEN);
        let (ml_sig, ed_sig) = sig.bytes.split_at(MLDSA_SIGNATURE_LEN);
        let m = representative(message);

        let enc =
            EncodedVerifyingKey::<MlDsa65>::try_from(ml_pk).map_err(|_| Error::BadSignature)?;
        let vk = VerifyingKey::<MlDsa65>::decode(&enc);
        let ml = MlSignature::<MlDsa65>::try_from(ml_sig).map_err(|_| Error::BadSignature)?;
        let ml_ok = vk.verify_with_context(&m, LABEL, &ml);
        let ed_ok = UnparsedPublicKey::new(&ED25519, ed_pk)
            .verify(&m, ed_sig)
            .is_ok();
        if ml_ok && ed_ok {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl Signature {
    /// From the 3373 bytes `SerializeSignatureValue` produces.
    ///
    /// # Errors
    /// [`Error::BadSignatureLength`] when the length is not 3373.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; SIGNATURE_LEN] = b.try_into().map_err(|_| Error::BadSignatureLength)?;
        Ok(Self { bytes })
    }

    /// The 3373 bytes of `SerializeSignatureValue`.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.bytes
    }
}

impl SigningKey {
    /// From the 64 bytes `SerializePrivateKey` produces: the ML-DSA seed, then the Ed25519 seed.
    ///
    /// # Errors
    /// [`Error::BadKey`] when the length is not 64 or the provider rejects the Ed25519 seed.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        if b.len() != PRIVATE_KEY_LEN {
            return Err(Error::BadKey);
        }
        let (ml_seed, ed_seed) = b.split_at(SEED_LEN);
        let seed = Seed::try_from(ml_seed).map_err(|_| Error::BadKey)?;
        let ml = MlSigningKey::<MlDsa65>::from_seed(&seed);
        let ed = Ed25519KeyPair::from_seed_unchecked(ed_seed).map_err(|_| Error::BadKey)?;
        let mut public = [0u8; PUBLIC_KEY_LEN];
        let (a, c) = public.split_at_mut(MLDSA_PUBLIC_LEN);
        a.copy_from_slice(&ml.verifying_key().encode());
        c.copy_from_slice(ed.public_key().as_ref());
        Ok(Self {
            ml,
            ed,
            public: PublicKey { bytes: public },
        })
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Signs `message`. The result is the same for the same key and message: ML-DSA runs in the deterministic mode
    /// FIPS 204 allows, and Ed25519 is deterministic.
    ///
    /// # Errors
    /// [`Error::SignFailed`] when a component signer fails.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        let m = representative(message);
        let ml = self
            .ml
            .expanded_key()
            .sign_deterministic(&m, LABEL)
            .map_err(|_| Error::SignFailed)?;
        let ed = self.ed.sign(&m);
        let mut bytes = [0u8; SIGNATURE_LEN];
        let (a, c) = bytes.split_at_mut(MLDSA_SIGNATURE_LEN);
        a.copy_from_slice(&ml.encode());
        c.copy_from_slice(ed.as_ref());
        Ok(Signature { bytes })
    }
}
