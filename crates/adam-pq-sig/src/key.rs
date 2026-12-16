//! The keys and the signature, as byte strings.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ED25519, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair, UnparsedPublicKey,
};
use ml_dsa::{
    EncodedVerifyingKey, Keypair, MlDsa44, MlDsa65, MlDsaParams, Seed, Signature as MlSignature,
    SigningKey as MlSigningKey, VerifyingKey,
};

use crate::der::{EC_PRIVATE_KEY_LEN, is_p256_ec_private_key};
use crate::error::Error;
use crate::{Algorithm, representative};

const SEED_LEN: usize = 32;

/// A composite public key: the ML-DSA key, then the Ed25519 key or the uncompressed P-256 point.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    alg: Algorithm,
    bytes: Vec<u8>,
}

/// A composite signature: the ML-DSA signature, then the Ed25519 signature or a DER `Ecdsa-Sig-Value`.
#[derive(Clone, PartialEq, Eq)]
pub struct Signature {
    alg: Algorithm,
    bytes: Vec<u8>,
}

enum Parts {
    Ed25519(MlSigningKey<MlDsa44>, Ed25519KeyPair),
    Es256(MlSigningKey<MlDsa65>, EcdsaKeyPair),
}

/// A composite private key. No `Clone`, no accessor for the private half, a `Debug` that prints no key.
pub struct SigningKey {
    parts: Parts,
    public: PublicKey,
}

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", self.alg.jose_alg())
    }
}

impl core::fmt::Debug for Signature {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Signature({})", self.alg.jose_alg())
    }
}

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SigningKey({})", self.public.alg.jose_alg())
    }
}

fn ml_verify<P: MlDsaParams>(pk: &[u8], m: &[u8], label: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = EncodedVerifyingKey::<P>::try_from(pk) else {
        return false;
    };
    let vk = VerifyingKey::<P>::decode(&enc);
    let Ok(ml) = MlSignature::<P>::try_from(sig) else {
        return false;
    };
    vk.verify_with_context(m, label, &ml)
}

impl PublicKey {
    /// From the bytes `SerializePublicKey` produces.
    ///
    /// # Errors
    /// [`Error::BadKey`] when the length is not [`Algorithm::public_key_len`], or an ECDSA point does not start with
    /// `0x04`.
    pub fn from_bytes(alg: Algorithm, b: &[u8]) -> Result<Self, Error> {
        if b.len() != alg.public_key_len() {
            return Err(Error::BadKey);
        }
        if alg == Algorithm::MlDsa65Es256 && b[alg.ml_public_len()] != 0x04 {
            return Err(Error::BadKey);
        }
        Ok(Self {
            alg,
            bytes: b.to_vec(),
        })
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The bytes of `SerializePublicKey`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Checks `sig` over `message`. Both parts must verify.
    ///
    /// # Errors
    /// [`Error::BadSignature`] when either part fails, the point is not on the curve, or `sig` is for another algorithm.
    pub fn verify(&self, message: &[u8], sig: &Signature) -> Result<(), Error> {
        if sig.alg != self.alg {
            return Err(Error::BadSignature);
        }
        let (ml_pk, trad_pk) = self.bytes.split_at(self.alg.ml_public_len());
        let (ml_sig, trad_sig) = sig.bytes.split_at(self.alg.ml_signature_len());
        let m = representative(self.alg, message);
        let label = self.alg.label();
        let (ml_ok, trad_ok) = match self.alg {
            Algorithm::MlDsa44Ed25519 => (
                ml_verify::<MlDsa44>(ml_pk, &m, label, ml_sig),
                UnparsedPublicKey::new(&ED25519, trad_pk)
                    .verify(&m, trad_sig)
                    .is_ok(),
            ),
            Algorithm::MlDsa65Es256 => (
                ml_verify::<MlDsa65>(ml_pk, &m, label, ml_sig),
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, trad_pk)
                    .verify(&m, trad_sig)
                    .is_ok(),
            ),
        };
        if ml_ok && trad_ok {
            Ok(())
        } else {
            Err(Error::BadSignature)
        }
    }
}

impl Signature {
    /// From the bytes `SerializeSignatureValue` produces.
    ///
    /// # Errors
    /// [`Error::BadSignatureLength`] when the length is outside [`Algorithm::min_signature_len`] to
    /// [`Algorithm::max_signature_len`].
    pub fn from_bytes(alg: Algorithm, b: &[u8]) -> Result<Self, Error> {
        if !(alg.min_signature_len()..=alg.max_signature_len()).contains(&b.len()) {
            return Err(Error::BadSignatureLength);
        }
        Ok(Self {
            alg,
            bytes: b.to_vec(),
        })
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.alg
    }

    /// The bytes of `SerializeSignatureValue`.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

impl SigningKey {
    /// From the bytes `SerializePrivateKey` produces: the 32-byte ML-DSA seed, then the Ed25519 seed (32 bytes) or the
    /// 51-byte `ECPrivateKey` of draft-07 section 4.2.2 (no `publicKey` field).
    ///
    /// # Errors
    /// [`Error::BadKey`] when the length is not [`Algorithm::private_key_len`], the `ECPrivateKey` is not exactly the
    /// draft's form, or the provider rejects the key.
    pub fn from_bytes(alg: Algorithm, b: &[u8]) -> Result<Self, Error> {
        if b.len() != alg.private_key_len() {
            return Err(Error::BadKey);
        }
        let (ml_seed, trad) = b.split_at(SEED_LEN);
        let seed = Seed::try_from(ml_seed).map_err(|_| Error::BadKey)?;
        let mut public = Vec::with_capacity(alg.public_key_len());
        let parts = match alg {
            Algorithm::MlDsa44Ed25519 => {
                let ml = MlSigningKey::<MlDsa44>::from_seed(&seed);
                let ed = Ed25519KeyPair::from_seed_unchecked(trad).map_err(|_| Error::BadKey)?;
                public.extend_from_slice(&ml.verifying_key().encode());
                public.extend_from_slice(ed.public_key().as_ref());
                Parts::Ed25519(ml, ed)
            }
            Algorithm::MlDsa65Es256 => {
                debug_assert_eq!(trad.len(), EC_PRIVATE_KEY_LEN);
                if !is_p256_ec_private_key(trad) {
                    return Err(Error::BadKey);
                }
                let ml = MlSigningKey::<MlDsa65>::from_seed(&seed);
                let ec = EcdsaKeyPair::from_private_key_der(&ECDSA_P256_SHA256_ASN1_SIGNING, trad)
                    .map_err(|_| Error::BadKey)?;
                public.extend_from_slice(&ml.verifying_key().encode());
                public.extend_from_slice(ec.public_key().as_ref());
                Parts::Es256(ml, ec)
            }
        };
        Ok(Self {
            parts,
            public: PublicKey { alg, bytes: public },
        })
    }

    /// The algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.public.alg
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// Signs `message`. ML-DSA runs in the deterministic mode FIPS 204 allows, and Ed25519 is deterministic, so
    /// ML-DSA-44-Ed25519 gives the same signature for the same key and message. ECDSA draws a fresh random nonce, so
    /// two ML-DSA-65-ES256 signatures of one message differ in their second part; both verify.
    ///
    /// # Errors
    /// [`Error::SignFailed`] when a component signer fails.
    pub fn sign(&self, message: &[u8]) -> Result<Signature, Error> {
        let alg = self.public.alg;
        let m = representative(alg, message);
        let label = alg.label();
        let mut bytes = Vec::with_capacity(alg.max_signature_len());
        match &self.parts {
            Parts::Ed25519(ml, ed) => {
                let s = ml
                    .expanded_key()
                    .sign_deterministic(&m, label)
                    .map_err(|_| Error::SignFailed)?;
                bytes.extend_from_slice(&s.encode());
                bytes.extend_from_slice(ed.sign(&m).as_ref());
            }
            Parts::Es256(ml, ec) => {
                let s = ml
                    .expanded_key()
                    .sign_deterministic(&m, label)
                    .map_err(|_| Error::SignFailed)?;
                let e = ec
                    .sign(&SystemRandom::new(), &m)
                    .map_err(|_| Error::SignFailed)?;
                bytes.extend_from_slice(&s.encode());
                bytes.extend_from_slice(e.as_ref());
            }
        }
        Ok(Signature { alg, bytes })
    }
}
