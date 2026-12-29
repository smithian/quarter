//! Hardened ECDSA over K-256 and P-256: compact 64-byte low-S signatures over the
//! SHA-256 of the message, hedged nonces, and verify-before-emit (`sign_checked`).

use rand_core::{CryptoRngCore, OsRng};
use sha2::{Digest, Sha256};
use signature::hazmat::{PrehashVerifier, RandomizedPrehashSigner};

/// The two curves ATproto allows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyAlg {
    K256,
    P256,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key")]
    InvalidKey,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("signature is not low-S")]
    HighS,
    #[error("signature must be exactly 64 bytes")]
    BadLength,
    #[error("signer produced a signature that does not verify, twice")]
    SignatureFault,
    #[error("unsupported or malformed did:key")]
    UnsupportedDidKey,
    #[error("signer unavailable")]
    Unavailable,
    #[error("user cancelled signing")]
    UserCancelled,
}

/// A software signing key.
#[derive(Clone)]
pub enum SigningKey {
    K256(k256::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
}

/// A public key on either curve.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicKey {
    K256(k256::ecdsa::VerifyingKey),
    P256(p256::ecdsa::VerifyingKey),
}

/// Anything that signs: a software key here, a hardware key on a device.
///
/// `sign` returns a compact low-S signature over SHA-256(msg). Callers in core go
/// through [`sign_checked`], which verifies the result before it is used.
pub trait Signer: Send + Sync {
    fn public(&self) -> PublicKey;
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError>;
}

impl SigningKey {
    pub fn generate(alg: KeyAlg, rng: &mut impl CryptoRngCore) -> SigningKey {
        match alg {
            KeyAlg::K256 => SigningKey::K256(k256::ecdsa::SigningKey::random(rng)),
            KeyAlg::P256 => SigningKey::P256(p256::ecdsa::SigningKey::random(rng)),
        }
    }

    /// From a 32-byte big-endian secret scalar.
    pub fn from_bytes(alg: KeyAlg, bytes: &[u8]) -> Result<SigningKey, CryptoError> {
        // The curve crates left-pad short slices; a 31-byte key is a truncated key.
        if bytes.len() != 32 {
            return Err(CryptoError::InvalidKey);
        }
        match alg {
            KeyAlg::K256 => k256::ecdsa::SigningKey::from_slice(bytes).map(SigningKey::K256),
            KeyAlg::P256 => p256::ecdsa::SigningKey::from_slice(bytes).map(SigningKey::P256),
        }
        .map_err(|_| CryptoError::InvalidKey)
    }

    pub fn alg(&self) -> KeyAlg {
        match self {
            SigningKey::K256(_) => KeyAlg::K256,
            SigningKey::P256(_) => KeyAlg::P256,
        }
    }

    /// The 32-byte secret scalar.
    pub fn to_bytes(&self) -> [u8; 32] {
        match self {
            SigningKey::K256(k) => k.to_bytes().into(),
            SigningKey::P256(k) => k.to_bytes().into(),
        }
    }

    pub fn public(&self) -> PublicKey {
        match self {
            SigningKey::K256(k) => PublicKey::K256(*k.verifying_key()),
            SigningKey::P256(k) => PublicKey::P256(*k.verifying_key()),
        }
    }

    /// Sign with a hedged nonce (RFC 6979 plus 32 bytes from `rng`), normalized to low-S.
    pub fn sign_with_rng(
        &self,
        msg: &[u8],
        rng: &mut impl CryptoRngCore,
    ) -> Result<[u8; 64], CryptoError> {
        let prehash = Sha256::digest(msg);
        let bytes = match self {
            SigningKey::K256(k) => {
                let sig: k256::ecdsa::Signature = k
                    .sign_prehash_with_rng(rng, &prehash)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                sig.normalize_s().unwrap_or(sig).to_bytes()
            }
            SigningKey::P256(k) => {
                let sig: p256::ecdsa::Signature = k
                    .sign_prehash_with_rng(rng, &prehash)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                sig.normalize_s().unwrap_or(sig).to_bytes()
            }
        };
        Ok(bytes.into())
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SigningKey({:?}, {})",
            self.alg(),
            self.public().to_did_key()
        )
    }
}

impl Signer for SigningKey {
    fn public(&self) -> PublicKey {
        SigningKey::public(self)
    }

    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        self.sign_with_rng(msg, &mut OsRng)
    }
}

impl PublicKey {
    pub fn alg(&self) -> KeyAlg {
        match self {
            PublicKey::K256(_) => KeyAlg::K256,
            PublicKey::P256(_) => KeyAlg::P256,
        }
    }

    /// The 33-byte compressed SEC1 point.
    pub fn to_compressed(&self) -> Vec<u8> {
        match self {
            PublicKey::K256(k) => k.to_encoded_point(true).as_bytes().to_vec(),
            PublicKey::P256(k) => k.to_encoded_point(true).as_bytes().to_vec(),
        }
    }

    /// From a SEC1-encoded point (compressed or not).
    pub fn from_sec1(alg: KeyAlg, bytes: &[u8]) -> Result<PublicKey, CryptoError> {
        match alg {
            KeyAlg::K256 => k256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map(PublicKey::K256),
            KeyAlg::P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes).map(PublicKey::P256),
        }
        .map_err(|_| CryptoError::InvalidKey)
    }

    /// Verify a compact 64-byte low-S signature over SHA-256(msg). DER and high-S
    /// signatures are rejected.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        if sig.len() != 64 {
            return Err(CryptoError::BadLength);
        }
        let prehash = Sha256::digest(msg);
        match self {
            PublicKey::K256(k) => {
                let s = k256::ecdsa::Signature::from_slice(sig)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                if s.normalize_s().is_some() {
                    return Err(CryptoError::HighS);
                }
                k.verify_prehash(&prehash, &s)
            }
            PublicKey::P256(k) => {
                let s = p256::ecdsa::Signature::from_slice(sig)
                    .map_err(|_| CryptoError::InvalidSignature)?;
                if s.normalize_s().is_some() {
                    return Err(CryptoError::HighS);
                }
                k.verify_prehash(&prehash, &s)
            }
        }
        .map_err(|_| CryptoError::InvalidSignature)
    }

    pub fn to_did_key(&self) -> String {
        crate::didkey::encode(self)
    }

    pub fn from_did_key(did: &str) -> Result<PublicKey, CryptoError> {
        crate::didkey::decode(did)
    }
}

/// Convert a DER ECDSA signature (as hardware enclaves return) to compact r‖s with low S.
pub fn normalize_der(alg: KeyAlg, der: &[u8]) -> Result<[u8; 64], CryptoError> {
    let bytes = match alg {
        KeyAlg::K256 => {
            let s =
                k256::ecdsa::Signature::from_der(der).map_err(|_| CryptoError::InvalidSignature)?;
            s.normalize_s().unwrap_or(s).to_bytes()
        }
        KeyAlg::P256 => {
            let s =
                p256::ecdsa::Signature::from_der(der).map_err(|_| CryptoError::InvalidSignature)?;
            s.normalize_s().unwrap_or(s).to_bytes()
        }
    };
    Ok(bytes.into())
}

/// Sign and verify before emitting. On a mismatch, sign once more; if that also fails
/// to verify, return `SignatureFault`. Signer errors pass through unchanged.
pub fn sign_checked(signer: &dyn Signer, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
    let key = signer.public();
    for _ in 0..2 {
        let sig = signer.sign(msg)?;
        if key.verify(msg, &sig).is_ok() {
            return Ok(sig);
        }
    }
    Err(CryptoError::SignatureFault)
}
