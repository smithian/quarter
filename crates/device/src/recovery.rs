//! Recovery keys: the rotation key that outranks every device key, kept off the devices.
//!
//! The phrase form is a 24-word BIP39 phrase (English, no passphrase) whose seed is run
//! through SLIP-0010 for nist256p1 at [`PHRASE_PATH`]; the result is a P-256 key. The
//! phrase and everything derived from it live only in memory, in `Zeroizing` buffers.

use pdsswarm_core::crypto::{KeyAlg, Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

const H: u32 = 1 << 31;

/// `m/2026'/0'`. Fixed for ever: changing it changes every phrase's key.
pub const PHRASE_PATH: [u32; 2] = [2026 | H, H];

/// Words in a pdsswarm recovery phrase (256 bits of entropy).
pub const PHRASE_WORDS: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error("not a valid recovery phrase: {0}")]
    BadPhrase(String),
    #[error("this recovery key is {got}, but the DID expects {expected}")]
    WrongKey { expected: String, got: String },
    #[error("no YubiKey found")]
    NoCard,
    #[error("the YubiKey's signature slot is not usable")]
    Slot,
    #[error("the YubiKey's management key is not usable")]
    ManagementKey,
    #[error("YubiKey: {0}")]
    Card(String),
}

/// A key that can sign PLC operations as the DID's top rotation key.
pub trait RecoveryKey: Send + Sync {
    fn did_key(&self) -> String;
    fn signer(&self) -> Box<dyn Signer>;
}

impl<T: RecoveryKey + ?Sized> RecoveryKey for &T {
    fn did_key(&self) -> String {
        (**self).did_key()
    }

    fn signer(&self) -> Box<dyn Signer> {
        (**self).signer()
    }
}

/// The phrase recovery key, held in memory only for as long as an operation needs it.
pub struct PhraseKey {
    key: SigningKey,
    did_key: String,
}

impl std::fmt::Debug for PhraseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PhraseKey")
            .field("did_key", &self.did_key)
            .finish_non_exhaustive()
    }
}

impl PhraseKey {
    /// A fresh phrase and its key. The caller shows the phrase once, on the terminal.
    pub fn generate() -> (PhraseKey, Zeroizing<String>) {
        let mut entropy = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *entropy);
        let m = bip39::Mnemonic::from_entropy(&*entropy).expect("32 bytes is valid entropy");
        let phrase = Zeroizing::new(m.words().collect::<Vec<_>>().join(" "));
        let key = PhraseKey::from_mnemonic(&m);
        (key, phrase)
    }

    /// Trim, collapse whitespace, lowercase, NFKD; then 24 words with a valid checksum.
    pub fn from_phrase(phrase: &str) -> Result<PhraseKey, RecoveryError> {
        let phrase = normalise(phrase);
        let words = phrase.split(' ').filter(|w| !w.is_empty()).count();
        if words != PHRASE_WORDS {
            return Err(RecoveryError::BadPhrase(format!(
                "{PHRASE_WORDS} words expected, got {words}"
            )));
        }
        let m = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &phrase)
            .map_err(|e| RecoveryError::BadPhrase(e.to_string()))?;
        Ok(PhraseKey::from_mnemonic(&m))
    }

    fn from_mnemonic(m: &bip39::Mnemonic) -> PhraseKey {
        let seed = Zeroizing::new(m.to_seed_normalized(""));
        let (secret, _chain) = slip10::derive(&*seed, &PHRASE_PATH);
        let key = SigningKey::from_bytes(KeyAlg::P256, &*secret)
            .expect("SLIP-0010 yields a scalar in [1, n)");
        let did_key = key.public().to_did_key();
        PhraseKey { key, did_key }
    }
}

impl RecoveryKey for PhraseKey {
    fn did_key(&self) -> String {
        self.did_key.clone()
    }

    fn signer(&self) -> Box<dyn Signer> {
        Box::new(self.key.clone())
    }
}

/// A software recovery key, for tests and for callers that already hold a key.
pub struct SoftRecovery(SigningKey);

impl SoftRecovery {
    pub fn new(key: SigningKey) -> SoftRecovery {
        SoftRecovery(key)
    }
}

impl RecoveryKey for SoftRecovery {
    fn did_key(&self) -> String {
        self.0.public().to_did_key()
    }

    fn signer(&self) -> Box<dyn Signer> {
        Box::new(self.0.clone())
    }
}

/// Lowercase, NFKD, and single spaces between words.
fn normalise(s: &str) -> Zeroizing<String> {
    let lower = Zeroizing::new(s.to_lowercase());
    let nfkd = Zeroizing::new(lower.nfkd().collect::<String>());
    let mut out = Zeroizing::new(String::with_capacity(nfkd.len()));
    for w in nfkd.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(w);
    }
    out
}

/// Whether `answers` are the phrase's words at `picks` (0-based, distinct, in range).
pub fn confirm_words(phrase: &str, picks: [usize; 3], answers: [&str; 3]) -> bool {
    let phrase = normalise(phrase);
    let words: Vec<&str> = phrase.split(' ').filter(|w| !w.is_empty()).collect();
    let distinct = picks[0] != picks[1] && picks[0] != picks[2] && picks[1] != picks[2];
    distinct
        && picks.iter().zip(answers).all(|(&i, a)| {
            let a = normalise(a);
            !a.is_empty() && words.get(i) == Some(&a.as_str())
        })
}

/// SLIP-0010 private derivation for nist256p1.
pub mod slip10 {
    use hmac::{Hmac, Mac};
    use p256::elliptic_curve::sec1::ToEncodedPoint;
    use p256::elliptic_curve::{Field, PrimeField};
    use p256::{FieldBytes, ProjectivePoint, Scalar};
    use sha2::Sha512;
    use zeroize::Zeroizing;

    type Secret = Zeroizing<[u8; 32]>;

    fn hmac(key: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 64]> {
        let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key length");
        for p in parts {
            mac.update(p);
        }
        Zeroizing::new(mac.finalize().into_bytes().into())
    }

    fn split(i: &[u8; 64]) -> (Secret, Secret) {
        let mut l = Zeroizing::new([0u8; 32]);
        let mut r = Zeroizing::new([0u8; 32]);
        l.copy_from_slice(&i[..32]);
        r.copy_from_slice(&i[32..]);
        (l, r)
    }

    /// A scalar from 32 big-endian bytes, if it is below n.
    fn scalar(b: &[u8; 32]) -> Option<Scalar> {
        Option::from(Scalar::from_repr(FieldBytes::from(*b)))
    }

    /// (private key, chain code) at `path` (indices with bit 31 set are hardened).
    pub fn derive(seed: &[u8], path: &[u32]) -> (Secret, Secret) {
        // Master: retry with I as the data while IL is 0 or not below n.
        let mut i = hmac(b"Nist256p1 seed", &[seed]);
        let (mut k, mut c) = loop {
            let (l, r) = split(&i);
            match scalar(&l) {
                Some(s) if !bool::from(s.is_zero()) => break (s, r),
                _ => i = hmac(b"Nist256p1 seed", &[&*i]),
            }
        };
        for &index in path {
            let ser = index.to_be_bytes();
            let mut i = if index & super::H != 0 {
                let kb = Zeroizing::new(<[u8; 32]>::from(k.to_repr()));
                hmac(&*c, &[&[0], &*kb, &ser])
            } else {
                let p = (ProjectivePoint::GENERATOR * k)
                    .to_affine()
                    .to_encoded_point(true);
                hmac(&*c, &[p.as_bytes(), &ser])
            };
            // Retry with 0x01 ‖ IR ‖ ser32(i) while IL is not below n or the child is 0.
            let (child, chain) = loop {
                let (l, r) = split(&i);
                if let Some(il) = scalar(&l) {
                    let child = il + k;
                    if !bool::from(child.is_zero()) {
                        break (child, r);
                    }
                }
                i = hmac(&*c, &[&[1], &*r, &ser]);
            };
            k = child;
            c = chain;
        }
        let out = Zeroizing::new(<[u8; 32]>::from(k.to_repr()));
        (out, c)
    }
}
