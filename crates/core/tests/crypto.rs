use std::sync::atomic::{AtomicUsize, Ordering};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use pdsswarm_core::clock::{Clock, FakeClock, SystemClock};
use pdsswarm_core::crypto::{
    normalize_der, sign_checked, CryptoError, KeyAlg, PublicKey, Signer, SigningKey,
};
use rand_core::OsRng;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigFixture {
    comment: String,
    message_base64: String,
    public_key_did: String,
    signature_base64: String,
    valid_signature: bool,
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DidKeyFixture {
    private_key_bytes_hex: Option<String>,
    private_key_bytes_base58: Option<String>,
    public_did_key: String,
}

fn fixture<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn signature_fixtures_match_valid_flag() {
    let entries: Vec<SigFixture> = fixture("signature-fixtures.json");
    assert_eq!(entries.len(), 6);
    for e in entries {
        let key = PublicKey::from_did_key(&e.public_key_did).unwrap();
        let msg = STANDARD_NO_PAD.decode(&e.message_base64).unwrap();
        let sig = STANDARD_NO_PAD.decode(&e.signature_base64).unwrap();
        let res = key.verify(&msg, &sig);
        assert_eq!(res.is_ok(), e.valid_signature, "{}", e.comment);
        if e.tags.iter().any(|t| t == "high-s") {
            assert_eq!(res, Err(CryptoError::HighS), "{}", e.comment);
        }
        if e.tags.iter().any(|t| t == "der-encoded") {
            assert_eq!(res, Err(CryptoError::BadLength), "{}", e.comment);
        }
    }
}

#[test]
fn didkey_fixtures_roundtrip_k256_and_p256() {
    for (file, alg) in [
        ("w3c_didkey_K256.json", KeyAlg::K256),
        ("w3c_didkey_P256.json", KeyAlg::P256),
    ] {
        let entries: Vec<DidKeyFixture> = fixture(file);
        assert!(!entries.is_empty());
        for e in entries {
            let sk = match (&e.private_key_bytes_hex, &e.private_key_bytes_base58) {
                (Some(h), _) => hex(h),
                (None, Some(b)) => bs58::decode(b).into_vec().unwrap(),
                (None, None) => panic!("fixture entry without a private key"),
            };
            let key = SigningKey::from_bytes(alg, &sk).unwrap();
            assert_eq!(key.public().to_did_key(), e.public_did_key);
            assert_eq!(key.public().alg(), alg);
            let parsed = PublicKey::from_did_key(&e.public_did_key).unwrap();
            assert_eq!(parsed.to_did_key(), e.public_did_key);
            assert_eq!(parsed, key.public());
        }
    }
}

#[test]
fn didkey_rejects_garbage() {
    let good = SigningKey::generate(KeyAlg::P256, &mut OsRng)
        .public()
        .to_did_key();
    for bad in [
        "did:web:example.com",
        "did:key:abc",
        "did:key:z",
        &good[..good.len() - 1],
        // ed25519 multicodec (0xed 0x01), unsupported
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
    ] {
        assert!(PublicKey::from_did_key(bad).is_err(), "{bad}");
    }
}

#[test]
fn sign_is_low_s_compact_and_verifies() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let key = SigningKey::generate(alg, &mut OsRng);
        for _ in 0..16 {
            let sig = key.sign(b"hello").unwrap();
            assert_eq!(sig.len(), 64);
            key.public().verify(b"hello", &sig).unwrap();
            assert_eq!(
                key.public().verify(b"hellp", &sig),
                Err(CryptoError::InvalidSignature)
            );
        }
        let other = SigningKey::generate(alg, &mut OsRng);
        let sig = key.sign(b"hello").unwrap();
        assert_eq!(
            other.public().verify(b"hello", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }
}

#[test]
fn sign_is_hedged_not_deterministic() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let key = SigningKey::from_bytes(alg, &[7u8; 32]).unwrap();
        let a = key.sign(b"same message").unwrap();
        let b = key.sign(b"same message").unwrap();
        assert_ne!(a, b);
        key.public().verify(b"same message", &a).unwrap();
        key.public().verify(b"same message", &b).unwrap();
    }
}

#[test]
fn normalize_der_yields_verifiable_low_s() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use sha2::{Digest, Sha256};
    let sk = p256::ecdsa::SigningKey::random(&mut OsRng);
    let key = SigningKey::from_bytes(KeyAlg::P256, &sk.to_bytes()).unwrap();
    let prehash = Sha256::digest(b"enclave message");
    let mut saw_high = false;
    for _ in 0..32 {
        let sig: p256::ecdsa::Signature = sk.sign_prehash(&prehash).unwrap();
        // Force the high-S variant, as an enclave may return.
        let high = match sig.normalize_s() {
            Some(_) => sig,
            None => {
                let (r, s) = sig.split_scalars();
                p256::ecdsa::Signature::from_scalars(r, -*s).unwrap()
            }
        };
        assert!(high.normalize_s().is_some());
        let raw_high = high.to_bytes();
        assert_eq!(
            key.public().verify(b"enclave message", &raw_high),
            Err(CryptoError::HighS)
        );
        let fixed = normalize_der(KeyAlg::P256, high.to_der().as_bytes()).unwrap();
        key.public().verify(b"enclave message", &fixed).unwrap();
        saw_high = true;
    }
    assert!(saw_high);
    // K-256 as well.
    let kk = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let ksig = kk.sign(b"m").unwrap();
    let der = k256::ecdsa::Signature::from_slice(&ksig).unwrap().to_der();
    assert_eq!(normalize_der(KeyAlg::K256, der.as_bytes()).unwrap(), ksig);
    assert_eq!(
        normalize_der(KeyAlg::P256, &[0x30, 0x02, 0x00]),
        Err(CryptoError::InvalidSignature)
    );
}

#[test]
fn from_bytes_rejects_bad_keys() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        assert_eq!(
            SigningKey::from_bytes(alg, &[0u8; 32]).err(),
            Some(CryptoError::InvalidKey)
        );
        assert_eq!(
            SigningKey::from_bytes(alg, &[1u8; 31]).err(),
            Some(CryptoError::InvalidKey)
        );
    }
}

#[test]
fn verify_rejects_wrong_lengths() {
    let key = SigningKey::generate(KeyAlg::K256, &mut OsRng);
    let sig = key.sign(b"x").unwrap();
    assert_eq!(
        key.public().verify(b"x", &sig[..63]),
        Err(CryptoError::BadLength)
    );
    let mut long = sig.to_vec();
    long.push(0);
    assert_eq!(
        key.public().verify(b"x", &long),
        Err(CryptoError::BadLength)
    );
    assert_eq!(
        key.public().verify(b"x", &[0u8; 64]),
        Err(CryptoError::InvalidSignature)
    );
}

struct FaultySigner {
    inner: SigningKey,
    calls: AtomicUsize,
    good_after: usize,
}

impl Signer for FaultySigner {
    fn public(&self) -> PublicKey {
        self.inner.public()
    }
    fn sign(&self, msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        let n = self.calls.fetch_add(1, Ordering::SeqCst);
        let mut sig = self.inner.sign(msg)?;
        if n < self.good_after {
            sig[10] ^= 0x01;
        }
        Ok(sig)
    }
}

#[test]
fn sign_checked_retries_then_faults() {
    let f = FaultySigner {
        inner: SigningKey::generate(KeyAlg::K256, &mut OsRng),
        calls: AtomicUsize::new(0),
        good_after: usize::MAX,
    };
    assert_eq!(sign_checked(&f, b"m"), Err(CryptoError::SignatureFault));
    assert_eq!(f.calls.load(Ordering::SeqCst), 2);
}

#[test]
fn sign_checked_recovers_on_second_attempt() {
    let f = FaultySigner {
        inner: SigningKey::generate(KeyAlg::P256, &mut OsRng),
        calls: AtomicUsize::new(0),
        good_after: 1,
    };
    let sig = sign_checked(&f, b"m").unwrap();
    f.public().verify(b"m", &sig).unwrap();
    assert_eq!(f.calls.load(Ordering::SeqCst), 2);
    // A good signer is called once.
    let g = FaultySigner {
        inner: SigningKey::generate(KeyAlg::P256, &mut OsRng),
        calls: AtomicUsize::new(0),
        good_after: 0,
    };
    sign_checked(&g, b"m").unwrap();
    assert_eq!(g.calls.load(Ordering::SeqCst), 1);
}

struct ErrSigner(CryptoError);
impl Signer for ErrSigner {
    fn public(&self) -> PublicKey {
        SigningKey::from_bytes(KeyAlg::P256, &[9u8; 32])
            .unwrap()
            .public()
    }
    fn sign(&self, _msg: &[u8]) -> Result<[u8; 64], CryptoError> {
        Err(self.0.clone())
    }
}

#[test]
fn sign_checked_passes_through_hardware_errors() {
    assert_eq!(
        sign_checked(&ErrSigner(CryptoError::UserCancelled), b"m"),
        Err(CryptoError::UserCancelled)
    );
    assert_eq!(
        sign_checked(&ErrSigner(CryptoError::Unavailable), b"m"),
        Err(CryptoError::Unavailable)
    );
}

#[test]
fn fake_clock_wall_and_monotonic() {
    let c = FakeClock::new(1_000);
    assert_eq!(c.now_micros(), 1_000);
    let m0 = c.monotonic_micros();
    c.advance(500);
    assert_eq!(c.now_micros(), 1_500);
    assert_eq!(c.monotonic_micros(), m0 + 500);
    c.step_wall(-1_200);
    assert_eq!(c.now_micros(), 300);
    assert_eq!(c.monotonic_micros(), m0 + 500);
    c.set(9_000);
    assert_eq!(c.now_micros(), 9_000);
    assert_eq!(c.monotonic_micros(), m0 + 500);
    let s = SystemClock::new();
    assert!(s.now_micros() > 1_700_000_000_000_000);
    let a = s.monotonic_micros();
    assert!(s.monotonic_micros() >= a);
}

#[test]
fn signing_key_bytes_roundtrip_and_debug_hides_secret() {
    for alg in [KeyAlg::K256, KeyAlg::P256] {
        let key = SigningKey::generate(alg, &mut OsRng);
        let bytes = key.to_bytes();
        let back = SigningKey::from_bytes(alg, &bytes).unwrap();
        assert_eq!(back.public(), key.public());
        assert_eq!(back.alg(), alg);
        let dbg = format!("{key:?}");
        assert!(dbg.contains(&key.public().to_did_key()), "{dbg}");
        assert!(dbg.contains(&format!("{alg:?}")), "{dbg}");
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!dbg.contains(&hex));
    }
}
