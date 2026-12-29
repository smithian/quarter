//! DPoP proofs (RFC 9449, atproto OAuth profile): ES256 only, server nonces required.

use axum::http::Method;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::auth::{JtiCache, JtiInsert};

/// A nonce is minted per window of this many seconds.
pub const NONCE_WINDOW_SECS: u64 = 60;
/// The current window and this many before it are accepted.
pub const NONCE_PAST_WINDOWS: u64 = 2;
/// A proof's `iat` may be this far from now either way (D2, the reference's
/// `clockTolerance`).
pub const IAT_SKEW_SECS: u64 = 180;
/// A proof's `jti` is remembered this long: four nonce windows. A restart forgets
/// it; replay after a restart is bounded by the `iat` window (N7).
pub const JTI_SECS: u64 = 4 * NONCE_WINDOW_SECS;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DpopError {
    #[error("DPoP proof required")]
    Missing,
    #[error("malformed DPoP proof")]
    Malformed,
    #[error("invalid DPoP proof signature")]
    BadSignature,
    #[error("DPoP nonce required")]
    UseNonce,
    #[error("DPoP proof replayed")]
    Replay,
    #[error("too many DPoP proofs in flight; retry later")]
    Busy,
    #[error("DPoP \"htm\" mismatch")]
    Htm,
    #[error("DPoP \"htu\" mismatch")]
    Htu,
    #[error("DPoP proof \"iat\" out of range")]
    Iat,
    #[error("DPoP \"ath\" mismatch")]
    Ath,
}

/// Stateless nonces: `base64url(HMAC(k, "dpop-nonce" ‖ window_be64))[..22]`, with
/// `k` the `dpop-nonce` subkey, so every process on the bucket agrees.
pub struct NonceSource {
    key: Zeroizing<[u8; 32]>,
}

impl NonceSource {
    /// From `secrets/oauth-hmac`.
    pub fn new(oauth_secret: &[u8; 32]) -> NonceSource {
        NonceSource {
            key: super::subkey(oauth_secret, "dpop-nonce"),
        }
    }

    fn for_window(&self, w: u64) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..]).expect("any key length");
        mac.update(b"dpop-nonce");
        mac.update(&w.to_be_bytes());
        let mut s = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        s.truncate(22);
        s
    }

    /// The nonce to hand out at `now` (unix seconds).
    pub fn current(&self, now: u64) -> String {
        self.for_window(now / NONCE_WINDOW_SECS)
    }

    /// Whether `nonce` is the current window's or one of the previous two's.
    pub fn is_valid(&self, nonce: &str, now: u64) -> bool {
        let w = now / NONCE_WINDOW_SECS;
        (0..=NONCE_PAST_WINDOWS)
            .filter_map(|i| w.checked_sub(i))
            .any(|w| self.for_window(w) == nonce)
    }
}

/// A verified proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopProof {
    /// The RFC 7638 SHA-256 thumbprint of the proof's key.
    pub jkt: String,
    pub jti: String,
}

pub struct DpopVerifier {
    pub nonces: NonceSource,
    jtis: JtiCache,
}

/// `scheme://host[:port]/path`, as `url` normalises it (lowercase scheme and host,
/// default port dropped, dot segments resolved), without query or fragment.
fn htu_form(u: &url::Url) -> Option<String> {
    if !matches!(u.scheme(), "http" | "https") || !u.username().is_empty() || u.password().is_some()
    {
        return None;
    }
    Some(format!("{}{}", u.origin().ascii_serialization(), u.path()))
}

/// The RFC 7638 thumbprint of a P-256 public JWK.
pub fn jwk_thumbprint(x: &str, y: &str) -> String {
    let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// `base64url(sha256(token))`, the `ath` claim.
pub fn ath(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// The key of a public P-256 JWK; `None` for anything else, a private one included.
fn p256_key(jwk: &Value) -> Option<(VerifyingKey, &str, &str)> {
    let o = jwk.as_object()?;
    if o.contains_key("d") || jwk["kty"] != "EC" || jwk["crv"] != "P-256" {
        return None;
    }
    let (x, y) = (jwk["x"].as_str()?, jwk["y"].as_str()?);
    let xb: [u8; 32] = URL_SAFE_NO_PAD.decode(x).ok()?.try_into().ok()?;
    let yb: [u8; 32] = URL_SAFE_NO_PAD.decode(y).ok()?.try_into().ok()?;
    let point = p256::EncodedPoint::from_affine_coordinates(&xb.into(), &yb.into(), false);
    Some((VerifyingKey::from_encoded_point(&point).ok()?, x, y))
}

impl DpopVerifier {
    pub fn new(nonces: NonceSource) -> DpopVerifier {
        DpopVerifier {
            nonces,
            jtis: JtiCache::default(),
        }
    }

    /// Verify `proof` for a request `htm htu` at `now` (unix seconds), bound to
    /// `access_token` when one is presented, without recording its `jti` (S3: the
    /// resource server checks the token first). `htu` is the server's own view of
    /// the request URL (S5), never built from the Host header.
    pub fn check(
        &self,
        proof: &str,
        htm: &Method,
        htu: &url::Url,
        access_token: Option<&str>,
        now: u64,
    ) -> Result<DpopProof, DpopError> {
        use DpopError::*;
        let mut parts = proof.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Malformed);
        };
        let json = |seg: &str| -> Result<Value, DpopError> {
            let b = URL_SAFE_NO_PAD.decode(seg).map_err(|_| Malformed)?;
            serde_json::from_slice(&b).map_err(|_| Malformed)
        };
        let header = json(h)?;
        if header["typ"] != "dpop+jwt" || header["alg"] != "ES256" {
            return Err(Malformed);
        }
        let (key, x, y) = p256_key(&header["jwk"]).ok_or(Malformed)?;
        let sig = URL_SAFE_NO_PAD.decode(s).map_err(|_| Malformed)?;
        let sig = Signature::from_slice(&sig).map_err(|_| Malformed)?;
        key.verify(format!("{h}.{p}").as_bytes(), &sig)
            .map_err(|_| BadSignature)?;
        let claims = json(p)?;
        let jti = claims["jti"]
            .as_str()
            .filter(|j| !j.is_empty() && j.len() <= 256)
            .ok_or(Malformed)?;
        if claims["htm"].as_str() != Some(htm.as_str()) {
            return Err(Htm);
        }
        let claimed = claims["htu"]
            .as_str()
            .and_then(|u| url::Url::parse(u).ok())
            .ok_or(Htu)?;
        if htu_form(&claimed).is_none() || htu_form(&claimed) != htu_form(htu) {
            return Err(Htu);
        }
        let iat = claims["iat"].as_u64().ok_or(Iat)?;
        if iat.abs_diff(now) > IAT_SKEW_SECS {
            return Err(Iat);
        }
        match &claims["nonce"] {
            Value::String(n) if self.nonces.is_valid(n, now) => {}
            Value::String(_) | Value::Null => return Err(UseNonce),
            _ => return Err(Malformed),
        }
        match (access_token, &claims["ath"]) {
            (Some(t), Value::String(a)) if *a == ath(t) => {}
            (None, Value::Null) => {}
            _ => return Err(Ath),
        }
        Ok(DpopProof {
            jkt: jwk_thumbprint(x, y),
            jti: jti.to_string(),
        })
    }

    /// `check`, then `record`.
    pub fn verify(
        &self,
        proof: &str,
        htm: &Method,
        htu: &url::Url,
        access_token: Option<&str>,
        now: u64,
    ) -> Result<DpopProof, DpopError> {
        let p = self.check(proof, htm, htu, access_token, now)?;
        self.record(&p, now)?;
        Ok(p)
    }

    /// Record a checked proof's `jti`, so it is accepted once.
    pub fn record(&self, p: &DpopProof, now: u64) -> Result<(), DpopError> {
        match self
            .jtis
            .record(&format!("{}:{}", p.jkt, p.jti), now + JTI_SECS, now)
        {
            JtiInsert::Fresh => Ok(()),
            JtiInsert::Replayed => Err(DpopError::Replay),
            JtiInsert::Full => Err(DpopError::Busy),
        }
    }
}
