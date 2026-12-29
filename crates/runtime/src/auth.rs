//! Authentication: device tokens (control channel) and password sessions (XRPC).
//!
//! ## Device tokens
//!
//! A device token is an ES256 JWT signed by a `control_key` from the account's signed
//! device list (spec § Keys, "Device control keys"; design review S1). Claims:
//! `iss` = the device id, `aud` = `https://{hostname}`, `lxm` = `"METHOD /path"` ([`device_lxm`]),
//! `iat`, `exp` at most 60 s ahead, and a `jti` that is never accepted twice while the
//! token is live. The repo key is never accepted: it is held by leased runtimes too.

use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use pdsswarm_core::crypto::{KeyAlg, PublicKey};
use pdsswarm_core::devices::DeviceList;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The longest a device token may live, in seconds.
pub const MAX_DEVICE_TOKEN_SECS: u64 = 60;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("no bearer token")]
    Missing,
    #[error("invalid token: {0}")]
    Invalid(&'static str),
    #[error("token already used")]
    Replayed,
}

/// `jti`s seen, with their expiry (unix seconds). Expired entries are swept at most
/// once per second (S3): an expired token is rejected on `exp` anyway.
#[derive(Debug, Default)]
pub struct JtiCache {
    inner: Mutex<JtiInner>,
}

#[derive(Debug, Default)]
struct JtiInner {
    seen: HashMap<String, u64>,
    swept_at: u64,
}

/// S3: the most `jti`s a cache holds. When it is full a new one is refused, never
/// accepted unrecorded.
pub const JTI_CACHE_MAX: usize = 100_000;

#[derive(Debug, PartialEq, Eq)]
pub enum JtiInsert {
    Fresh,
    Replayed,
    Full,
}

impl JtiCache {
    /// Record `jti`, live until `exp`.
    pub fn record(&self, jti: &str, exp: u64, now: u64) -> JtiInsert {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if now > g.swept_at {
            g.seen.retain(|_, &mut e| e >= now);
            g.swept_at = now;
        }
        if g.seen.get(jti).is_some_and(|&e| e >= now) {
            return JtiInsert::Replayed;
        }
        if g.seen.len() >= JTI_CACHE_MAX && !g.seen.contains_key(jti) {
            return JtiInsert::Full;
        }
        g.seen.insert(jti.to_string(), exp);
        JtiInsert::Fresh
    }

    /// Record `jti`, live until `exp`. False if it is already recorded and live, or
    /// the cache is full.
    pub fn insert(&self, jti: &str, exp: u64, now: u64) -> bool {
        self.record(jti, exp, now) == JtiInsert::Fresh
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
}

#[derive(Deserialize)]
struct DeviceClaims {
    iss: String,
    aud: String,
    lxm: String,
    iat: u64,
    exp: u64,
    jti: String,
}

/// The `lxm` a device token for a control request carries: the HTTP method and the
/// full path, `"PUT /control/v1/blob/{cid}"` (spec, "The control channel checks the
/// device before it reads", decided 2026-12-26). The query is not part of it.
pub fn device_lxm(method: &str, path: &str) -> String {
    format!("{method} {path}")
}

/// Verify a device token for `lxm` (from [`device_lxm`]) at `now` (unix seconds) and
/// return the device id. `jtis` records the token, so it is accepted once.
pub fn verify_device_token(
    token: &str,
    lxm: &str,
    aud: &str,
    devices: Option<&DeviceList>,
    now: u64,
    jtis: &JtiCache,
) -> Result<String, AuthError> {
    let bad = AuthError::Invalid;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("malformed"));
    };
    let decode = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| bad("malformed"));
    let header: Header = serde_json::from_slice(&decode(h)?).map_err(|_| bad("header"))?;
    if header.alg != "ES256" {
        return Err(bad("alg"));
    }
    let claims: DeviceClaims = serde_json::from_slice(&decode(p)?).map_err(|_| bad("claims"))?;
    let devices = devices.ok_or(bad("no device list"))?;
    let key = devices
        .control_key(&claims.iss)
        .and_then(|k| PublicKey::from_did_key(k).ok())
        .filter(|k| k.alg() == KeyAlg::P256)
        .ok_or(bad("unknown device"))?;
    key.verify(format!("{h}.{p}").as_bytes(), &decode(s)?)
        .map_err(|_| bad("signature"))?;
    if claims.aud != aud {
        return Err(bad("aud"));
    }
    if claims.lxm != lxm {
        return Err(bad("lxm"));
    }
    if claims.exp <= now {
        return Err(bad("expired"));
    }
    if claims.exp > now + MAX_DEVICE_TOKEN_SECS
        || claims.iat > claims.exp
        || claims.exp - claims.iat > MAX_DEVICE_TOKEN_SECS
    {
        return Err(bad("lifetime"));
    }
    if claims.jti.is_empty() {
        return Err(bad("jti"));
    }
    if !jtis.insert(&claims.jti, claims.exp, now) {
        return Err(AuthError::Replayed);
    }
    Ok(claims.iss)
}

// ---- Inbound service auth ----

/// The longest an inbound service-auth token may still live when presented, in
/// seconds: `getServiceAuth` caps `exp` at 1 h for a token bound to a method.
pub const MAX_SERVICE_TOKEN_SECS: u64 = 3600 + 60;

#[derive(Deserialize)]
struct ServiceClaims {
    iss: String,
    aud: String,
    lxm: String,
    exp: u64,
    jti: String,
}

/// Verify a service-auth JWT that this account's atproto key signed for `lxm`, with
/// `aud` = this server: the Bluesky video service uploads blobs this way. `jtis` makes
/// it single-use.
pub fn verify_service_token(
    token: &str,
    did: &str,
    atproto_key: &str,
    aud: &str,
    lxm: &str,
    now: u64,
    jtis: &JtiCache,
) -> Result<(), AuthError> {
    let bad = AuthError::Invalid;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(bad("malformed"));
    };
    let decode = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| bad("malformed"));
    let header: Header = serde_json::from_slice(&decode(h)?).map_err(|_| bad("header"))?;
    let key = PublicKey::from_did_key(atproto_key).map_err(|_| bad("account key"))?;
    let alg = match key.alg() {
        KeyAlg::K256 => "ES256K",
        KeyAlg::P256 => "ES256",
    };
    if header.alg != alg {
        return Err(bad("alg"));
    }
    key.verify(format!("{h}.{p}").as_bytes(), &decode(s)?)
        .map_err(|_| bad("signature"))?;
    let claims: ServiceClaims = serde_json::from_slice(&decode(p)?).map_err(|_| bad("claims"))?;
    if claims.iss != did {
        return Err(bad("iss"));
    }
    if claims.aud != aud {
        return Err(bad("aud"));
    }
    if claims.lxm != lxm {
        return Err(bad("lxm"));
    }
    if claims.exp <= now {
        return Err(bad("expired"));
    }
    if claims.exp > now + MAX_SERVICE_TOKEN_SECS {
        return Err(bad("lifetime"));
    }
    if claims.jti.is_empty() {
        return Err(bad("jti"));
    }
    if !jtis.insert(&claims.jti, claims.exp, now) {
        return Err(AuthError::Replayed);
    }
    Ok(())
}

/// The `alg` in a JWT's header, if it parses.
pub fn jwt_alg(token: &str) -> Option<String> {
    let h = token.split('.').next()?;
    let bytes = URL_SAFE_NO_PAD.decode(h).ok()?;
    serde_json::from_slice::<Header>(&bytes).ok().map(|h| h.alg)
}

// ---- Password sessions ----

pub const ACCESS_SCOPE: &str = "com.atproto.access";
pub const REFRESH_SCOPE: &str = "com.atproto.refresh";
pub const ACCESS_SECS: u64 = 2 * 3600;
pub const REFRESH_SECS: u64 = 90 * 86_400;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClaims {
    pub scope: String,
    pub sub: String,
    pub aud: String,
    pub iat: u64,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    #[error("token could not be verified")]
    Invalid,
    #[error("token has expired")]
    Expired,
}

/// The HS256 key for session tokens; it lives in the bucket (`secrets/session-hmac`).
/// The `session-hmac` key; replaced only by the compromise reset (D4).
pub struct SessionKey(std::sync::RwLock<Zeroizing<[u8; 32]>>);

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SessionKey(<redacted>)")
    }
}

impl SessionKey {
    pub fn new(secret: [u8; 32]) -> SessionKey {
        SessionKey(std::sync::RwLock::new(Zeroizing::new(secret)))
    }

    /// Replace the key: every token issued under the old one stops verifying.
    pub fn reset(&self, secret: [u8; 32]) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Zeroizing::new(secret);
    }

    fn mac(&self) -> Hmac<Sha256> {
        let key = self.0.read().unwrap_or_else(|e| e.into_inner());
        Hmac::<Sha256>::new_from_slice(&key[..]).expect("HMAC takes any key length")
    }

    fn sign(&self, typ: &str, claims: &SessionClaims) -> String {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": "HS256", "typ": typ}).to_string());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
        let mut mac = self.mac();
        mac.update(format!("{h}.{p}").as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{h}.{p}.{sig}")
    }

    /// An access token (2 h) and a refresh token (90 d, with a fresh `jti`) for `did`.
    pub fn issue_pair(&self, did: &str, aud: &str, now: u64) -> (String, String) {
        let access = SessionClaims {
            scope: ACCESS_SCOPE.into(),
            sub: did.into(),
            aud: aud.into(),
            iat: now,
            exp: now + ACCESS_SECS,
            jti: None,
        };
        let mut jti = [0u8; 16];
        OsRng.fill_bytes(&mut jti);
        let refresh = SessionClaims {
            scope: REFRESH_SCOPE.into(),
            exp: now + REFRESH_SECS,
            jti: Some(URL_SAFE_NO_PAD.encode(jti)),
            ..access.clone()
        };
        (
            self.sign("at+jwt", &access),
            self.sign("refresh+jwt", &refresh),
        )
    }

    /// Verify a session token's MAC, `scope`, `sub`, `aud` and expiry at `now` (unix s).
    pub fn verify(
        &self,
        token: &str,
        scope: &str,
        did: &str,
        aud: &str,
        now: u64,
    ) -> Result<SessionClaims, SessionError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(SessionError::Invalid);
        };
        let decode = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| SessionError::Invalid);
        let header: Header =
            serde_json::from_slice(&decode(h)?).map_err(|_| SessionError::Invalid)?;
        if header.alg != "HS256" {
            return Err(SessionError::Invalid);
        }
        let mut mac = self.mac();
        mac.update(format!("{h}.{p}").as_bytes());
        mac.verify_slice(&decode(s)?)
            .map_err(|_| SessionError::Invalid)?;
        let claims: SessionClaims =
            serde_json::from_slice(&decode(p)?).map_err(|_| SessionError::Invalid)?;
        if claims.scope != scope || claims.sub != did || claims.aud != aud {
            return Err(SessionError::Invalid);
        }
        if claims.exp <= now {
            return Err(SessionError::Expired);
        }
        Ok(claims)
    }
}

/// Whether `hash` is an argon2 PHC string the runtime can verify against.
pub fn is_password_hash(hash: &str) -> bool {
    argon2::PasswordHash::new(hash)
        .is_ok_and(|h| matches!(h.algorithm.as_str(), "argon2id" | "argon2i" | "argon2d"))
}

/// Check `password` against an argon2 PHC `hash`, with the parameters the hash names.
pub fn verify_password(hash: &str, password: &str) -> bool {
    use argon2::PasswordVerifier;
    is_password_hash(hash)
        && argon2::PasswordHash::new(hash).is_ok_and(|h| {
            argon2::Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
}
