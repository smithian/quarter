//! OAuth tokens. Access tokens are `at+jwt` HS256 JWTs under a key derived from
//! `secrets/oauth-hmac` (N8 "access-token"); they carry no `scope` (D1): the
//! resource server reads permissions from the session. Refresh tokens and codes are
//! opaque, `{prefix}-{id}.{64 hex}`, and only their SHA-256 is stored (B1).

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Access-token lifetime.
pub const ACCESS_SECS: u64 = 15 * 60;
/// An authorization code's lifetime (N14).
pub const CODE_SECS: u64 = 5 * 60;
/// A PAR `request_uri`'s lifetime.
pub const PAR_SECS: u64 = 5 * 60;
const DAY: u64 = 86_400;
/// Public clients: the refresh token and the session.
pub const PUBLIC_REFRESH_SECS: u64 = 14 * DAY;
pub const PUBLIC_SESSION_SECS: u64 = 14 * DAY;
/// Confidential clients.
pub const CONFIDENTIAL_REFRESH_SECS: u64 = 90 * DAY;
pub const CONFIDENTIAL_SESSION_SECS: u64 = 2 * 365 * DAY;

pub const REFRESH_PREFIX: &str = "ref";
pub const CODE_PREFIX: &str = "cod";
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:req-";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cnf {
    pub jkt: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub client_id: String,
    pub cnf: Cnf,
    pub jti: String,
    /// The OAuth session.
    pub sid: String,
    pub iat: u64,
    pub exp: u64,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum TokenError {
    #[error("token could not be verified")]
    Invalid,
    #[error("token has expired")]
    Expired,
}

/// The access-token key.
pub struct AccessKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for AccessKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessKey(<redacted>)")
    }
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: String,
}

impl AccessKey {
    /// From the OAuth secret: its "access-token" subkey.
    pub fn new(oauth_secret: &[u8; 32]) -> AccessKey {
        AccessKey(super::subkey(oauth_secret, "access-token"))
    }

    fn mac(&self) -> Hmac<Sha256> {
        Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("HMAC takes any key length")
    }

    pub fn issue(&self, claims: &AccessClaims) -> String {
        let h = URL_SAFE_NO_PAD.encode(json!({"alg": "HS256", "typ": "at+jwt"}).to_string());
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).expect("claims serialize"));
        let mut mac = self.mac();
        mac.update(format!("{h}.{p}").as_bytes());
        let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        format!("{h}.{p}.{sig}")
    }

    /// Verify the MAC, `typ` and expiry at `now` (unix seconds). The caller checks
    /// `iss`, `aud`, `sub`, the DPoP binding and the session.
    pub fn verify(&self, token: &str, now: u64) -> Result<AccessClaims, TokenError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(TokenError::Invalid);
        };
        let decode = |x: &str| URL_SAFE_NO_PAD.decode(x).map_err(|_| TokenError::Invalid);
        let header: Header =
            serde_json::from_slice(&decode(h)?).map_err(|_| TokenError::Invalid)?;
        if header.alg != "HS256" || header.typ != "at+jwt" {
            return Err(TokenError::Invalid);
        }
        let mut mac = self.mac();
        mac.update(format!("{h}.{p}").as_bytes());
        mac.verify_slice(&decode(s)?)
            .map_err(|_| TokenError::Invalid)?;
        let claims: AccessClaims =
            serde_json::from_slice(&decode(p)?).map_err(|_| TokenError::Invalid)?;
        if claims.exp <= now {
            return Err(TokenError::Expired);
        }
        Ok(claims)
    }
}

/// `n` random bytes, hex.
pub fn random_hex(n: usize) -> String {
    let mut b = vec![0u8; n];
    OsRng.fill_bytes(&mut b);
    hex(&b)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A random id: 16 bytes, base64url.
pub fn random_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

/// A new opaque token bound to `id`: `{prefix}-{id}.{64 hex}`.
pub fn bound_token(prefix: &str, id: &str) -> String {
    format!("{prefix}-{id}.{}", random_hex(32))
}

/// The id a `{prefix}-{id}.{64 hex}` token is bound to.
pub fn token_id<'a>(prefix: &str, token: &'a str) -> Option<&'a str> {
    let rest = token.strip_prefix(prefix)?.strip_prefix('-')?;
    let (id, secret) = rest.rsplit_once('.')?;
    let ok = !id.is_empty()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && secret.len() == 64
        && secret
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ok.then_some(id)
}

/// SHA-256 of a token, hex: what the store keeps.
pub fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

/// A refresh token for session `sid`.
pub fn refresh_token(sid: &str) -> (String, String) {
    let t = bound_token(REFRESH_PREFIX, sid);
    let h = token_hash(&t);
    (t, h)
}

/// The PKCE S256 challenge of `verifier`.
pub fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
