//! Token rules at their boundaries, called directly.

mod support;

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::auth::{
    verify_device_token, verify_service_token, AuthError, JtiCache, SessionError, SessionKey,
    ACCESS_SCOPE, ACCESS_SECS, REFRESH_SCOPE, REFRESH_SECS,
};
use pdsswarm_runtime::keyslot::HpkeIdentity;
use serde_json::{json, Value};
use support::*;

const LXM: &str = "POST /control/v1/activate";

fn device() -> TestDevice {
    TestDevice::new(Arc::new(FakeClock::new(T)))
}

/// A device token with `iat` and `exp` relative to now, in seconds.
fn check(d: &TestDevice, iat: i64, exp: i64) -> Result<String, AuthError> {
    let now = (T / SEC) as i64;
    let mut c = d.claims(LXM);
    c["iat"] = json!(now + iat);
    c["exp"] = json!(now + exp);
    let tok = d.token_with(&d.control, c);
    let list = d.device_list();
    verify_device_token(
        &tok,
        LXM,
        &format!("https://{HOST}"),
        Some(&list),
        now as u64,
        &JtiCache::default(),
    )
}

#[test]
fn device_token_lifetime_bounds() {
    let d = device();
    // The longest allowed: exp exactly now + 60, iat now.
    assert_eq!(check(&d, 0, 60).unwrap(), "mac");
    // One second further.
    assert!(matches!(check(&d, 1, 61), Err(AuthError::Invalid(_))));
    // iat equal to exp is fine; iat after exp is not.
    assert!(check(&d, 30, 30).is_ok());
    assert!(matches!(check(&d, 31, 30), Err(AuthError::Invalid(_))));
    // exp − iat exactly 60 is fine, 61 is not, even with exp close.
    assert!(check(&d, -30, 30).is_ok());
    assert!(matches!(check(&d, -31, 30), Err(AuthError::Invalid(_))));
    // An iat in the future does not stretch exp past now + 60.
    assert!(matches!(check(&d, 50, 100), Err(AuthError::Invalid(_))));
}

fn service_check(exp_in: u64) -> Result<(), AuthError> {
    let d = device();
    let now = T / SEC;
    let claims = json!({
        "iss": DID, "aud": format!("did:web:{HOST}"), "lxm": "com.atproto.repo.uploadBlob",
        "iat": now, "exp": now + exp_in, "jti": "j1",
    });
    let tok = d.token_with(&d.keys.repo, claims);
    verify_service_token(
        &tok,
        DID,
        &d.keys.repo.public().to_did_key(),
        &format!("did:web:{HOST}"),
        "com.atproto.repo.uploadBlob",
        now,
        &JtiCache::default(),
    )
}

#[test]
fn service_token_lifetime_bound() {
    assert!(service_check(3660).is_ok());
    assert!(matches!(service_check(3661), Err(AuthError::Invalid(_))));
}

fn payload(tok: &str) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(tok.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn session_lifetimes_and_claims() {
    let key = SessionKey::new([9u8; 32]);
    let aud = format!("did:web:{HOST}");
    let (access, refresh) = key.issue_pair(DID, &aud, 1000);
    assert_eq!(ACCESS_SECS, 2 * 3600);
    assert_eq!(REFRESH_SECS, 90 * 86_400);
    assert_eq!(payload(&access)["exp"], 1000 + 2 * 3600);
    assert_eq!(payload(&refresh)["exp"], 1000 + 90 * 86_400);
    assert!(key.verify(&access, ACCESS_SCOPE, DID, &aud, 1001).is_ok());
    // Each of scope, sub and aud must match on its own.
    for (scope, did, aud) in [
        (REFRESH_SCOPE, DID, aud.as_str()),
        (ACCESS_SCOPE, "did:plc:other", aud.as_str()),
        (ACCESS_SCOPE, DID, "did:web:other.test"),
    ] {
        assert!(matches!(
            key.verify(&access, scope, did, aud, 1001),
            Err(SessionError::Invalid)
        ));
    }
}

#[test]
fn secrets_are_redacted_in_debug() {
    let key = SessionKey::new([9u8; 32]);
    assert_eq!(format!("{key:?}"), "SessionKey(<redacted>)");
    let id = HpkeIdentity::generate();
    let s = format!("{id:?}");
    assert!(s.starts_with("HpkeIdentity"), "{s}");
    assert!(s.contains("redacted"), "{s}");
}
