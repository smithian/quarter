//! DPoP proof verification and stateless nonces.

mod support;

use axum::http::Method;
use pdsswarm_runtime::oauth::dpop::{
    ath, jwk_thumbprint, DpopError, DpopVerifier, NonceSource, IAT_SKEW_SECS, NONCE_PAST_WINDOWS,
    NONCE_WINDOW_SECS,
};
use serde_json::json;
use support::oauth::{DpopKey, ProofClaims};

const NOW: u64 = 1_700_000_000;
const SECRET: [u8; 32] = [7; 32];
const HTU: &str = "https://pds.test/oauth/token";

fn verifier() -> DpopVerifier {
    DpopVerifier::new(NonceSource::new(&SECRET))
}

fn claims(v: &DpopVerifier, jti: &str) -> ProofClaims {
    ProofClaims {
        htm: "POST".into(),
        htu: HTU.into(),
        iat: NOW,
        jti: jti.into(),
        nonce: Some(v.nonces.current(NOW)),
        ath: None,
    }
}

fn url(s: &str) -> url::Url {
    url::Url::parse(s).unwrap()
}

fn check(v: &DpopVerifier, proof: &str) -> Result<String, DpopError> {
    v.verify(proof, &Method::POST, &url(HTU), None, NOW)
        .map(|p| p.jkt)
}

#[test]
fn valid_proof_yields_thumbprint() {
    // RFC 9449 § 6.1: the § 4.1 example key's thumbprint.
    assert_eq!(
        jwk_thumbprint(
            "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
            "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA"
        ),
        "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    );
    let v = verifier();
    let k = DpopKey::generate();
    let p = v
        .verify(
            &k.proof(&claims(&v, "j1")),
            &Method::POST,
            &url(HTU),
            None,
            NOW,
        )
        .unwrap();
    assert_eq!(p.jkt, k.jkt());
    assert_eq!(p.jti, "j1");
}

#[test]
fn missing_nonce_is_use_nonce() {
    let v = verifier();
    let k = DpopKey::generate();
    let mut c = claims(&v, "j1");
    c.nonce = None;
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::UseNonce));
    c.nonce = Some("not-a-nonce".into());
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::UseNonce));
    // A UseNonce failure does not burn the jti.
    c.nonce = Some(v.nonces.current(NOW));
    assert!(check(&v, &k.proof(&c)).is_ok());
}

#[test]
fn stale_nonce_is_use_nonce() {
    let v = verifier();
    let k = DpopKey::generate();
    let mut c = claims(&v, "j1");
    c.nonce = Some(v.nonces.current(NOW - 3 * NONCE_WINDOW_SECS));
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::UseNonce));
    // Nor is a future window's nonce accepted.
    c.nonce = Some(v.nonces.current(NOW + NONCE_WINDOW_SECS));
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::UseNonce));
}

#[test]
fn previous_window_nonce_accepted() {
    let v = verifier();
    let k = DpopKey::generate();
    for (i, back) in [1, 2].into_iter().enumerate() {
        let mut c = claims(&v, &format!("j{i}"));
        c.nonce = Some(v.nonces.current(NOW - back * NONCE_WINDOW_SECS));
        assert!(check(&v, &k.proof(&c)).is_ok(), "{back} windows back");
    }
    assert!(v.nonces.is_valid(&v.nonces.current(NOW), NOW));
    assert_ne!(
        v.nonces.current(NOW),
        v.nonces.current(NOW + NONCE_WINDOW_SECS)
    );
    assert_eq!(v.nonces.current(NOW).len(), 22);
}

#[test]
fn nonce_survives_restart() {
    let a = NonceSource::new(&SECRET);
    let b = NonceSource::new(&SECRET);
    assert_eq!(a.current(NOW), b.current(NOW));
    assert!(b.is_valid(&a.current(NOW), NOW + NONCE_WINDOW_SECS));
    let other = NonceSource::new(&[8; 32]);
    assert!(!other.is_valid(&a.current(NOW), NOW));
}

#[test]
fn replayed_jti_rejected() {
    let v = verifier();
    let k = DpopKey::generate();
    let p = k.proof(&claims(&v, "j1"));
    assert!(check(&v, &p).is_ok());
    assert_eq!(check(&v, &p), Err(DpopError::Replay));
    // Another key may use the same jti.
    assert!(check(&v, &DpopKey::generate().proof(&claims(&v, "j1"))).is_ok());
}

#[test]
fn jti_outlives_every_moment_its_proof_passes() {
    let v = verifier();
    let k = DpopKey::generate();
    let p = k.proof(&claims(&v, "j1"));
    let at = |p: &str, now: u64| v.verify(p, &Method::POST, &url(HTU), None, now).map(|_| ());
    assert_eq!(at(&p, NOW), Ok(()));
    // The last second the proof's nonce and iat still pass: a replay then is caught.
    let last = (NOW / NONCE_WINDOW_SECS + NONCE_PAST_WINDOWS + 1) * NONCE_WINDOW_SECS - 1;
    assert!(last - NOW <= IAT_SKEW_SECS);
    assert_eq!(at(&p, last), Err(DpopError::Replay));
    assert_eq!(at(&p, last + 1), Err(DpopError::UseNonce));
    // Four windows on, the jti is forgotten: a fresh proof may reuse it.
    let later = NOW + 4 * 60 + 1;
    let fresh = k.proof(&ProofClaims {
        iat: later,
        nonce: Some(v.nonces.current(later)),
        ..claims(&v, "j1")
    });
    assert_eq!(at(&fresh, later), Ok(()));
}

#[test]
fn htu_ignores_query() {
    let v = verifier();
    let k = DpopKey::generate();
    let mut c = claims(&v, "j1");
    c.htu = "HTTPS://PDS.test:443/oauth/token?x=1#frag".into();
    let request = url("https://pds.test/oauth/token?code=abc");
    assert!(v
        .verify(&k.proof(&c), &Method::POST, &request, None, NOW)
        .is_ok());
    for (i, bad) in [
        "https://pds.test/oauth/token/",
        "http://pds.test/oauth/token",
        "https://other.test/oauth/token",
        "https://pds.test:8443/oauth/token",
        "https://user@pds.test/oauth/token",
        "not a url",
    ]
    .into_iter()
    .enumerate()
    {
        let mut c = claims(&v, &format!("b{i}"));
        c.htu = bad.into();
        assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::Htu), "{bad}");
    }
}

#[test]
fn htm_mismatch_rejected() {
    let v = verifier();
    let k = DpopKey::generate();
    let mut c = claims(&v, "j1");
    c.htm = "GET".into();
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::Htm));
    c.htm = "post".into();
    assert_eq!(check(&v, &k.proof(&c)), Err(DpopError::Htm));
}

#[test]
fn iat_within_skew() {
    let v = verifier();
    let k = DpopKey::generate();
    for (i, (iat, ok)) in [
        (NOW - IAT_SKEW_SECS, true),
        (NOW + IAT_SKEW_SECS, true),
        (NOW - IAT_SKEW_SECS - 1, false),
        (NOW + IAT_SKEW_SECS + 1, false),
    ]
    .into_iter()
    .enumerate()
    {
        let mut c = claims(&v, &format!("j{i}"));
        c.iat = iat;
        let r = check(&v, &k.proof(&c));
        assert_eq!(r.is_ok(), ok, "{iat}: {r:?}");
        if !ok {
            assert_eq!(r, Err(DpopError::Iat));
        }
    }
}

#[test]
fn ath_required_with_token() {
    let v = verifier();
    let k = DpopKey::generate();
    let token = "access-token-value";
    let verify =
        |c: &ProofClaims, t: Option<&str>| v.verify(&k.proof(c), &Method::POST, &url(HTU), t, NOW);
    let mut c = claims(&v, "j1");
    assert_eq!(verify(&c, Some(token)), Err(DpopError::Ath));
    c.ath = Some(ath("another-token"));
    assert_eq!(verify(&c, Some(token)), Err(DpopError::Ath));
    c.ath = Some(ath(token));
    assert!(verify(&c, Some(token)).is_ok());
    // An `ath` without a token is refused too (reference behaviour).
    let mut c = claims(&v, "j2");
    c.ath = Some(ath(token));
    assert_eq!(verify(&c, None), Err(DpopError::Ath));
}

#[test]
fn hs256_and_private_jwk_rejected() {
    let v = verifier();
    let k = DpopKey::generate();
    let c = claims(&v, "j1");
    let body = json!({"htm": c.htm, "htu": c.htu, "iat": c.iat, "jti": c.jti, "nonce": c.nonce});
    let mut private = k.jwk();
    private["d"] = json!("AAAA");
    for header in [
        json!({"typ": "dpop+jwt", "alg": "HS256", "jwk": k.jwk()}),
        json!({"typ": "dpop+jwt", "alg": "none", "jwk": k.jwk()}),
        json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": private}),
        json!({"typ": "JWT", "alg": "ES256", "jwk": k.jwk()}),
        json!({"typ": "dpop+jwt", "alg": "ES256"}),
        json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": {"kty": "EC", "crv": "P-384",
            "x": k.jwk()["x"], "y": k.jwk()["y"]}}),
    ] {
        assert_eq!(
            check(&v, &k.sign(&header, &body)),
            Err(DpopError::Malformed),
            "{header}"
        );
    }
    // Signed by a key other than the embedded one.
    let other = DpopKey::generate();
    let forged = other.sign(
        &json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": k.jwk()}),
        &body,
    );
    assert_eq!(check(&v, &forged), Err(DpopError::BadSignature));
    assert_eq!(check(&v, "a.b"), Err(DpopError::Malformed));
    assert_eq!(check(&v, "a.b.c.d"), Err(DpopError::Malformed));
}

#[test]
fn jti_must_be_1_to_256_bytes() {
    let v = verifier();
    let k = DpopKey::generate();
    assert_eq!(
        check(&v, &k.proof(&claims(&v, ""))),
        Err(DpopError::Malformed)
    );
    let long = "j".repeat(257);
    assert_eq!(
        check(&v, &k.proof(&claims(&v, &long))),
        Err(DpopError::Malformed)
    );
    assert!(check(&v, &k.proof(&claims(&v, &"j".repeat(256)))).is_ok());
}

#[test]
fn jti_cache_is_capped_and_never_accepts_unrecorded() {
    use pdsswarm_runtime::auth::{JtiCache, JtiInsert, JTI_CACHE_MAX};
    let c = JtiCache::default();
    for i in 0..JTI_CACHE_MAX {
        assert_eq!(c.record(&i.to_string(), NOW + 10, NOW), JtiInsert::Fresh);
    }
    assert_eq!(c.record("over", NOW + 10, NOW), JtiInsert::Full);
    assert_eq!(c.record("0", NOW + 10, NOW), JtiInsert::Replayed);
    // Once the entries expire, the next second's sweep makes room.
    assert_eq!(c.record("over", NOW + 20, NOW + 11), JtiInsert::Fresh);
    assert_eq!(c.record("0", NOW + 20, NOW + 11), JtiInsert::Fresh);
}
