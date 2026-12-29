//! The grant store's races, settled by create-only markers (B1).

use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::oauth::scopes::ScopeSet;
use pdsswarm_runtime::oauth::store::{
    CodeError, GrantStore, OAuthSession, PendingRequest, RefreshError, ResponseMode,
};
use pdsswarm_runtime::oauth::tokens;

const NOW: u64 = 1_700_000_000;

fn session(sid: &str) -> (OAuthSession, String) {
    let (token, hash) = tokens::refresh_token(sid);
    let s = OAuthSession {
        sid: sid.into(),
        client_id: "https://app.example.com/md.json".into(),
        jkt: "jkt".into(),
        granted_scope: "atproto".into(),
        expanded_scope: "atproto".into(),
        client_auth: None,
        refresh_hash: Some(hash),
        authorized_by: "cred".into(),
        created_at: NOW,
        refreshed_at: None,
        refresh_expires_at: NOW + 1000,
        session_expires_at: NOW + 1000,
    };
    (s, token)
}

fn request(rid: &str) -> PendingRequest {
    PendingRequest {
        rid: rid.into(),
        client_id: "https://app.example.com/md.json".into(),
        client_auth: None,
        jkt: "jkt".into(),
        redirect_uri: "https://app.example.com/cb".into(),
        response_mode: ResponseMode::Query,
        state: "s".into(),
        scope: ScopeSet::parse("atproto").unwrap(),
        code_challenge: "c".repeat(43),
        login_hint: None,
        prompt: None,
        created_at: NOW,
        expires_at: NOW + 300,
    }
}

#[tokio::test]
async fn concurrent_rotations_exactly_one_wins() {
    let bucket = Bucket::memory();
    let (a, b) = (
        GrantStore::new(bucket.clone()),
        GrantStore::new(bucket.clone()),
    );
    let (s, token) = session("sid1");
    a.create_session(&s).await.unwrap();
    let sa = a.load_for_refresh(&token).await.unwrap();
    let sb = b.load_for_refresh(&token).await.unwrap();
    let (ra, rb) = tokio::join!(
        a.rotate(sa, &token, NOW + 2000, NOW),
        b.rotate(sb, &token, NOW + 2000, NOW)
    );
    assert_eq!(
        [ra.is_ok(), rb.is_ok()].iter().filter(|x| **x).count(),
        1,
        "{ra:?} {rb:?}"
    );
    let loser = if ra.is_ok() { rb } else { ra };
    assert!(matches!(loser, Err(RefreshError::Replayed)));
    // The loser treated it as a replay: the session is gone for both.
    assert!(a.get_session("sid1").await.unwrap().is_none());
}

#[tokio::test]
async fn rotation_issues_a_new_current_token() {
    let store = GrantStore::new(Bucket::memory());
    let (s, token) = session("sid2");
    store.create_session(&s).await.unwrap();
    let loaded = store.load_for_refresh(&token).await.unwrap();
    let (s2, next) = store.rotate(loaded, &token, NOW + 5, NOW).await.unwrap();
    assert_eq!(s2.refresh_expires_at, NOW + 5);
    assert_eq!(
        tokens::token_id(tokens::REFRESH_PREFIX, &next),
        Some("sid2")
    );
    assert_eq!(store.load_for_refresh(&next).await.unwrap(), s2);
}

#[tokio::test]
async fn replayed_refresh_revokes_session() {
    let store = GrantStore::new(Bucket::memory());
    let (s, token) = session("sid3");
    store.create_session(&s).await.unwrap();
    let loaded = store.load_for_refresh(&token).await.unwrap();
    let (_, next) = store.rotate(loaded, &token, NOW + 5, NOW).await.unwrap();
    assert!(matches!(
        store.load_for_refresh(&token).await,
        Err(RefreshError::Replayed)
    ));
    assert!(store.get_session("sid3").await.unwrap().is_none());
    assert!(matches!(
        store.load_for_refresh(&next).await,
        Err(RefreshError::Invalid)
    ));
    // A revoked session cannot be brought back by a late write.
    let (s, _) = session("sid3");
    assert!(!store.create_session(&s).await.unwrap());
    assert!(store.get_session("sid3").await.unwrap().is_none());
}

#[tokio::test]
async fn a_never_issued_refresh_token_is_invalid_and_revokes_nothing() {
    // HIGH-3: only a token this session already rotated past is a replay.
    let store = GrantStore::new(Bucket::memory());
    let (s, token) = session("sid5");
    store.create_session(&s).await.unwrap();
    let forged = format!("ref-sid5.{}", "0".repeat(64));
    assert!(matches!(
        store.load_for_refresh(&forged).await,
        Err(RefreshError::Invalid)
    ));
    assert_eq!(store.load_for_refresh(&token).await.unwrap(), s);
}

#[tokio::test]
async fn malformed_refresh_tokens_are_invalid() {
    let store = GrantStore::new(Bucket::memory());
    let (s, token) = session("sid4");
    store.create_session(&s).await.unwrap();
    for t in [
        "",
        "ref-sid4",
        "ref-sid4.abc",
        &token.replace("ref-", "cod-"),
        &format!("ref-sid5.{}", "a".repeat(64)),
        &format!("ref-../sid4.{}", "a".repeat(64)),
    ] {
        assert!(
            matches!(store.load_for_refresh(t).await, Err(RefreshError::Invalid)),
            "{t}"
        );
    }
    // None of them revoked anything.
    assert!(store.get_session("sid4").await.unwrap().is_some());
}

#[tokio::test]
async fn reused_code_revokes_session() {
    let store = GrantStore::new(Bucket::memory());
    store.put_request(request("rid1"), NOW).unwrap();
    let granted = ScopeSet::parse("atproto").unwrap();
    let (_, code) = store
        .decide("rid1", Some((granted, "cred".into())), NOW)
        .unwrap();
    let code = code.unwrap();
    let grant = store.take_code(&code, NOW, "sidA").unwrap();
    assert_eq!(grant.authorized_by, "cred");
    let (s, _) = session("sidA");
    assert!(store.create_session(&s).await.unwrap());
    assert_eq!(
        store.take_code(&code, NOW, "sidB"),
        Err(CodeError::Reused("sidA".into()))
    );
    // A code with a wrong secret for the same request is just invalid.
    let forged = format!("cod-rid1.{}", "0".repeat(64));
    assert_eq!(
        store.take_code(&forged, NOW, "sidC"),
        Err(CodeError::Invalid)
    );
}

#[tokio::test]
async fn decided_requests_are_gone() {
    let store = GrantStore::new(Bucket::memory());
    store.put_request(request("rid2"), NOW).unwrap();
    assert!(store.get_request("rid2", NOW).is_some());
    assert!(store.get_request("rid2", NOW + 300).is_none());
    assert!(store.decide("rid2", None, NOW).is_some());
    assert!(store.get_request("rid2", NOW).is_none());
    assert!(store.decide("rid2", None, NOW).is_none());
}

#[tokio::test]
async fn request_map_is_capped() {
    let store = GrantStore::new(Bucket::memory());
    for i in 0..1000 {
        store.put_request(request(&format!("r{i}")), NOW).unwrap();
    }
    assert!(store.put_request(request("over"), NOW).is_err());
    // Expired entries make room.
    assert!(store.put_request(request("later"), NOW + 300).is_ok());
}

fn wall_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn challenges_are_swept_after_24h() {
    // S1: staleness comes from the LIST's last_modified (the bucket's clock), and
    // the sweep reads no marker: each GET here costs 200 ms.
    use object_store::throttle::{ThrottleConfig, ThrottledStore};
    let throttled = std::sync::Arc::new(ThrottledStore::new(
        object_store::memory::InMemory::new(),
        ThrottleConfig::default(),
    ));
    let bucket = Bucket::new(throttled.clone());
    let store = GrantStore::new(bucket.clone());
    for i in 0..20 {
        assert!(store.record_challenge(&format!("c{i}"), NOW).await.unwrap());
    }
    assert!(!store.record_challenge("c1", NOW + 1).await.unwrap());
    throttled.config_mut(|c| c.wait_get_per_call = std::time::Duration::from_millis(200));
    let started = std::time::Instant::now();
    // Written just now by the bucket's clock: not stale yet.
    store
        .sweep_challenges(wall_secs() + 86_400 - 120)
        .await
        .unwrap();
    assert_eq!(
        bucket.list_keys("oauth/challenges").await.unwrap().len(),
        20
    );
    store
        .sweep_challenges(wall_secs() + 86_400 + 120)
        .await
        .unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    assert!(bucket
        .list_keys("oauth/challenges")
        .await
        .unwrap()
        .is_empty());
}

/// An access token MAC'd with the right key but carrying `header`.
fn token_with_header(
    secret: &[u8; 32],
    header: serde_json::Value,
    claims: &tokens::AccessClaims,
) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let h = URL_SAFE_NO_PAD.encode(header.to_string());
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let key = pdsswarm_runtime::oauth::subkey(secret, "access-token");
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&key[..]).unwrap();
    mac.update(format!("{h}.{p}").as_bytes());
    let sig = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{h}.{p}.{sig}")
}

#[test]
fn access_token_needs_hs256_and_at_jwt() {
    let secret = [7u8; 32];
    let key = tokens::AccessKey::new(&secret);
    let claims = tokens::AccessClaims {
        iss: "https://pds.test".into(),
        sub: "did:plc:abcdefghijklmnopqrstuvwx".into(),
        aud: "did:web:pds.test".into(),
        client_id: "https://app.example.com/md.json".into(),
        cnf: tokens::Cnf { jkt: "j".into() },
        jti: "t".into(),
        sid: "s".into(),
        iat: NOW,
        exp: NOW + 900,
    };
    assert!(key.verify(&key.issue(&claims), NOW).is_ok());
    let good = token_with_header(
        &secret,
        serde_json::json!({"alg": "HS256", "typ": "at+jwt"}),
        &claims,
    );
    assert!(key.verify(&good, NOW).is_ok());
    for h in [
        serde_json::json!({"alg": "HS256", "typ": "JWT"}),
        serde_json::json!({"alg": "HS384", "typ": "at+jwt"}),
    ] {
        let t = token_with_header(&secret, h.clone(), &claims);
        assert_eq!(key.verify(&t, NOW), Err(tokens::TokenError::Invalid), "{h}");
    }
    // The key never prints.
    assert_eq!(format!("{key:?}"), "AccessKey(<redacted>)");
}

#[test]
fn ct_eq_compares_every_byte() {
    assert!(tokens::ct_eq(b"abc", b"abc"));
    assert!(!tokens::ct_eq(b"abc", b"abd"));
    assert!(!tokens::ct_eq(b"abc", b"ab"));
    // Two differences that would cancel under xor-accumulation.
    assert!(!tokens::ct_eq(&[1, 1], &[0, 0]));
}

#[tokio::test]
async fn session_ids_cannot_address_other_keys() {
    let bucket = Bucket::memory();
    let store = GrantStore::new(bucket.clone());
    let (s, _) = session("sid7");
    // A session object one level down, reachable only by a sid with a slash.
    bucket
        .put_json("oauth/sessions/x/y.json", &s)
        .await
        .unwrap();
    for sid in ["x/y", "", &"a".repeat(65), "a.b"] {
        assert!(store.get_session(sid).await.unwrap().is_none(), "{sid}");
        store.revoke_session(sid).await.unwrap();
    }
    assert!(store.get_session(&"a".repeat(64)).await.unwrap().is_none());
    assert!(bucket.list_keys("oauth/revoked").await.unwrap().is_empty());
    assert!(bucket
        .get_bytes("oauth/sessions/x/y.json")
        .await
        .unwrap()
        .is_some());
}

#[tokio::test]
async fn a_cached_session_is_trusted_for_15_minutes() {
    // S9: another process's revoke reaches this one within LIVE_SECS, not before.
    let bucket = Bucket::memory();
    let here = GrantStore::new(bucket.clone());
    let there = GrantStore::new(bucket);
    let (mut s, _) = session("sid8");
    s.session_expires_at = NOW + 3600;
    here.create_session(&s).await.unwrap();
    assert!(here.live_session("sid8", NOW).await.unwrap().is_some());
    there.revoke_session("sid8").await.unwrap();
    assert!(here
        .live_session("sid8", NOW + 15 * 60 - 1)
        .await
        .unwrap()
        .is_some());
    assert!(here
        .live_session("sid8", NOW + 15 * 60)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn an_expired_request_cannot_be_decided() {
    let store = GrantStore::new(Bucket::memory());
    store.put_request(request("rid9"), NOW).unwrap();
    let approval = Some((ScopeSet::parse("atproto").unwrap(), "cred".to_string()));
    assert!(store.decide("rid9", approval.clone(), NOW + 300).is_none());
    assert!(store.decide("rid9", None, NOW + 300).is_none());
}

#[tokio::test]
async fn a_session_ends_at_its_expiry() {
    let store = GrantStore::new(Bucket::memory());
    let (s, _) = session("sid9");
    store.create_session(&s).await.unwrap();
    assert!(store
        .live_session("sid9", NOW + 999)
        .await
        .unwrap()
        .is_some());
    assert!(store
        .live_session("sid9", NOW + 1000)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn boot_fills_the_live_cache() {
    let bucket = Bucket::memory();
    let here = GrantStore::new(bucket.clone());
    let there = GrantStore::new(bucket);
    let (s, _) = session("sid10");
    there.create_session(&s).await.unwrap();
    here.load_live(NOW).await.unwrap();
    there.revoke_session("sid10").await.unwrap();
    // Served from what boot loaded, without a read.
    assert!(here.live_session("sid10", NOW + 1).await.unwrap().is_some());
}

#[tokio::test]
async fn forgetting_in_memory_drops_requests_codes_and_the_live_cache() {
    // S4: another process reset the secrets.
    let bucket = Bucket::memory();
    let here = GrantStore::new(bucket.clone());
    let there = GrantStore::new(bucket);
    here.put_request(request("rid10"), NOW).unwrap();
    here.put_request(request("rid11"), NOW).unwrap();
    let approval = Some((ScopeSet::parse("atproto").unwrap(), "cred".to_string()));
    let (_, code) = here.decide("rid11", approval, NOW).unwrap();
    let (s, _) = session("sid11");
    here.create_session(&s).await.unwrap();
    assert!(here.live_session("sid11", NOW).await.unwrap().is_some());
    there.revoke_session("sid11").await.unwrap();
    here.forget_in_memory();
    assert!(here.get_request("rid10", NOW).is_none());
    assert!(matches!(
        here.take_code(&code.unwrap(), NOW, "sid12"),
        Err(CodeError::Invalid)
    ));
    assert!(here.live_session("sid11", NOW + 1).await.unwrap().is_none());
}
