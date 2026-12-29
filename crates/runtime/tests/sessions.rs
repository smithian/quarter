mod support;

use std::sync::Arc;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::*;

const PW: &str = "correct horse battery staple";
const REFRESH: &str = "/xrpc/com.atproto.server.refreshSession";
const GET: &str = "/xrpc/com.atproto.server.getSession";
const DELETE: &str = "/xrpc/com.atproto.server.deleteSession";

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    bucket: Bucket,
    rt: TestRuntime,
}

async fn world() -> World {
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let bucket = Bucket::memory();
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    rt.set_password(&device, PW).await;
    World {
        clock,
        device,
        bucket,
        rt,
    }
}

fn tok<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}

#[tokio::test]
async fn create_session_with_handle_and_did() {
    let w = world().await;
    for id in ["alice.test", "ALICE.test", DID] {
        let (s, v) = w.rt.login(id, PW).await;
        assert_eq!(s, StatusCode::OK, "{id}: {v}");
        assert_eq!(v["did"], DID);
        assert_eq!(v["handle"], "alice.test");
        assert_eq!(v["active"], true);
        let (s, g) = w.rt.get(GET, Some(tok(&v, "accessJwt"))).await;
        assert_eq!(s, StatusCode::OK, "{g}");
        assert_eq!(
            (g["did"].as_str(), g["handle"].as_str()),
            (Some(DID), Some("alice.test"))
        );
    }
    let (s, v) = w.rt.login("bob.test", PW).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{v}");
}

#[tokio::test]
async fn wrong_password_401() {
    let w = world().await;
    let (s, v) = w.rt.login("alice.test", "nope").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["error"], "AuthenticationRequired");
    // No password set at all: nobody can sign in.
    let clock = Arc::new(FakeClock::new(T));
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    let (s, _) = rt.login("alice.test", "").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn refresh_rotates_and_old_refresh_fails() {
    let w = world().await;
    let (_, v) = w.rt.login("alice.test", PW).await;
    let old = tok(&v, "refreshJwt").to_string();
    let (s, r) = w.rt.post(REFRESH, &json!({}), Some(&old)).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["did"], DID);
    assert_ne!(tok(&r, "refreshJwt"), old);
    let (s, e) = w.rt.post(REFRESH, &json!({}), Some(&old)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{e}");
    assert_eq!(e["error"], "ExpiredToken");
    let (s, _) = w.rt.get(GET, Some(tok(&r, "accessJwt"))).await;
    assert_eq!(s, StatusCode::OK);
    // The revocation is in the bucket: another process rejects the old token too.
    let rt2 = spawn_runtime(w.bucket.clone(), w.clock.clone(), resolver_for(&w.device)).await;
    let (s, _) = rt2.post(REFRESH, &json!({}), Some(&old)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = rt2
        .post(REFRESH, &json!({}), Some(tok(&r, "refreshJwt")))
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn access_token_not_accepted_as_refresh() {
    let w = world().await;
    let (_, v) = w.rt.login("alice.test", PW).await;
    let (s, _) =
        w.rt.post(REFRESH, &json!({}), Some(tok(&v, "accessJwt")))
            .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = w.rt.get(GET, Some(tok(&v, "refreshJwt"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, e) = w.rt.get(GET, None).await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("AuthRequired"))
    );
    // A device token is not a session.
    let dt = w.device.device_token(&format!("GET {GET}"));
    let (s, _) = w.rt.get(GET, Some(&dt)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn access_token_expires_after_two_hours() {
    let w = world().await;
    let (_, v) = w.rt.login("alice.test", PW).await;
    w.clock.advance(2 * 3600 * SEC - SEC);
    assert_eq!(
        w.rt.get(GET, Some(tok(&v, "accessJwt"))).await.0,
        StatusCode::OK
    );
    w.clock.advance(SEC);
    let (s, e) = w.rt.get(GET, Some(tok(&v, "accessJwt"))).await;
    assert_eq!(
        (s, e["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("ExpiredToken"))
    );
    // The refresh token lives 90 days.
    let (s, _) =
        w.rt.post(REFRESH, &json!({}), Some(tok(&v, "refreshJwt")))
            .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn delete_session_revokes_refresh() {
    let w = world().await;
    let (_, v) = w.rt.login("alice.test", PW).await;
    let refresh = tok(&v, "refreshJwt");
    let (s, e) = w.rt.post(DELETE, &json!({}), Some(refresh)).await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let (s, _) = w.rt.post(REFRESH, &json!({}), Some(refresh)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn describe_server_shape() {
    let w = world().await;
    let (s, v) =
        w.rt.get("/xrpc/com.atproto.server.describeServer", None)
            .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["did"], format!("did:web:{HOST}"));
    assert_eq!(v["availableUserDomains"], json!([]));
    assert_eq!(v["inviteCodeRequired"], true);
}

#[tokio::test]
async fn account_state_roundtrip_via_control() {
    let w = world().await;
    let path = "/control/v1/account-state";
    let (s, _) = w.rt.get(path, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let prefs = json!([{"$type": "app.bsky.actor.defs#adultContentPref", "enabled": false}]);
    let body = json!({"preferences": prefs, "settings": {"theme": "dark"}});
    let (s, v) =
        w.rt.post(
            path,
            &body,
            Some(&w.device.device_token(&format!("POST {path}"))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) =
        w.rt.get(path, Some(&w.device.device_token(&format!("GET {path}"))))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["preferences"], prefs);
    assert_eq!(v["settings"], json!({"theme": "dark"}));
    assert!(v["password_hash"]
        .as_str()
        .unwrap()
        .starts_with("$argon2id$"));
    // A partial update keeps the rest; the password still works.
    let (s, _) =
        w.rt.post(
            path,
            &json!({"settings": {}}),
            Some(&w.device.device_token(&format!("POST {path}"))),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, v) =
        w.rt.get(path, Some(&w.device.device_token(&format!("GET {path}"))))
            .await;
    assert_eq!(
        (v["preferences"].clone(), v["settings"].clone()),
        (prefs, json!({}))
    );
    assert_eq!(w.rt.login("alice.test", PW).await.0, StatusCode::OK);
    // A password hash that is not a PHC string is refused.
    let (s, _) =
        w.rt.post(
            path,
            &json!({"password_hash": "hunter2"}),
            Some(&w.device.device_token(&format!("POST {path}"))),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

/// F6 (final review): failed logins are limited per client address; once over the
/// limit even the right password gets 429 until the window passes.
#[tokio::test]
async fn create_session_failures_are_rate_limited_per_address() {
    use pdsswarm_runtime::xrpc::server::{LOGIN_FAILURES_PER_IP, LOGIN_WINDOW};
    let w = world().await;
    for _ in 0..LOGIN_FAILURES_PER_IP {
        let (s, _) = w.rt.login(DID, "wrong").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, v) = w.rt.login(DID, PW).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "{v}");
    assert_eq!(v["error"], "RateLimitExceeded");
    // Unknown identifiers count as failures too, and are refused alike.
    let (s, _) = w.rt.login("bob.test", PW).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    w.clock.advance(LOGIN_WINDOW);
    let (s, v) = w.rt.login(DID, PW).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// F6: the global failure limit spans addresses; a success does not count.
#[test]
fn failure_limiter_counts_per_address_and_globally() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::IpAddr;
    let a: IpAddr = "192.0.2.1".parse().unwrap();
    let b: IpAddr = "192.0.2.2".parse().unwrap();
    let c: IpAddr = "192.0.2.3".parse().unwrap();
    let l = FailureLimiter::new(2, 3, 100);
    assert!(l.allowed(a, 0));
    l.record_failure(a, 0);
    assert!(l.allowed(a, 0));
    l.record_failure(a, 0);
    assert!(!l.allowed(a, 0), "per-address limit");
    assert!(l.allowed(b, 0));
    l.record_failure(b, 0);
    assert!(!l.allowed(c, 0), "global limit");
    assert!(!l.allowed(a, 99));
    assert!(l.allowed(a, 100), "the window passed");
    assert!(l.allowed(c, 100));
}

/// MED-5: under an IP flood within one window, tracked keys stay capped at `max_keys`
/// with oldest live entry evicted in O(1), while the newest `max_keys` keep per-key limits.
#[test]
fn failure_limiter_caps_tracked_keys_under_ip_flood() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::{IpAddr, Ipv4Addr};
    let l = FailureLimiter::with_max_keys(2, usize::MAX, 100, 4);
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
    for i in 1..=100u8 {
        l.record_failure(ip(i), 10);
        l.record_failure(ip(i), 10);
        assert!(l.tracked_keys() <= 4, "i={i}: {}", l.tracked_keys());
        assert!(l.queue_len() <= 8, "i={i}: {}", l.queue_len());
    }
    assert_eq!(l.tracked_keys(), 4);
    // The 4 most recent IPs still enforce their per-key limit.
    for i in 97..=100u8 {
        assert!(!l.allowed(ip(i), 10), "ip {i} should still be blocked");
    }
    // Older evicted IPs are allowed again.
    assert!(l.allowed(ip(1), 10));
}

/// MED-5: expired entries are evicted from the front without full scans, and repeated
/// refreshes do not grow the internal order queue past 2 * max_keys.
#[test]
fn failure_limiter_evicts_expired_keys_and_bounds_order_queue() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::{IpAddr, Ipv4Addr};
    let l = FailureLimiter::with_max_keys(2, usize::MAX, 100, 4);
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
    for i in 1..=4u8 {
        l.record_failure(ip(i), 0);
    }
    assert_eq!(l.tracked_keys(), 4);
    assert_eq!(l.queue_len(), 4);
    // Advance past window: a single new failure sweeps all 4 expired entries from the front.
    l.record_failure(ip(5), 100);
    assert_eq!(l.tracked_keys(), 1);
    assert_eq!(l.queue_len(), 1);
}

/// Kills server.rs:153:42 (`live(*entry, now, window) > 0` -> `>= 0`): when an expired
/// key sits behind a live future-stamped entry at the front of `order`, its next failure
/// must reset its window start to `now` instead of incrementing the expired counter.
#[test]
fn failure_limiter_resets_expired_key_behind_future_front() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::{IpAddr, Ipv4Addr};
    let l = FailureLimiter::with_max_keys(2, usize::MAX, 100, 4);
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
    l.record_failure(ip(1), 10_000);
    l.record_failure(ip(2), 0);
    l.record_failure(ip(2), 100);
    assert!(l.allowed(ip(2), 100));
    l.record_failure(ip(2), 100);
    assert!(
        !l.allowed(ip(2), 100),
        "expired window must reset to now so 2 failures block"
    );
}

/// G5-2: after a clock step forward then back, repeated refreshes of a second key
/// trip the queue compaction valve so `order` never exceeds `2 * max_keys`.
#[test]
fn failure_limiter_valve_bounds_queue_after_clock_step_back() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::{IpAddr, Ipv4Addr};
    let l = FailureLimiter::with_max_keys(1, usize::MAX, 100, 2);
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
    // A pins the front of the queue as live (clock stepped forward to 10_000).
    l.record_failure(ip(1), 10_000);
    assert_eq!(l.queue_len(), 1);
    // The clock steps back; B is refreshed once per window while A stays live.
    l.record_failure(ip(2), 0);
    assert_eq!(l.queue_len(), 2);
    l.record_failure(ip(2), 100);
    assert_eq!(l.queue_len(), 3);
    l.record_failure(ip(2), 200);
    assert_eq!(l.queue_len(), 4);
    // Length reaches 5 > 2 * max_keys (4): valve compacts to [(ip1, 10000), (ip2, 300)].
    l.record_failure(ip(2), 300);
    assert_eq!(l.queue_len(), 2);
    assert_eq!(l.tracked_keys(), 2);
    // Verify stale entries are gone and ip(1) remains at the front for eviction.
    l.record_failure(ip(3), 300);
    assert_eq!(l.tracked_keys(), 2);
    assert_eq!(l.queue_len(), 2);
    assert!(l.allowed(ip(1), 300));
    assert!(!l.allowed(ip(2), 300));
    for k in 4..24u64 {
        l.record_failure(ip(2), k * 100);
        assert!(l.queue_len() <= 4, "k={k}: queue {}", l.queue_len());
    }
}

/// MED-5: the global cap continues to enforce even when per-key eviction drops older IPs.
#[test]
fn failure_limiter_global_cap_still_enforced_with_small_key_cap() {
    use pdsswarm_runtime::xrpc::server::FailureLimiter;
    use std::net::{IpAddr, Ipv4Addr};
    let l = FailureLimiter::with_max_keys(10, 5, 100, 2);
    let ip = |i: u8| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i));
    for i in 1..=5u8 {
        assert!(l.allowed(ip(i), 0));
        l.record_failure(ip(i), 0);
    }
    assert!(l.tracked_keys() <= 2);
    assert!(!l.allowed(ip(99), 50), "global cap must still block");
    assert!(l.allowed(ip(99), 100), "window expired");
}

/// F6: at most `LOGIN_VERIFIES` password hashes are checked at once; the rest wait.
#[tokio::test]
async fn create_session_verifies_are_bounded() {
    use pdsswarm_runtime::xrpc::server::LOGIN_VERIFIES;
    let w = world().await;
    let all =
        w.rt.state
            .login_verifies
            .acquire_many(LOGIN_VERIFIES as u32)
            .await
            .unwrap();
    let pending = tokio::time::timeout(std::time::Duration::from_millis(300), w.rt.login(DID, PW));
    assert!(pending.await.is_err(), "waits for a permit");
    drop(all);
    let (s, v) = w.rt.login(DID, PW).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}
