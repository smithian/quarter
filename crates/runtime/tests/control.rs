mod support;

use std::sync::Arc;
use std::time::Duration;

use pdsswarm_core::clock::{Clock, FakeClock};
use pdsswarm_core::crypto::{KeyAlg, SigningKey};
use pdsswarm_core::dagcbor::atjson_to_ipld;
use pdsswarm_core::lease::Release;
use pdsswarm_core::repo::WriteOp;
use pdsswarm_runtime::bucket::Bucket;
use pdsswarm_runtime::identity::MemoryResolver;
use pdsswarm_runtime::wire;
use pdsswarm_runtime::writer::{Write, WriteError};
use reqwest::StatusCode;
use serde_json::json;
use support::*;

fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock::new(T))
}

fn post_write(rkey: &str) -> Write {
    Write::new(WriteOp::Create {
        collection: "app.bsky.feed.post".into(),
        rkey: rkey.into(),
        record: atjson_to_ipld(&json!({"$type": "app.bsky.feed.post", "text": "x"})).unwrap(),
    })
}

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    resolver: Arc<MemoryResolver>,
    bucket: Bucket,
    rt: TestRuntime,
}

async fn world() -> World {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let bucket = Bucket::memory();
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver.clone()).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    World {
        clock,
        device,
        resolver,
        bucket,
        rt,
    }
}

fn can_sign(w: &World) -> bool {
    let id = w.rt.state.holder_id.clone();
    w.rt.state.keyslot.signer().is_some()
        && w.rt
            .state
            .lease
            .lock()
            .unwrap()
            .may_sign(&id, &*w.clock, None)
}

#[tokio::test]
async fn identity_reports_instance_and_need_for_a_lease() {
    let w = world().await;
    let id = w.rt.identity().await;
    let instance = id["instance_id"].as_str().unwrap();
    assert_eq!(instance.len(), 26, "16 bytes in base32");
    assert!(instance
        .bytes()
        .all(|b| b"abcdefghijklmnopqrstuvwxyz234567".contains(&b)));
    assert_eq!(id["did"], DID);
    assert_eq!(id["needs_lease"], true);
    assert_eq!(id["holder_epoch"], serde_json::Value::Null);
    // A second process has a different identity.
    let other = spawn_runtime(w.bucket.clone(), w.clock.clone(), w.resolver.clone()).await;
    let id2 = other.identity().await;
    assert_ne!(id2["instance_id"], id["instance_id"]);
    assert_ne!(id2["hpke_pub"], id["hpke_pub"]);
}

#[tokio::test]
async fn grant_with_sealed_key_enables_signing() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let grant = w.device.grant(&id);
    let (s, v) = w.rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(can_sign(&w));
    let id = w.rt.identity().await;
    assert_eq!(id["needs_lease"], false);
    assert_eq!(id["holder_epoch"], T);
    w.rt.state
        .writer
        .apply(vec![post_write("a")], None)
        .await
        .unwrap();
}

#[tokio::test]
async fn grant_for_other_holder_rejected() {
    let mut w = world().await;
    let mut id = w.rt.identity().await;
    id["holder_id"] = json!("rt-someoneelse234567abcdefghi");
    let grant = w.device.grant(&id);
    let (s, v) = w.rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "WrongHolder");
    assert!(!can_sign(&w));
    assert!(w.rt.state.keyslot.signer().is_none());
    assert_eq!(w.rt.state.lease.lock().unwrap().highest_epoch(), 0);
}

#[tokio::test]
async fn sealed_key_for_other_instance_fails_to_open() {
    let mut w = world().await;
    let b = spawn_runtime(w.bucket.clone(), w.clock.clone(), w.resolver.clone()).await;
    let id_a = w.rt.identity().await;
    let id_b = b.identity().await;
    // Sealed to A, under a lease naming B.
    let lease = w.device.lease_for(&id_b);
    let sealed = w
        .device
        .seal(&id_a, lease.body.epoch, &w.device.keys.repo.to_bytes());
    let body = json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed});
    let (s, v) = b.post("/control/v1/grant", &body, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "BadSealedKey");
    assert!(b.state.keyslot.signer().is_none());
    // Sealed to B but for another epoch.
    let lease = w.device.lease_for(&id_b);
    let sealed = w
        .device
        .seal(&id_b, lease.body.epoch + 1, &w.device.keys.repo.to_bytes());
    let body = json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed});
    let (s, v) = b.post("/control/v1/grant", &body, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("BadSealedKey"))
    );
}

#[tokio::test]
async fn grant_with_wrong_repo_key_rejected() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let lease = w.device.lease_for(&id);
    let wrong = SigningKey::from_bytes(KeyAlg::K256, &[9u8; 32]).unwrap();
    let sealed = w.device.seal(&id, lease.body.epoch, &wrong.to_bytes());
    let body = json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed.clone()});
    let (s, v) = w.rt.post("/control/v1/grant", &body, None).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["error"], "WrongRepoKey");
    assert!(w.rt.state.keyslot.signer().is_none());
    // N6: the failed check did not record the epoch, so the same lease with the right
    // key is still accepted.
    let sealed = w
        .device
        .seal(&id, lease.body.epoch, &w.device.keys.repo.to_bytes());
    let body = json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed});
    let (s, v) = w.rt.post("/control/v1/grant", &body, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(can_sign(&w));
}

#[tokio::test]
async fn renewal_without_key_keeps_key() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    // No key yet: a lease alone is not enough, and it is not recorded.
    let renewal = w.device.renew(&id);
    let (s, v) = w.rt.post("/control/v1/grant", &renewal, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("KeyRequired"))
    );
    assert_eq!(w.rt.state.lease.lock().unwrap().highest_epoch(), 0);
    w.clock.advance(1);
    let grant = w.device.grant(&id);
    assert_eq!(
        w.rt.post("/control/v1/grant", &grant, None).await.0,
        StatusCode::OK
    );
    w.clock.advance(3600 * SEC);
    let renewal = w.device.renew(&id);
    let (s, v) = w.rt.post("/control/v1/grant", &renewal, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(can_sign(&w));
    assert_eq!(w.rt.identity().await["holder_epoch"], T + 1 + 3600 * SEC);
}

#[tokio::test]
async fn stale_lease_rejected() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let old = w.device.grant(&id);
    w.clock.advance(1);
    let new = w.device.grant(&id);
    assert_eq!(
        w.rt.post("/control/v1/grant", &new, None).await.0,
        StatusCode::OK
    );
    let (s, v) = w.rt.post("/control/v1/grant", &old, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("StaleLease"))
    );
    // A forged lease (wrong issuer) is refused outright.
    let mut forged = w.device.renew(&id);
    forged["lease"]["body"]["expires"] = json!(T + 999 * 3600 * SEC);
    let (s, v) = w.rt.post("/control/v1/grant", &forged, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("InvalidLease"))
    );
}

#[tokio::test]
async fn release_stops_signing() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let grant = w.device.grant(&id);
    w.rt.post("/control/v1/grant", &grant, None).await;
    let out =
        w.rt.state
            .writer
            .apply(vec![post_write("a")], None)
            .await
            .unwrap();
    // Without a device token: refused, and still signing.
    let (s, _) = w.rt.post("/control/v1/release", &json!({}), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(can_sign(&w));
    let tok = w.device.device_token("POST /control/v1/release");
    let (s, v) =
        w.rt.post("/control/v1/release", &json!({}), Some(&tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(!can_sign(&w));
    assert!(matches!(
        w.rt.state.writer.apply(vec![post_write("b")], None).await,
        Err(WriteError::ReadOnly)
    ));
    let rel: Release = wire::from_json(&v["release"]).unwrap();
    assert_eq!(rel.body.last_rev, Some(out.rev));
    assert_eq!(v["head"]["rev"], out.rev.to_string());
    assert_eq!(v["head"]["commit"], out.commit.to_string());
    assert_eq!(v["head"]["seq"], out.seq);
    // The primary accepts it and can hand over at once, at that head.
    w.device.issuer.record_release(&rel).unwrap();
    w.device
        .issuer
        .issue(
            "next",
            w.clock.now_micros(),
            Some(out.rev),
            &w.device.keys.lease,
        )
        .unwrap();
}

/// B2: a release waits for an apply blocked in the bucket, and reports its rev.
#[tokio::test]
async fn release_waits_for_inflight_apply_and_reports_its_rev() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let rt = spawn_runtime(bucket, clock.clone(), resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    let id = rt.identity().await;
    rt.post("/control/v1/grant", &device.grant(&id), None).await;
    let gate = store.gate_next_log_put();
    let writer = rt.state.writer.clone();
    let apply = tokio::spawn(async move { writer.apply(vec![post_write("a")], None).await });
    gate.entered.notified().await;
    let tok = device.device_token("POST /control/v1/release");
    let http = rt.http.clone();
    let url = format!("{}/control/v1/release", rt.url);
    let release = tokio::spawn(async move {
        let r = http
            .post(url)
            .bearer_auth(tok)
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<serde_json::Value>().await.unwrap())
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!release.is_finished());
    gate.release.notify_one();
    let out = apply.await.unwrap().unwrap();
    let (s, v) = release.await.unwrap();
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["rev"], out.rev.to_string());
    let rel: Release = wire::from_json(&v["release"]).unwrap();
    assert_eq!(rel.body.last_rev, Some(out.rev));
}

#[tokio::test]
async fn refresh_identity_key_rotation_clears_key() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    w.rt.post("/control/v1/grant", &w.device.grant(&id), None)
        .await;
    assert!(can_sign(&w));
    // Fast failover: the primary rotated the repo key through PLC.
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[8u8; 32]).unwrap();
    let mut d = w.device.did_data();
    d.atproto_key = new_repo.public().to_did_key();
    w.resolver.set(d);
    // Unauthenticated: it only re-reads PLC.
    let (s, v) =
        w.rt.post("/control/v1/refresh-identity", &json!({}), None)
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(w.rt.state.keyslot.signer().is_none());
    assert!(!can_sign(&w));
    assert_eq!(
        w.rt.state.did_data.read().unwrap().atproto_key,
        new_repo.public().to_did_key()
    );
}

/// LOW-6 (spec, "The control channel checks the device before it reads"): a
/// device-authenticated refresh is not subject to the shared unauthenticated limit.
/// A token that fails is an anonymous caller, and keeps the limit.
#[tokio::test]
async fn device_refresh_skips_the_shared_limit() {
    let w = world().await;
    let path = "/control/v1/refresh-identity";
    let (s, _) = w.rt.post(path, &json!({}), None).await;
    assert_eq!(s, StatusCode::OK);
    w.clock.advance(SEC);
    let tok = w.device.device_token(&format!("POST {path}"));
    let (s, v) = w.rt.post(path, &json!({}), Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let tok = w.device.device_token(&format!("POST {path}"));
    let (s, v) = w.rt.post(path, &json!({}), Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Still limited: no token, a replayed one, one for another route.
    let (s, _) = w.rt.post(path, &json!({}), None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let (s, _) = w.rt.post(path, &json!({}), Some(&tok)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    let other = w.device.device_token("POST /control/v1/activate");
    let (s, _) = w.rt.post(path, &json!({}), Some(&other)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn refresh_identity_is_rate_limited() {
    let w = world().await;
    let (s, _) =
        w.rt.post("/control/v1/refresh-identity", &json!({}), None)
            .await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) =
        w.rt.post("/control/v1/refresh-identity", &json!({}), None)
            .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("RateLimited"))
    );
    w.clock.advance(10 * SEC);
    let (s, _) =
        w.rt.post("/control/v1/refresh-identity", &json!({}), None)
            .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn refresh_identity_adopts_new_rotation_keys() {
    let w = world().await;
    let mut d = w.device.did_data();
    let other = SigningKey::from_bytes(KeyAlg::P256, &[6u8; 32]).unwrap();
    d.rotation_keys = vec![
        other.public().to_did_key(),
        w.device.keys.rotation()[0].clone(),
    ];
    w.resolver.set(d.clone());
    w.rt.post("/control/v1/refresh-identity", &json!({}), None)
        .await;
    assert_eq!(
        w.rt.state.did_data.read().unwrap().rotation_keys,
        d.rotation_keys
    );
    // The list signed by the old primary no longer verifies, so it is dropped.
    assert!(w.rt.state.devices.read().unwrap().is_none());
    let tok = w.device.device_token("POST /control/v1/release");
    let (s, _) =
        w.rt.post("/control/v1/release", &json!({}), Some(&tok))
            .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn device_token_rules() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    w.rt.post("/control/v1/grant", &w.device.grant(&id), None)
        .await;
    let path = "/control/v1/release";
    let lxm = "POST /control/v1/release";
    let d = &w.device;
    let reject = |claims: serde_json::Value, key: &SigningKey| d.token_with(key, claims);
    let cases = [
        ("wrong aud", {
            let mut c = d.claims(lxm);
            c["aud"] = json!("https://evil.test");
            reject(c, &d.control)
        }),
        (
            "wrong lxm",
            reject(d.claims("POST /control/v1/hydrate"), &d.control),
        ),
        ("expired", {
            let mut c = d.claims(lxm);
            c["exp"] = json!(T / SEC - 1);
            reject(c, &d.control)
        }),
        ("exp too far", {
            let mut c = d.claims(lxm);
            c["exp"] = json!(T / SEC + 61);
            reject(c, &d.control)
        }),
        ("no jti", {
            let mut c = d.claims(lxm);
            c.as_object_mut().unwrap().remove("jti");
            reject(c, &d.control)
        }),
        ("no iat", {
            let mut c = d.claims(lxm);
            c.as_object_mut().unwrap().remove("iat");
            reject(c, &d.control)
        }),
        ("unlisted device", {
            let mut c = d.claims(lxm);
            c["iss"] = json!("phone");
            reject(c, &d.control)
        }),
        ("repo key", reject(d.claims(lxm), &d.keys.repo)),
        ("primary key", reject(d.claims(lxm), &d.keys.primary)),
        ("garbage", "a.b.c".to_string()),
    ];
    for (name, tok) in cases {
        let (s, v) = w.rt.post(path, &json!({}), Some(&tok)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{name}: {v}");
    }
    assert!(can_sign(&w), "no rejected token released the lease");
    // A valid token works once; its jti cannot be replayed.
    let tok = d.device_token(lxm);
    assert_eq!(
        w.rt.post(path, &json!({}), Some(&tok)).await.0,
        StatusCode::OK
    );
    let (s, v) = w.rt.post(path, &json!({}), Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("TokenReplayed"))
    );
}

/// MED-4 (spec, "The control channel checks the device before it reads"): a device
/// token names the HTTP method and the full path.
#[tokio::test]
async fn device_token_names_the_method_and_path() {
    let w = world().await;
    let path = "/control/v1/account-state";
    let get = w.device.device_token(&format!("GET {path}"));
    let (s, v) = w.rt.post(path, &json!({"settings": {}}), Some(&get)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("InvalidToken")),
        "{v}"
    );
    // The path alone, without the method, is not enough.
    let bare = w.device.device_token(path);
    let (s, _) = w.rt.get(path, Some(&bare)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Neither is a path that only starts with the one named.
    let tok = w.device.device_token("POST /control/v1/blob");
    let (s, _) =
        w.rt.post("/control/v1/activate", &json!({}), Some(&tok))
            .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = w.rt.get(path, Some(&get)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Decision 7 (2026-12-28): the identity names the longest lease the runtime accepts,
/// its length plus skew.
#[tokio::test]
async fn identity_reports_the_maximum_lease() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let opts = Opts {
        vars: vec![
            ("PDSSWARM_LEASE_LENGTH_SECS", "900".into()),
            ("PDSSWARM_LEASE_SKEW_SECS", "30".into()),
        ],
        ..Opts::default()
    };
    let rt = spawn_runtime_with(Bucket::memory(), clock, resolver_for(&device), opts).await;
    assert_eq!(rt.identity().await["max_lease_micros"], 930_000_000u64);
}

fn with_min(v: u64) -> Opts {
    Opts {
        vars: vec![("PDSSWARM_MIN_DEVICE_LIST_VERSION", v.to_string())],
        ..Opts::default()
    }
}

/// Decision 5 (2026-12-28): a runtime deployed with a minimum device-list version
/// refuses a list older than it.
#[tokio::test]
async fn a_device_list_below_the_minimum_is_refused() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let rt = spawn_runtime_with(Bucket::memory(), clock.clone(), resolver, with_min(5)).await;
    let (s, v) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list_at(4)).unwrap(),
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("StaleDeviceList")),
        "{v}"
    );
    let (s, v) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list_at(5)).unwrap(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// Decision 5: the bucket's list, older than the minimum, is not loaded at boot.
#[tokio::test]
async fn boot_ignores_a_stored_list_below_the_minimum() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let bucket = Bucket::memory();
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver.clone()).await;
    let (s, v) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list_at(3)).unwrap(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let floored =
        spawn_runtime_with(bucket.clone(), clock.clone(), resolver.clone(), with_min(5)).await;
    assert!(floored.state.device_list().is_none());
    assert_eq!(floored.state.lease.lock().unwrap().list_version(), 4);
    let at = spawn_runtime_with(bucket, clock, resolver, with_min(3)).await;
    assert_eq!(at.state.device_list().map(|l| l.body.version), Some(3));
}

#[tokio::test]
async fn devices_endpoint_rules() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let bucket = Bucket::memory();
    let resolver = resolver_for(&device);
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver.clone()).await;
    // Not signed by the primary.
    let mut list = device.device_list();
    list.sig[0] ^= 1;
    let (s, _) = rt
        .post("/control/v1/devices", &wire::to_json(&list).unwrap(), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // Version 0 is not newer than the lease state's genesis: stale, not invalid.
    let (s, v) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list_at(0)).unwrap(),
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("StaleDeviceList")),
        "{v}"
    );
    assert!(rt.state.device_list().is_none());
    rt.register(&device).await;
    // The same or an older version is stale.
    let (s, v) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list()).unwrap(),
            None,
        )
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("StaleDeviceList"))
    );
    // Stored, and loaded again by the next process.
    let rt2 = spawn_runtime(bucket.clone(), clock.clone(), resolver.clone()).await;
    // (Bodies: each signing is hedged, so signatures differ.)
    assert_eq!(
        rt2.state.device_list().map(|l| l.body),
        Some(device.device_list().body)
    );
    // Tampering in the bucket is detected at load.
    let mut v = bucket
        .get_json::<serde_json::Value>("account/devices.json")
        .await
        .unwrap()
        .unwrap();
    v["body"]["devices"][0]["id"] = json!("evil");
    bucket.put_json("account/devices.json", &v).await.unwrap();
    let rt3 = spawn_runtime(bucket, clock, resolver).await;
    assert!(rt3.state.devices.read().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn identity_is_polled_every_five_minutes() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let state = boot_state(Bucket::memory(), clock, resolver.clone()).await;
    let _poll = state.spawn_identity_poll();
    let new_repo = SigningKey::from_bytes(KeyAlg::K256, &[8u8; 32]).unwrap();
    let mut d = device.did_data();
    d.atproto_key = new_repo.public().to_did_key();
    resolver.set(d.clone());
    tokio::time::sleep(Duration::from_secs(299)).await;
    assert_ne!(state.did_data().atproto_key, d.atproto_key);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(state.did_data().atproto_key, d.atproto_key);
}

#[test]
fn core_dumps_are_disabled() {
    pdsswarm_runtime::keyslot::disable_core_dumps().unwrap();
    let mut lim = libc::rlimit {
        rlim_cur: 1,
        rlim_max: 1,
    };
    // SAFETY: getrlimit writes into a valid rlimit.
    assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut lim) }, 0);
    assert_eq!((lim.rlim_cur, lim.rlim_max), (0, 0));
}

/// A runtime on an empty bucket, nothing registered.
async fn empty() -> (Arc<FakeClock>, TestDevice, TestRuntime) {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    (clock, device, rt)
}

#[tokio::test]
async fn hydrate_takes_the_repo_and_the_seq_floor() {
    let (clock, device, rt) = empty().await;
    let (_, repo, car) = device_repo(&device.keys);
    // The seq floor wins over a clock that is behind, within the future skew TIDs
    // allow (a floor beyond it is refused: `hydrate_refuses_a_seq_floor_beyond_the_clock`).
    let floor = clock.now_micros() + pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let (s, v) = rt.hydrate(&device, &car, floor).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], repo.head.to_string());
    assert_eq!(v["head"]["rev"], repo.commit.rev.to_string());
    assert_eq!(v["head"]["seq"], floor);
    let st = rt.state.writer.read().clone();
    assert_eq!(st.repo.as_ref().unwrap().head, repo.head);
    // The list the device registered first stays the registered one.
    assert_eq!(
        rt.state.device_list().unwrap().body,
        device.device_list().body
    );
    rt.activate(&device).await;
    assert!(rt.state.writer.read().last_seq > floor);
    // A second hydrate is refused.
    let (s, v) = rt.hydrate(&device, &car, 0).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("AlreadyHydrated")),
        "{v}"
    );
}

#[tokio::test]
async fn hydrate_rejects_bad_tokens_and_repos() {
    let (_, device, rt) = empty().await;
    rt.register(&device).await;
    let (_, _, car) = device_repo(&device.keys);
    let body = |car: &[u8]| {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        json!({"car": STANDARD.encode(car), "seq_floor": 0})
    };
    // No token.
    let (s, _) = rt.post("/control/v1/hydrate", &body(&car), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A token for another path.
    let other = device.device_token("POST /control/v1/activate");
    let (s, _) = rt
        .post("/control/v1/hydrate", &body(&car), Some(&other))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A token from a device not on the list.
    let stranger = SigningKey::from_bytes(KeyAlg::P256, &[43u8; 32]).unwrap();
    let t = device.token_with(&stranger, device.claims("POST /control/v1/hydrate"));
    let (s, _) = rt.post("/control/v1/hydrate", &body(&car), Some(&t)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A repo signed by another key; a corrupt CAR; bad base64.
    let k2 = Keys {
        primary: keys().primary,
        lease: keys().lease,
        repo: SigningKey::from_bytes(KeyAlg::K256, &[44u8; 32]).unwrap(),
    };
    let (_, _, bad_car) = device_repo(&k2);
    let tok = device.device_token("POST /control/v1/hydrate");
    let (s, v) = rt
        .post("/control/v1/hydrate", &body(&bad_car), Some(&tok))
        .await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("InvalidRepo")),
        "{v}"
    );
    let tok = device.device_token("POST /control/v1/hydrate");
    let (s, _) = rt
        .post("/control/v1/hydrate", &body(&car[..20]), Some(&tok))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let tok = device.device_token("POST /control/v1/hydrate");
    let (s, _) = rt
        .post(
            "/control/v1/hydrate",
            &json!({"car": "%%%", "seq_floor": 0}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(rt.state.writer.read().n, 0, "nothing hydrated");
}

#[tokio::test]
async fn identity_needs_lease_once_the_lease_expires_with_the_key_held() {
    let mut w = world().await;
    w.rt.grant(&mut w.device).await;
    assert_eq!(w.rt.identity().await["needs_lease"], false);
    let expires = w.rt.state.lease.lock().unwrap().current().unwrap().expires;
    w.clock.set(expires);
    assert!(w.rt.state.keyslot.signer().is_some());
    assert_eq!(w.rt.identity().await["needs_lease"], true);
}

fn hydrate_body(car: &[u8], pad: usize) -> serde_json::Value {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    json!({
        "car": STANDARD.encode(car),
        "seq_floor": 0,
        "pad": "x".repeat(pad),
    })
}

/// A second device ("ipad") with its own control key, under the same rotation keys.
fn ipad(clock: Arc<FakeClock>) -> TestDevice {
    let mut d = TestDevice::new(clock);
    d.id = "ipad".into();
    d.control = SigningKey::from_bytes(KeyAlg::P256, &[6u8; 32]).unwrap();
    d
}

#[tokio::test]
async fn hydrate_authenticates_against_the_registered_list() {
    // A device not on the registered list is refused, whatever the body holds.
    let (clock, device, rt) = empty().await;
    let (_, _, car) = device_repo(&device.keys);
    let v = clock.now_micros();
    let (s, _) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&device.device_list_at(v)).unwrap(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let ipad = ipad(clock.clone());
    let tok = ipad.device_token("POST /control/v1/hydrate");
    let (s, _) = rt
        .post("/control/v1/hydrate", &hydrate_body(&car, 0), Some(&tok))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(rt.state.device_list().unwrap().body.devices[0].id, "mac");
    // Once a list naming it is registered, it hydrates. The body is large (a real
    // repo CAR is megabytes).
    let (s, _) = rt
        .post(
            "/control/v1/devices",
            &wire::to_json(&ipad.device_list_at(v + 1)).unwrap(),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let tok = ipad.device_token("POST /control/v1/hydrate");
    let (s, body) = rt
        .post(
            "/control/v1/hydrate",
            &hydrate_body(&car, 3 * 1024 * 1024),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let list = rt.state.device_list().unwrap();
    assert_eq!(
        (list.body.version, list.body.devices[0].id.as_str()),
        (v + 1, "ipad")
    );
    let stored: serde_json::Value = rt
        .state
        .bucket
        .get_json("account/devices.json")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored["body"]["version"], v + 1);
}

/// F1 (final review): a put that landed but reported failure is pending when the
/// device releases. The release resolves it first, so it names the bucket's real head,
/// and nothing is broadcast afterwards but what the device asks for.
#[tokio::test]
async fn release_names_the_bucket_head_after_a_landed_pending_commit() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    rt.ready(&mut device).await;
    store.fail_next_log_put(Fault::LandThenFail);
    assert!(rt
        .state
        .writer
        .apply(vec![post_write("lost")], None)
        .await
        .is_err());
    let v = device.release_self(&rt).await;
    let rel: Release = wire::from_json(&v["release"]).unwrap();
    let st = pdsswarm_runtime::repo_state::RepoState::boot(&bucket, DID)
        .await
        .unwrap();
    let durable = st.repo.as_ref().unwrap();
    assert_eq!(rel.body.last_rev, Some(durable.commit.rev));
    assert_eq!(v["head"]["commit"], durable.head.to_string());
    let mut ev = rt.state.writer.subscribe();
    rt.activate(&device).await;
    let first = ev.try_recv().unwrap();
    assert!(
        matches!(
            first.kind,
            pdsswarm_runtime::bucket::LogEntryKind::Identity { .. }
        ),
        "{first:?}"
    );
    // A write after the release is refused without touching the bucket.
    let puts = store.log_puts();
    assert!(matches!(
        rt.state.writer.apply(vec![post_write("after")], None).await,
        Err(WriteError::ReadOnly)
    ));
    assert_eq!(store.log_puts(), puts);
}

/// F5 (final review): hydrate's body (up to 256 MiB, base64) is not read once the
/// bucket is hydrated, and only one hydrate body is read at a time.
#[tokio::test]
async fn hydrate_refuses_before_reading_the_body() {
    use pdsswarm_runtime::control::HYDRATE;
    let (_, device, rt) = empty().await;
    rt.register(&device).await;
    let big = 200 * 1024 * 1024;
    // One hydrate body in flight: a second is refused at once.
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    let mut first = rt.start_unfinished("POST", HYDRATE, Some(&tok), big).await;
    assert_eq!(
        TestRuntime::status_within(&mut first, 1).await,
        None,
        "the first waits for its body"
    );
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    assert_eq!(
        rt.send_unfinished("POST", HYDRATE, Some(&tok), big).await,
        Some(429)
    );
    // The slot frees when that connection goes.
    drop(first);
    let (_, _, car) = device_repo(&device.keys);
    let mut tries = 0;
    let (s, v) = loop {
        let (s, v) = rt.hydrate(&device, &car, 0).await;
        if s != StatusCode::TOO_MANY_REQUESTS || tries == 100 {
            break (s, v);
        }
        tries += 1;
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert_eq!(s, StatusCode::OK, "{v}");
    // Once hydrated, refused without reading the body.
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    assert_eq!(
        rt.send_unfinished("POST", HYDRATE, Some(&tok), big).await,
        Some(409)
    );
}

/// MED-2 (spec, "The control channel checks the device before it reads"): a hydrate
/// with no device token is refused before the slot is taken or the body read, so one
/// that never finishes its body neither waits for it nor blocks the device.
#[tokio::test]
async fn unauthenticated_hydrate_is_refused_before_the_slot() {
    use pdsswarm_runtime::control::HYDRATE;
    let (_, device, rt) = empty().await;
    rt.register(&device).await;
    let mut stalled = rt
        .start_unfinished("POST", HYDRATE, None, 10 * 1024 * 1024)
        .await;
    assert_eq!(TestRuntime::status_within(&mut stalled, 1).await, Some(401));
    let mut forged = rt
        .start_unfinished("POST", HYDRATE, Some("a.b.c"), 10 * 1024 * 1024)
        .await;
    assert_eq!(TestRuntime::status_within(&mut forged, 1).await, Some(401));
    // The device's hydrate goes straight through while those sockets stay open.
    let (_, repo, car) = device_repo(&device.keys);
    let (s, v) = rt.hydrate(&device, &car, 0).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], repo.head.to_string());
    drop(stalled);
    drop(forged);
}

/// MED-2: hydrate authenticates against the registered device list only; on a fresh
/// bucket the device registers its list first (`POST /control/v1/devices`).
#[tokio::test]
async fn hydrate_needs_a_registered_device_list() {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;
    use pdsswarm_runtime::control::HYDRATE;
    let (_, device, rt) = empty().await;
    let (_, _, car) = device_repo(&device.keys);
    // A list in the body no longer authenticates the token.
    let body = json!({
        "device_list": wire::to_json(&device.device_list()).unwrap(),
        "car": STANDARD.encode(&car),
        "seq_floor": 0,
    });
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    let (s, v) = rt.post(HYDRATE, &body, Some(&tok)).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("InvalidToken")),
        "{v}"
    );
    assert_eq!(rt.state.writer.read().n, 0, "nothing hydrated");
    assert!(rt.state.device_list().is_none(), "nothing registered");
    rt.register(&device).await;
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    let (s, v) = rt.post(HYDRATE, &body, Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// F5 ruling (option b): a hydrate body that does not arrive within the deadline
/// (`PDSSWARM_HYDRATE_BODY_SECS`, default 60 s) is answered 408 and frees the slot,
/// so a slow client cannot hold hydrate; a following well-formed hydrate succeeds.
#[tokio::test]
async fn slow_hydrate_body_loses_the_slot() {
    use pdsswarm_runtime::control::HYDRATE;
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime_with(
        Bucket::memory(),
        clock.clone(),
        resolver_for(&device),
        Opts {
            vars: vec![("PDSSWARM_HYDRATE_BODY_SECS", "1".into())],
            ..Opts::default()
        },
    )
    .await;
    assert_eq!(rt.state.cfg.hydrate_body_micros, SEC);
    rt.register(&device).await;
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    let mut slow = rt
        .start_unfinished("POST", HYDRATE, Some(&tok), 10 * 1024 * 1024)
        .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // While it is read, the slot is taken.
    let tok = device.device_token(&format!("POST {HYDRATE}"));
    assert_eq!(
        rt.send_unfinished("POST", HYDRATE, Some(&tok), 1024 * 1024)
            .await,
        Some(429)
    );
    assert_eq!(TestRuntime::status_within(&mut slow, 5).await, Some(408));
    let (_, repo, car) = device_repo(&device.keys);
    let (s, v) = rt.hydrate(&device, &car, 0).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["head"]["commit"], repo.head.to_string());
}

// ---- Plan 3: the lease key (Review Focus 1) ----

/// A runtime with no device list takes no lease: there is no lease key to check it by.
#[tokio::test]
async fn grant_before_device_list_is_409() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    let id = rt.identity().await;
    let grant = device.grant(&id);
    let (s, v) = rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::CONFLICT, Some("NoDeviceList")),
        "{v}"
    );
    assert!(rt.state.keyslot.signer().is_none());
    assert_eq!(rt.state.lease.lock().unwrap().highest_epoch(), 0);
}

/// The rotation key signs device lists, not leases.
#[tokio::test]
async fn grant_signed_by_rotation_key_rejected() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let lease = w.device.lease_for(&id);
    let mut body = lease.body.clone();
    body.issuer = w.device.keys.primary.public().to_did_key();
    let forged = pdsswarm_core::lease::Lease::sign(body, &w.device.keys.primary).unwrap();
    let sealed = w
        .device
        .seal(&id, forged.body.epoch, &w.device.keys.repo.to_bytes());
    let g = json!({"lease": wire::to_json(&forged).unwrap(), "sealed_key": sealed});
    let (s, v) = w.rt.post("/control/v1/grant", &g, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("InvalidLease")),
        "{v}"
    );
    assert!(!can_sign(&w));
    assert!(w.rt.state.keyslot.signer().is_none());
}

/// A lease from the lease key a newer list replaced is refused.
#[tokio::test]
async fn grant_from_superseded_list_rejected() {
    let mut w = world().await;
    w.clock.advance(SEC);
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[47u8; 32]).unwrap();
    let list = w.device.device_list_with(w.clock.now_micros(), &new_key);
    let (s, v) =
        w.rt.post("/control/v1/devices", &wire::to_json(&list).unwrap(), None)
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = w.rt.identity().await;
    let grant = w.device.grant(&id);
    let (s, v) = w.rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(
        (s, v["error"].as_str()),
        (StatusCode::FORBIDDEN, Some("InvalidLease")),
        "{v}"
    );
    assert!(!can_sign(&w));
    // The device, told of its own new list, grants under the new key.
    w.device
        .issuer
        .set_device_list(&list, w.clock.now_micros())
        .unwrap();
    let lease = w
        .device
        .issuer
        .issue(
            id["holder_id"].as_str().unwrap(),
            w.clock.now_micros(),
            None,
            &new_key,
        )
        .unwrap();
    let sealed = w
        .device
        .seal(&id, lease.body.epoch, &w.device.keys.repo.to_bytes());
    let g = json!({"lease": wire::to_json(&lease).unwrap(), "sealed_key": sealed});
    let (s, v) = w.rt.post("/control/v1/grant", &g, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(can_sign(&w));
}

/// The list registered before hydrate installs its lease key: the first grant works.
#[tokio::test]
async fn hydrate_installs_lease_key() {
    let clock = clock();
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    let (_, _, car) = device_repo(&device.keys);
    let (s, v) = rt.hydrate(&device, &car, 0).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        rt.state.lease.lock().unwrap().lease_key(),
        Some(device.keys.lease.public().to_did_key().as_str())
    );
    let id = rt.identity().await;
    let grant = device.grant(&id);
    let (s, v) = rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// A list that names a bad lease key is refused before anything is written.
#[tokio::test]
async fn device_list_with_bad_lease_key_refused() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(Bucket::memory(), clock.clone(), resolver_for(&device)).await;
    let list = device.device_list_with(clock.now_micros(), &device.keys.repo);
    let (s, v) = rt
        .post("/control/v1/devices", &wire::to_json(&list).unwrap(), None)
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert!(rt.state.device_list().is_none());
}

/// A restarted process reads the list from the bucket, lease key included.
#[tokio::test]
async fn lease_key_survives_runtime_restart() {
    let mut w = world().await;
    let rt2 = spawn_runtime(w.bucket.clone(), w.clock.clone(), w.resolver.clone()).await;
    assert_eq!(
        rt2.state.lease.lock().unwrap().lease_key(),
        Some(w.device.keys.lease.public().to_did_key().as_str())
    );
    let id = rt2.identity().await;
    let grant = w.device.grant(&id);
    let (s, v) = rt2.post("/control/v1/grant", &grant, None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

/// A list that changes the lease key ends the runtime's signing under its lease at
/// once; one that keeps it does not.
#[tokio::test]
async fn new_device_list_stops_runtime_signing() {
    let mut w = world().await;
    let id = w.rt.identity().await;
    let grant = w.device.grant(&id);
    let (s, _) = w.rt.post("/control/v1/grant", &grant, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(can_sign(&w));
    w.clock.advance(SEC);
    let same = w.device.device_list_at(w.clock.now_micros());
    let (s, _) =
        w.rt.post("/control/v1/devices", &wire::to_json(&same).unwrap(), None)
            .await;
    assert_eq!(s, StatusCode::OK);
    assert!(can_sign(&w));
    w.clock.advance(SEC);
    let new_key = SigningKey::from_bytes(KeyAlg::P256, &[48u8; 32]).unwrap();
    let list = w.device.device_list_with(w.clock.now_micros(), &new_key);
    let (s, _) =
        w.rt.post("/control/v1/devices", &wire::to_json(&list).unwrap(), None)
            .await;
    assert_eq!(s, StatusCode::OK);
    assert!(!can_sign(&w));
    assert!(matches!(
        w.rt.state.writer.apply(vec![post_write("x")], None).await,
        Err(WriteError::ReadOnly)
    ));
    assert_eq!(w.rt.identity().await["needs_lease"], true);
}

/// The handles of every `#identity` in the bucket's log, in order.
async fn identities(bucket: &Bucket) -> Vec<Option<String>> {
    bucket
        .read_log_from(0)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|e| match e.kind {
            pdsswarm_runtime::bucket::LogEntryKind::Identity { handle, .. } => Some(handle),
            _ => None,
        })
        .collect()
}

async fn refresh(w: &World) -> serde_json::Value {
    let (s, v) =
        w.rt.post("/control/v1/refresh-identity", &json!({}), None)
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    w.clock.advance(10 * SEC);
    v
}

#[tokio::test]
async fn refresh_emits_identity_once_per_change() {
    let w = world().await;
    // Nothing announced yet: the first refresh announces what the directory says.
    assert_eq!(refresh(&w).await["announced"], true);
    assert_eq!(identities(&w.bucket).await, vec![Some("alice.test".into())]);
    let stored: serde_json::Value = w
        .bucket
        .get_json(pdsswarm_runtime::bucket::ANNOUNCED_IDENTITY_KEY)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored["handle"], "alice.test");
    assert_eq!(
        stored["atproto_key"],
        w.device.keys.repo.public().to_did_key()
    );
    assert_eq!(stored["endpoint"], "https://pds.test");
    // No change, no event.
    assert_eq!(refresh(&w).await["announced"], false);
    assert_eq!(identities(&w.bucket).await.len(), 1);
    // A new handle: one event.
    let mut d = w.device.did_data();
    d.handle = Some("bob.test".into());
    w.resolver.set(d.clone());
    assert_eq!(refresh(&w).await["announced"], true);
    refresh(&w).await;
    assert_eq!(
        identities(&w.bucket).await,
        vec![Some("alice.test".into()), Some("bob.test".into())]
    );
    // A new repo key or endpoint alone is a change too.
    d.atproto_key = SigningKey::from_bytes(KeyAlg::K256, &[8u8; 32])
        .unwrap()
        .public()
        .to_did_key();
    w.resolver.set(d.clone());
    assert_eq!(refresh(&w).await["announced"], true);
    d.pds_endpoint = Some("https://other.test".into());
    w.resolver.set(d.clone());
    assert_eq!(refresh(&w).await["announced"], true);
    assert_eq!(identities(&w.bucket).await.len(), 4);
    // A change of rotation keys only is not announced: #identity carries none of it.
    d.rotation_keys.reverse();
    w.resolver.set(d.clone());
    assert_eq!(refresh(&w).await["announced"], false);
}

#[tokio::test]
async fn activate_records_the_announced_identity() {
    let w = world().await;
    w.rt.activate(&w.device).await;
    assert_eq!(identities(&w.bucket).await.len(), 1);
    assert_eq!(refresh(&w).await["announced"], false);
    assert_eq!(identities(&w.bucket).await.len(), 1);
}

#[tokio::test]
async fn identity_missed_by_poll_is_emitted_by_next_refresh() {
    let w = world().await;
    refresh(&w).await;
    let mut d = w.device.did_data();
    d.handle = Some("bob.test".into());
    w.resolver.set(d);
    // The poll's path adopts silently.
    w.rt.state.refresh_identity().await.unwrap();
    assert_eq!(w.rt.state.did_data().handle.as_deref(), Some("bob.test"));
    assert_eq!(identities(&w.bucket).await.len(), 1);
    // The next refresh request sees the adopted document differs from the announced one.
    assert_eq!(refresh(&w).await["announced"], true);
    assert_eq!(
        identities(&w.bucket).await,
        vec![Some("alice.test".into()), Some("bob.test".into())]
    );
}

#[tokio::test]
async fn failed_announce_is_retried_by_next_refresh() {
    // Not hydrated: nothing can be emitted, and nothing is recorded as announced.
    let (clock, device, rt) = empty().await;
    let (s, v) = rt
        .post("/control/v1/refresh-identity", &json!({}), None)
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["announced"], false);
    assert!(rt
        .state
        .bucket
        .get_json::<serde_json::Value>(pdsswarm_runtime::bucket::ANNOUNCED_IDENTITY_KEY)
        .await
        .unwrap()
        .is_none());
    rt.hydrate_direct(&device).await;
    clock.advance(10 * SEC);
    let (_, v) = rt
        .post("/control/v1/refresh-identity", &json!({}), None)
        .await;
    assert_eq!(v["announced"], true);
    assert_eq!(identities(&rt.state.bucket).await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn poll_never_emits() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let resolver = resolver_for(&device);
    let bucket = Bucket::memory();
    let state = boot_state(bucket.clone(), clock, resolver.clone()).await;
    let (_, _, car) = device_repo(&device.keys);
    state
        .writer
        .hydrate(&car, 0, &device.keys.repo.public())
        .await
        .unwrap();
    let _poll = state.spawn_identity_poll();
    let mut d = device.did_data();
    d.handle = Some("bob.test".into());
    resolver.set(d);
    tokio::time::sleep(Duration::from_secs(301)).await;
    assert_eq!(state.did_data().handle.as_deref(), Some("bob.test"));
    assert!(identities(&bucket).await.is_empty());
}

/// `activate` records the announced identity right after `#identity`, before
/// `#account`: if the record fails, nothing after `#identity` is emitted (mutants at
/// 2e47195, `control.rs` activate).
#[tokio::test]
async fn activate_records_the_identity_before_the_account_event() {
    let clock = clock();
    let device = TestDevice::new(clock.clone());
    let store = FlakyStore::new();
    let bucket = Bucket::new(store.clone());
    let rt = spawn_runtime(bucket.clone(), clock.clone(), resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    let before = bucket.read_log_from(0).await.unwrap().len();
    store.fail_puts(pdsswarm_runtime::bucket::ANNOUNCED_IDENTITY_KEY, 10);
    let tok = device.device_token("POST /control/v1/activate");
    let (s, _) = rt
        .post("/control/v1/activate", &json!({}), Some(&tok))
        .await;
    assert_ne!(s, StatusCode::OK);
    let log = bucket.read_log_from(0).await.unwrap();
    let kinds: Vec<_> = log[before..]
        .iter()
        .map(|e| match e.kind {
            pdsswarm_runtime::bucket::LogEntryKind::Identity { .. } => "identity",
            pdsswarm_runtime::bucket::LogEntryKind::Account { .. } => "account",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["identity"]);
}

/// Survey item 8: a `seq_floor` beyond the clock (now + the future skew TIDs allow) or at
/// or above 2^53 is refused, and nothing is hydrated; one at the bound is taken.
#[tokio::test]
async fn hydrate_refuses_a_seq_floor_beyond_the_clock() {
    use pdsswarm_core::tid::MAX_FUTURE_SKEW;
    let (clock, device, rt) = empty().await;
    let (_, _, car) = device_repo(&device.keys);
    let now = clock.now_micros();
    for floor in [now + MAX_FUTURE_SKEW + 1, 1u64 << 53, u64::MAX] {
        let (s, v) = rt.hydrate(&device, &car, floor).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("InvalidRequest")),
            "{floor}: {v}"
        );
        assert!(v["message"].as_str().unwrap().contains("seq_floor"), "{v}");
    }
    assert!(rt.state.writer.read().repo.is_none(), "nothing hydrated");
    let (s, v) = rt.hydrate(&device, &car, now + MAX_FUTURE_SKEW).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(rt.state.writer.read().last_seq, now + MAX_FUTURE_SKEW);
}
