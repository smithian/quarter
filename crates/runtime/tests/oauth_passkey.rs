//! Passkeys: enrolment by a device-issued link, sign-in, deletion, and the browser
//! session a sign-in starts.

mod support;

use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use support::oauth::*;
use support::{resolver_for, spawn_runtime, TestDevice, TestRuntime, SEC, T};

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    rt: TestRuntime,
    access: String,
}

async fn world_on(bucket: Bucket) -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let rt = spawn_runtime(bucket, clock.clone(), resolver_for(&device)).await;
    let access = rt.ready(&mut device).await;
    World {
        clock,
        device,
        rt,
        access,
    }
}

async fn world() -> World {
    world_on(Bucket::memory()).await
}

fn now(w: &World) -> u64 {
    w.clock.now_micros() / 1_000_000
}

use pdsswarm_core::clock::Clock;

async fn list(w: &World) -> Value {
    let tok = w.device.device_token("GET /control/v1/passkeys");
    let (s, v) = w.rt.get("/control/v1/passkeys", Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["passkeys"].clone()
}

async fn delete(w: &World, id: &str) -> (StatusCode, Value) {
    let tok = w
        .device
        .device_token(&format!("DELETE /control/v1/passkeys/{id}"));
    let resp =
        w.rt.http
            .delete(format!("{}/control/v1/passkeys/{id}", w.rt.url))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap();
    let s = resp.status();
    (s, resp.json().await.unwrap_or(Value::Null))
}

#[tokio::test]
async fn enrol_then_sign_in() {
    let w = world().await;
    // Nothing enrolled: sign-in fails closed.
    let (s, _) = PasskeyDriver::start(&w.rt).await.err().unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);

    let tok = w.device.device_token("POST /control/v1/passkeys/enrol");
    let (s, v) =
        w.rt.post(
            "/control/v1/passkeys/enrol",
            &json!({"name": "laptop"}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let url = v["url"].as_str().unwrap();
    assert!(
        url.starts_with("https://pds.test/account/passkeys/enrol#"),
        "{url}"
    );
    assert_eq!(
        v["warning"],
        "single-use 10-minute link that can add a sign-in passkey"
    );
    assert!(v["expiresAt"].is_string());

    let mut pk = PasskeyDriver::default();
    let (s, v) = pk.enrol_with(&w.rt, &enrol_token(url)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let id = v["id"].as_str().unwrap().to_string();

    let l = list(&w).await;
    assert_eq!(l.as_array().unwrap().len(), 1);
    assert_eq!(l[0]["id"], id);
    assert_eq!(l[0]["name"], "laptop");
    assert!(l[0]["createdAt"].is_string());

    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let pk_opts = &si.options["publicKey"];
    assert_eq!(pk_opts["userVerification"], "required");
    assert_eq!(pk_opts["rpId"], "pds.test");
    assert_eq!(pk_opts["allowCredentials"][0]["id"], id);

    let sid = pk.sign_in(&w.rt).await.unwrap();
    let bs =
        w.rt.state
            .passkeys
            .browser_session(&cookie_headers(&sid), now(&w))
            .unwrap();
    assert_eq!(bs.sid, sid);
    assert_eq!(bs.cred_id, id);
    assert!(w.rt.state.passkeys.check_csrf(&bs, &bs.csrf));
    assert!(!w.rt.state.passkeys.check_csrf(&bs, "nope"));
    // An unknown session id is no session.
    let none =
        w.rt.state
            .passkeys
            .browser_session(&cookie_headers("forged"), now(&w));
    assert!(none.is_none());
}

#[tokio::test]
async fn sign_in_cookie_is_host_only_and_http_only() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = pk.sign(&si.options, "https://pds.test");
    let resp =
        w.rt.http
            .post(format!("{}/account/signin/finish", w.rt.url))
            .json(&json!({"id": si.id, "credential": cred}))
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let c = resp.headers()["set-cookie"].to_str().unwrap();
    for part in [
        "__Host-pdsswarm-auth=",
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=3600",
    ] {
        assert!(c.contains(part), "{c}");
    }
    assert!(!c.contains("Domain"), "{c}");
}

/// MED-4 (spec, "The control channel checks the device before it reads"): a device
/// token names the full path, so one minted to delete one passkey deletes no other.
#[tokio::test]
async fn delete_token_names_the_passkey() {
    let w = world().await;
    let a = PasskeyDriver::default()
        .enrol(&w.rt, &w.device, "phone")
        .await;
    let b = PasskeyDriver::default()
        .enrol(&w.rt, &w.device, "tablet")
        .await;
    let tok = w
        .device
        .device_token(&format!("DELETE /control/v1/passkeys/{a}"));
    let resp =
        w.rt.http
            .delete(format!("{}/control/v1/passkeys/{b}", w.rt.url))
            .bearer_auth(&tok)
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    // The path family alone, as tokens named it before, does not do either.
    let resp =
        w.rt.http
            .delete(format!("{}/control/v1/passkeys/{b}", w.rt.url))
            .bearer_auth(w.device.device_token("/control/v1/passkeys"))
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(list(&w).await.as_array().unwrap().len(), 2);
    let (s, v) = delete(&w, &b).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(list(&w).await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn enrol_requires_device_token() {
    let w = world().await;
    let (s, _) =
        w.rt.post("/control/v1/passkeys/enrol", &json!({"name": "x"}), None)
            .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A token for another control route does not do.
    let tok = w.device.device_token("GET /control/v1/passkeys");
    let (s, _) =
        w.rt.post(
            "/control/v1/passkeys/enrol",
            &json!({"name": "x"}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // A password session's token does not do either.
    let (s, _) =
        w.rt.post(
            "/control/v1/passkeys/enrol",
            &json!({"name": "x"}),
            Some(&w.access),
        )
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    // Listing and deleting need one too.
    let (s, _) = w.rt.get("/control/v1/passkeys", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let resp =
        w.rt.http
            .delete(format!("{}/control/v1/passkeys/abc", w.rt.url))
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn enrol_rejects_bad_names() {
    let w = world().await;
    for name in ["", "   ", "a\nb", &"x".repeat(65)] {
        let tok = w.device.device_token("POST /control/v1/passkeys/enrol");
        let (s, _) =
            w.rt.post(
                "/control/v1/passkeys/enrol",
                &json!({"name": name}),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{name:?}");
    }
    let tok = w.device.device_token("POST /control/v1/passkeys/enrol");
    let (s, _) =
        w.rt.post(
            "/control/v1/passkeys/enrol",
            &json!({"name": "x".repeat(64)}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn enrol_link_single_use() {
    let w = world().await;
    let token = PasskeyDriver::link(&w.rt, &w.device, "one").await;
    let mut pk = PasskeyDriver::default();
    let (s, v) = pk.enrol_with(&w.rt, &token).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    // Used: neither a second passkey nor the same one can use it again.
    let mut other = PasskeyDriver::default();
    let (s, _) = other.enrol_with(&w.rt, &token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(list(&w).await.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn enrol_options_may_repeat_and_latest_wins() {
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    let w = world().await;
    let token = PasskeyDriver::link(&w.rt, &w.device, "one").await;
    let body = json!({"token": token});
    let (_, first) =
        w.rt.post("/account/passkeys/enrol/options", &body, None)
            .await;
    let (s, _) =
        w.rt.post("/account/passkeys/enrol/options", &body, None)
            .await;
    assert_eq!(s, StatusCode::OK);
    // A credential made for the first challenge is refused, and burns the link.
    let mut pk = PasskeyDriver::default();
    let cred = pk
        .authn
        .do_registration(pk.origin.clone(), serde_json::from_value(first).unwrap())
        .unwrap();
    let (s, _) =
        w.rt.post(
            "/account/passkeys/enrol/finish",
            &json!({"token": token, "credential": cred}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(list(&w).await.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn enrol_finish_without_options_is_refused() {
    let w = world().await;
    let token = PasskeyDriver::link(&w.rt, &w.device, "one").await;
    let (s, _) = w
        .rt
        .post(
            "/account/passkeys/enrol/finish",
            &json!({"token": token, "credential": {"id": "x", "rawId": "eA", "type": "public-key", "response": {"attestationObject": "eA", "clientDataJSON": "eA"}, "extensions": {}}}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn enrol_link_expires_after_10_min() {
    let w = world().await;
    // Unused past 10 minutes.
    let token = PasskeyDriver::link(&w.rt, &w.device, "late").await;
    w.clock.advance(600 * SEC);
    let mut pk = PasskeyDriver::default();
    let (s, _) = pk.enrol_with(&w.rt, &token).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // At its expiry, even the options are refused.
    let token = PasskeyDriver::link(&w.rt, &w.device, "edge").await;
    w.clock.advance(600 * SEC);
    let (s, _) =
        w.rt.post(
            "/account/passkeys/enrol/options",
            &json!({"token": token}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Started in time, finished too late.
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    let token = PasskeyDriver::link(&w.rt, &w.device, "slow").await;
    let (s, opts) =
        w.rt.post(
            "/account/passkeys/enrol/options",
            &json!({"token": token}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let cred = pk
        .authn
        .do_registration(pk.origin.clone(), serde_json::from_value(opts).unwrap())
        .unwrap();
    w.clock.advance(600 * SEC);
    let (s, _) =
        w.rt.post(
            "/account/passkeys/enrol/finish",
            &json!({"token": token, "credential": cred}),
            None,
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Just inside the window, it works.
    let token = PasskeyDriver::link(&w.rt, &w.device, "ok").await;
    w.clock.advance(599 * SEC);
    let (s, v) = pk.enrol_with(&w.rt, &token).await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

#[tokio::test]
async fn assertion_for_other_rp_id_rejected() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    // The same key, asked by a page on evil.example to sign this server's challenge.
    let mut opts = si.options.clone();
    opts["publicKey"]["rpId"] = json!("evil.example");
    let cred = pk.sign(&opts, "https://evil.example");
    let (s, _) = PasskeyDriver::finish(&w.rt, &si.id, &cred)
        .await
        .err()
        .unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn sign_in_with_unknown_passkey_rejected() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    // A key registered elsewhere signs this server's challenge under its own id.
    let mut stranger = PasskeyDriver::default();
    let other = webauthn_rs::WebauthnBuilder::new("pds.test", &stranger.origin)
        .unwrap()
        .build()
        .unwrap();
    let (ccr, reg) = other
        .start_passkey_registration(webauthn_rs::prelude::Uuid::new_v4(), "x", "x", None)
        .unwrap();
    use webauthn_authenticator_rs::WebauthnAuthenticator;
    let rc = stranger
        .authn
        .do_registration(stranger.origin.clone(), ccr)
        .unwrap();
    let theirs = other.finish_passkey_registration(&rc, &reg).unwrap();
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let mut opts = si.options.clone();
    opts["publicKey"]["allowCredentials"] =
        json!([{"type": "public-key", "id": URL_SAFE_NO_PAD.encode(theirs.cred_id())}]);
    let cred = stranger.sign(&opts, "https://pds.test");
    let (s, _) = PasskeyDriver::finish(&w.rt, &si.id, &cred)
        .await
        .err()
        .unwrap();
    assert_eq!(s, StatusCode::FORBIDDEN);
}

use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[tokio::test]
async fn stale_challenge_rejected() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;

    // Past the ceremony window.
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = pk.sign(&si.options, "https://pds.test");
    w.clock.advance(300 * SEC);
    assert_eq!(
        PasskeyDriver::finish(&w.rt, &si.id, &cred)
            .await
            .err()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );

    // An assertion over one challenge, submitted against another ceremony.
    let a = PasskeyDriver::start(&w.rt).await.unwrap();
    let b = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = pk.sign(&a.options, "https://pds.test");
    assert_eq!(
        PasskeyDriver::finish(&w.rt, &b.id, &cred)
            .await
            .err()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );

    // A ceremony is single-use: replaying a good assertion fails.
    let c = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = pk.sign(&c.options, "https://pds.test");
    PasskeyDriver::finish(&w.rt, &c.id, &cred).await.unwrap();
    assert_eq!(
        PasskeyDriver::finish(&w.rt, &c.id, &cred)
            .await
            .err()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );

    // Just inside the window, it works.
    let d = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = pk.sign(&d.options, "https://pds.test");
    w.clock.advance(299 * SEC);
    PasskeyDriver::finish(&w.rt, &d.id, &cred).await.unwrap();
}

#[tokio::test]
async fn deleted_passkey_cannot_sign_in() {
    let w = world().await;
    let mut one = PasskeyDriver::default();
    let mut two = PasskeyDriver::default();
    let id1 = one.enrol(&w.rt, &w.device, "one").await;
    let id2 = two.enrol(&w.rt, &w.device, "two").await;

    // A ceremony started before the delete and finished after it.
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let cred = one.sign(&si.options, "https://pds.test");
    let (s, v) = delete(&w, &id1).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(
        PasskeyDriver::finish(&w.rt, &si.id, &cred)
            .await
            .err()
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );
    // New ceremonies no longer offer it.
    let si = PasskeyDriver::start(&w.rt).await.unwrap();
    let allowed = si.options["publicKey"]["allowCredentials"]
        .as_array()
        .unwrap();
    assert_eq!(allowed.len(), 1);
    assert_eq!(allowed[0]["id"], id2);
    two.sign_in(&w.rt).await.unwrap();
    let l = list(&w).await;
    assert_eq!(l.as_array().unwrap().len(), 1);
    // Deleting it again is a 404.
    assert_eq!(delete(&w, &id1).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_passkey_ends_its_browser_sessions() {
    let w = world().await;
    let mut one = PasskeyDriver::default();
    let mut two = PasskeyDriver::default();
    let id1 = one.enrol(&w.rt, &w.device, "one").await;
    two.enrol(&w.rt, &w.device, "two").await;
    let s1 = one.sign_in(&w.rt).await.unwrap();
    let s2 = two.sign_in(&w.rt).await.unwrap();
    let pks = &w.rt.state.passkeys;
    assert!(pks.browser_session(&cookie_headers(&s1), now(&w)).is_some());
    let (s, _) = delete(&w, &id1).await;
    assert_eq!(s, StatusCode::OK);
    assert!(pks.browser_session(&cookie_headers(&s1), now(&w)).is_none());
    assert!(pks.browser_session(&cookie_headers(&s2), now(&w)).is_some());
}

#[tokio::test]
async fn passkeys_survive_rebuild_from_device() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    let id = pk.enrol(&w.rt, &w.device, "phone").await;
    let tok = w.device.device_token("GET /control/v1/account-state");
    let (s, saved) = w.rt.get("/control/v1/account-state", Some(&tok)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(saved["passkeys"][0]["id"], id);
    assert_eq!(saved["passkeys"][0]["credential"]["v"], 1);
    assert!(saved["passkey_user_id"].is_string());

    // A fresh bucket: hydrate, then restore the account state.
    let clock = w.clock.clone();
    let device = w.device;
    let rt = spawn_runtime(Bucket::memory(), clock, resolver_for(&device)).await;
    rt.hydrate_direct(&device).await;
    rt.register(&device).await;
    assert_eq!(
        PasskeyDriver::start(&rt).await.err().unwrap().0,
        StatusCode::FORBIDDEN
    );
    let tok = device.device_token("POST /control/v1/account-state");
    let (s, v) = rt
        .post("/control/v1/account-state", &saved, Some(&tok))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let sid = pk.sign_in(&rt).await.unwrap();
    let bs = rt
        .state
        .passkeys
        .browser_session(&cookie_headers(&sid), now_of(&rt))
        .unwrap();
    assert_eq!(bs.cred_id, id);
    // A new enrolment keeps the restored WebAuthn user id.
    let mut second = PasskeyDriver::default();
    second.enrol(&rt, &device, "tablet").await;
    let tok = device.device_token("GET /control/v1/account-state");
    let (_, after) = rt.get("/control/v1/account-state", Some(&tok)).await;
    assert_eq!(after["passkey_user_id"], saved["passkey_user_id"]);
    assert_eq!(after["passkeys"].as_array().unwrap().len(), 2);
}

fn now_of(rt: &TestRuntime) -> u64 {
    rt.state.clock.now_micros() / 1_000_000
}

#[tokio::test]
async fn account_state_rejects_malformed_passkeys() {
    let w = world().await;
    let tok = w.device.device_token("POST /control/v1/account-state");
    let bad = json!({"passkeys": [{"id": "abc", "name": "x", "created_at": "2026-01-01T00:00:00Z", "credential": {"v": 1, "passkey": {}}}]});
    let (s, _) =
        w.rt.post("/control/v1/account-state", &bad, Some(&tok))
            .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // A real credential under the wrong id, or the wrong version.
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    let tok = w.device.device_token("GET /control/v1/account-state");
    let (_, saved) = w.rt.get("/control/v1/account-state", Some(&tok)).await;
    let mut wrong_id = saved["passkeys"].clone();
    wrong_id[0]["id"] = json!("AAAA");
    let mut wrong_v = saved["passkeys"].clone();
    wrong_v[0]["credential"]["v"] = json!(2);
    for p in [wrong_id, wrong_v] {
        let tok = w.device.device_token("POST /control/v1/account-state");
        let (s, _) =
            w.rt.post(
                "/control/v1/account-state",
                &json!({"passkeys": p}),
                Some(&tok),
            )
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn browser_session_expires_after_1h() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    let sid = pk.sign_in(&w.rt).await.unwrap();
    let pks = &w.rt.state.passkeys;
    w.clock.advance(3599 * SEC);
    assert!(pks
        .browser_session(&cookie_headers(&sid), now(&w))
        .is_some());
    w.clock.advance(SEC);
    assert!(pks
        .browser_session(&cookie_headers(&sid), now(&w))
        .is_none());
}

#[tokio::test]
async fn signin_options_rate_limited() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    pk.enrol(&w.rt, &w.device, "phone").await;
    for _ in 0..10 {
        PasskeyDriver::start(&w.rt).await.unwrap();
    }
    assert_eq!(
        PasskeyDriver::start(&w.rt).await.err().unwrap().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    // The window is a minute.
    w.clock.advance(59 * SEC);
    assert_eq!(
        PasskeyDriver::start(&w.rt).await.err().unwrap().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    w.clock.advance(SEC);
    PasskeyDriver::start(&w.rt).await.unwrap();
}

#[tokio::test]
async fn put_preferences_does_not_resurrect_deleted_passkey() {
    let w = world().await;
    let mut pk = PasskeyDriver::default();
    let id = pk.enrol(&w.rt, &w.device, "phone").await;
    let (s, _) = delete(&w, &id).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = w
        .rt
        .post(
            "/xrpc/app.bsky.actor.putPreferences",
            &json!({"preferences": [{"$type": "app.bsky.actor.defs#adultContentPref", "enabled": false}]}),
            Some(&w.access),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(list(&w).await.as_array().unwrap().is_empty());
    let st = w.rt.state.bucket.get_account_state().await.unwrap();
    assert!(st.passkeys.is_empty());
    assert_eq!(st.preferences.len(), 1);
}

fn script_of(html: &str) -> &str {
    let start = html.find("<script>").unwrap() + "<script>".len();
    let end = html[start..].find("</script>").unwrap() + start;
    &html[start..end]
}

#[tokio::test]
async fn pages_send_csp_and_frame_deny() {
    let w = world().await;
    let resp =
        w.rt.http
            .get(format!("{}/account/passkeys/enrol", w.rt.url))
            .send()
            .await
            .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let h = resp.headers().clone();
    let csp = h["content-security-policy"].to_str().unwrap().to_string();
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["referrer-policy"], "no-referrer");
    assert_eq!(h["cache-control"], "no-store");
    assert_eq!(h["pragma"], "no-cache");
    assert!(h["content-type"].to_str().unwrap().starts_with("text/html"));
    let html = resp.text().await.unwrap();
    for d in [
        "default-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
    ] {
        assert!(csp.contains(d), "{csp}");
    }
    // The inline script is allowed by its hash, and nothing else is.
    let script = script_of(&html);
    let hash = format!(
        "'sha256-{}'",
        STANDARD.encode(Sha256::digest(script.as_bytes()))
    );
    assert!(csp.contains(&format!("script-src {hash};")), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    // The token leaves the address bar once read (N6).
    assert!(script.contains("history.replaceState"));
}

#[test]
fn escape_covers_html_metacharacters() {
    use pdsswarm_runtime::oauth::pages::escape;
    assert_eq!(
        escape(r#"<a href="x" title='y'>&</a>"#),
        "&lt;a href=&quot;x&quot; title=&#39;y&#39;&gt;&amp;&lt;/a&gt;"
    );
    assert_eq!(escape("plain"), "plain");
}

#[tokio::test]
async fn account_state_passkey_user_id_must_be_a_uuid() {
    // N5
    let w = world().await;
    let tok = w.device.device_token("POST /control/v1/account-state");
    let (s, v) =
        w.rt.post(
            "/control/v1/account-state",
            &json!({"passkey_user_id": "not-a-uuid"}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let tok = w.device.device_token("POST /control/v1/account-state");
    let (s, v) =
        w.rt.post(
            "/control/v1/account-state",
            &json!({"passkey_user_id": "6f1c1c8e-6a51-4a7f-9b0e-2f2b6f3d9a10"}),
            Some(&tok),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
}

async fn link_status(w: &World) -> StatusCode {
    let tok = w.device.device_token("POST /control/v1/passkeys/enrol");
    w.rt.post(
        "/control/v1/passkeys/enrol",
        &json!({"name": "extra"}),
        Some(&tok),
    )
    .await
    .0
}

#[tokio::test]
async fn enrol_links_are_capped_at_1000_live() {
    let w = world().await;
    for i in 0..1000 {
        PasskeyDriver::link(&w.rt, &w.device, &format!("k{i}")).await;
    }
    assert_eq!(link_status(&w).await, StatusCode::TOO_MANY_REQUESTS);
    // At their expiry the old links make room.
    w.clock.advance(600 * SEC);
    assert_eq!(link_status(&w).await, StatusCode::OK);
}
