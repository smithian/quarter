//! The account page (sessions and passkeys, behind a passkey sign-in) and the
//! compromise reset (D4).

mod support;

use std::sync::Arc;

use pdsswarm_core::clock::FakeClock;
use pdsswarm_runtime::bucket::Bucket;
use reqwest::StatusCode;
use serde_json::{json, Value};
use support::oauth::*;
use support::{resolver_for, spawn_runtime_with, Opts, TestDevice, TestRuntime, DID, T};

struct World {
    clock: Arc<FakeClock>,
    device: TestDevice,
    rt: TestRuntime,
    pk: PasskeyDriver,
    cred: String,
    _lex: MockLexiconAuthority,
    _host: MockClientHost,
}

async fn world() -> World {
    world_on(Bucket::memory()).await
}

async fn world_on(bucket: Bucket) -> World {
    let clock = Arc::new(FakeClock::new(T));
    let mut device = TestDevice::new(clock.clone());
    let lex = MockLexiconAuthority::start().await;
    let host = MockClientHost::start().await;
    host.serve_standard(&DpopKey::generate());
    let rt = spawn_runtime_with(
        bucket,
        clock.clone(),
        resolver_for(&device),
        Opts {
            oauth: Some(lex.oauth_deps(&host)),
            ..Opts::default()
        },
    )
    .await;
    rt.ready(&mut device).await;
    let mut pk = PasskeyDriver::default();
    let cred = pk.enrol(&rt, &device, "Phone <1>").await;
    World {
        clock,
        device,
        rt,
        pk,
        cred,
        _lex: lex,
        _host: host,
    }
}

fn http() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn account(
    rt: &TestRuntime,
    sid: Option<&str>,
) -> (StatusCode, reqwest::header::HeaderMap, String) {
    let mut req = http().get(format!("{}/account", rt.url));
    if let Some(s) = sid {
        req = req.header("cookie", format!("__Host-pdsswarm-auth={s}"));
    }
    let r = req.send().await.unwrap();
    (r.status(), r.headers().clone(), r.text().await.unwrap())
}

async fn revoke(
    rt: &TestRuntime,
    sid: Option<&str>,
    osid: &str,
    csrf: &str,
) -> (StatusCode, reqwest::header::HeaderMap) {
    let mut req = http()
        .post(format!("{}/account/sessions/{osid}/revoke", rt.url))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("csrf={csrf}"));
    if let Some(s) = sid {
        req = req.header("cookie", format!("__Host-pdsswarm-auth={s}"));
    }
    let r = req.send().await.unwrap();
    (r.status(), r.headers().clone())
}

fn sid_of(rt: &TestRuntime, access: &str) -> String {
    let now = pdsswarm_core::clock::Clock::now_micros(&*rt.state.clock) / 1_000_000;
    rt.state
        .oauth
        .keys()
        .access
        .verify(access, now)
        .unwrap()
        .sid
}

const SESSION: &str = "/xrpc/com.atproto.server.getSession";

#[tokio::test]
async fn account_page_requires_passkey() {
    let mut w = world().await;
    let (s, h, body) = account(&w.rt, None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("id=\"signin\""), "{body}");
    assert!(!body.contains("Phone"), "{body}");
    assert_eq!(h["x-frame-options"], "DENY");
    let (_, _, body) = account(&w.rt, Some("forged")).await;
    assert!(body.contains("id=\"signin\""));

    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    let osid = sid_of(&w.rt, t["access_token"].as_str().unwrap());
    let (s, h, body) = account(&w.rt, Some(&sid)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!body.contains("id=\"signin\""));
    assert!(body.contains(WEB_CLIENT), "{body}");
    assert!(body.contains("transition:generic"), "{body}");
    assert!(
        body.contains(&format!("/account/sessions/{osid}/revoke")),
        "{body}"
    );
    // The passkey that approved it, by name, escaped.
    assert!(body.contains("Phone &lt;1&gt;"), "{body}");
    assert!(!body.contains("Phone <1>"));
    let csp = h["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("form-action 'self';"), "{csp}");
    assert_eq!(h["cache-control"], "no-store");
}

#[tokio::test]
async fn account_page_revokes_session() {
    let mut w = world().await;
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    let at = t["access_token"].as_str().unwrap().to_string();
    let osid = sid_of(&w.rt, &at);
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let (_, _, html) = account(&w.rt, Some(&sid)).await;
    let csrf = csrf_of(&html);
    // Without the CSRF token, or without the session: nothing happens.
    let (s, _) = revoke(&w.rt, Some(&sid), &osid, "nope").await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = revoke(&w.rt, None, &osid, &csrf).await;
    assert_ne!(s, StatusCode::SEE_OTHER);
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    // With both.
    let (s, h) = revoke(&w.rt, Some(&sid), &osid, &csrf).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h["location"], "/account");
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let r = c.refresh(&w.rt, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.body["error"], "invalid_grant");
    let (_, _, html) = account(&w.rt, Some(&sid)).await;
    assert!(!html.contains(&osid));
}

#[tokio::test]
async fn control_passkey_list_shows_authorized_sessions() {
    let mut w = world().await;
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    c.login(&w.rt, &sid, "atproto").await;
    let tok = w.device.device_token("GET /control/v1/passkeys");
    let (s, v) = w.rt.get("/control/v1/passkeys", Some(&tok)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["passkeys"][0]["id"], w.cred);
    assert!(v["orphanSessions"].as_array().unwrap().is_empty(), "{v}");
    let sessions = v["passkeys"][0]["oauthSessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 1, "{v}");
    assert_eq!(sessions[0]["clientId"], WEB_CLIENT);
    assert_eq!(sessions[0]["scope"], "atproto");
}

#[tokio::test]
async fn reset_invalidates_every_token() {
    let mut w = world().await;
    let (_, pw) = w.rt.login(DID, "pw").await;
    let password_access = pw["accessJwt"].as_str().unwrap().to_string();
    let password_refresh = pw["refreshJwt"].as_str().unwrap().to_string();
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto transition:generic").await;
    let at = t["access_token"].as_str().unwrap().to_string();
    let rt_token = t["refresh_token"].as_str().unwrap().to_string();

    // Only the device may reset.
    let (s, _) =
        w.rt.post(
            "/control/v1/oauth/reset",
            &json!({}),
            Some(&password_access),
        )
        .await;
    assert!(s.is_client_error());
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::OK);

    let tok = w.device.device_token("POST /control/v1/oauth/reset");
    let (s, v) =
        w.rt.post("/control/v1/oauth/reset", &json!({}), Some(&tok))
            .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, _) = w.rt.get(SESSION, Some(&password_access)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) =
        w.rt.post(
            "/xrpc/com.atproto.server.refreshSession",
            &Value::Null,
            Some(&password_refresh),
        )
        .await;
    assert!(s.is_client_error());
    let r = c.xrpc(&w.rt, "GET", SESSION, &at, None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    let r = c.refresh(&w.rt, &rt_token).await;
    assert_eq!(r.body["error"], "invalid_grant", "{}", r.body);
    let (_, _, body) = account(&w.rt, Some(&sid)).await;
    assert!(body.contains("id=\"signin\""), "browser sessions end");
    assert!(w
        .rt
        .state
        .bucket
        .list_keys("oauth/sessions")
        .await
        .unwrap()
        .is_empty());
    assert!(w
        .rt
        .state
        .bucket
        .list_keys("oauth/refresh")
        .await
        .unwrap()
        .is_empty());

    // The account itself is untouched: the password and the passkey still work.
    let (s, v) = w.rt.login(DID, "pw").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) =
        w.rt.get(SESSION, Some(v["accessJwt"].as_str().unwrap()))
            .await;
    assert_eq!(s, StatusCode::OK);
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto").await;
    let r = c
        .xrpc(
            &w.rt,
            "GET",
            SESSION,
            t["access_token"].as_str().unwrap(),
            None,
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn account_page_shows_dates_and_hides_ended_sessions() {
    let mut w = world().await;
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto").await;
    let (_, _, html) = account(&w.rt, Some(&sid)).await;
    assert!(
        html.contains(
            "Approved with Phone &lt;1&gt; on 2023-11-14T22:13:20.000Z; last refreshed never"
        ),
        "{html}"
    );
    w.clock.advance(60 * support::SEC);
    let r = c.refresh(&w.rt, t["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK);
    let (_, _, html) = account(&w.rt, Some(&sid)).await;
    assert!(
        html.contains("last refreshed 2023-11-14T22:14:20.000Z"),
        "{html}"
    );
    // At the session's end it is no longer listed.
    w.clock.set(T + 14 * 86_400 * support::SEC);
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let (_, _, html) = account(&w.rt, Some(&sid)).await;
    assert!(!html.contains(WEB_CLIENT), "{html}");
    assert!(html.contains("No apps are signed in."));
}

impl World {
    /// A second process on the same bucket.
    async fn second(&self, vars: Vec<(&'static str, String)>) -> TestRuntime {
        spawn_runtime_with(
            self.rt.state.bucket.clone(),
            self.clock.clone(),
            resolver_for(&self.device),
            Opts {
                oauth: Some(self._lex.oauth_deps(&self._host)),
                vars,
                ..Opts::default()
            },
        )
        .await
    }

    async fn reset(&self) {
        let tok = self.device.device_token("POST /control/v1/oauth/reset");
        let (s, v) = self
            .rt
            .post("/control/v1/oauth/reset", &json!({}), Some(&tok))
            .await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
}

async fn password_tokens(rt: &TestRuntime) -> (String, String) {
    let (s, v) = rt.login(DID, "pw").await;
    assert_eq!(s, StatusCode::OK, "{v}");
    (
        v["accessJwt"].as_str().unwrap().to_string(),
        v["refreshJwt"].as_str().unwrap().to_string(),
    )
}

async fn refresh_status(rt: &TestRuntime, refresh: &str) -> StatusCode {
    rt.post(
        "/xrpc/com.atproto.server.refreshSession",
        &Value::Null,
        Some(refresh),
    )
    .await
    .0
}

#[tokio::test]
async fn reset_reaches_another_process_on_a_token_failure() {
    // S4: B learns of A's reset the first time a token fails its MAC at B.
    let w = world().await;
    let b = w.second(vec![]).await;
    let (access, refresh) = password_tokens(&w.rt).await;
    let (s, _) = b.get(SESSION, Some(&access)).await;
    assert_eq!(s, StatusCode::OK);
    w.reset().await;
    // A token minted under the new secret: B fails its MAC, reloads, accepts it.
    let (fresh, _) = password_tokens(&w.rt).await;
    let (s, v) = b.get(SESSION, Some(&fresh)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = b.get(SESSION, Some(&access)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(refresh_status(&b, &refresh).await.is_client_error());
}

#[tokio::test]
async fn reset_reaches_another_process_on_the_cadence() {
    let w = world().await;
    let b = w
        .second(vec![("PDSSWARM_SECRETS_CHECK_SECS", "1".to_string())])
        .await;
    let _poll = b.state.spawn_secrets_poll();
    let (access, refresh) = password_tokens(&w.rt).await;
    w.reset().await;
    let started = std::time::Instant::now();
    while b.get(SESSION, Some(&access)).await.0 == StatusCode::OK {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "B still honours the old secret"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let (s, _) = b.get(SESSION, Some(&access)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(refresh_status(&b, &refresh).await.is_client_error());
    // B issues under the new secret, which A accepts.
    let (fresh, _) = password_tokens(&b).await;
    let (s, _) = w.rt.get(SESSION, Some(&fresh)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn oauth_tokens_minted_after_a_reset_work_at_another_process() {
    // S4 for OAuth: B adopts A's new OAuth secret when an access token fails at B.
    let mut w = world().await;
    let b = w.second(vec![]).await;
    w.reset().await;
    // C boots after the reset, so it reads the new secret from the bucket.
    let c_rt = w.second(vec![]).await;
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    let mut c = TestClient::web(w.clock.clone());
    let t = c.login(&w.rt, &sid, "atproto").await;
    let access = t["access_token"].as_str().unwrap();
    for rt in [&b, &c_rt] {
        let r = c.xrpc(rt, "GET", SESSION, access, None, &[]).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
}

#[tokio::test]
async fn account_page_reports_a_failed_bucket_read() {
    let store = support::FlakyStore::new();
    let mut w = world_on(Bucket::new(store.clone())).await;
    let sid = w.pk.sign_in(&w.rt).await.unwrap();
    store.fail_reads("account/state.json", 1);
    let (s, _, html) = account(&w.rt, Some(&sid)).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(html.contains("Something failed"), "{html}");
}
